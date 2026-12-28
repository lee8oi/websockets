package websockets

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// defaultMaxMessage bounds messages this side WRITES (outbound).
	// Deliberately not lowered alongside the read limit: an
	// inbound-tuned cap must never truncate an outbound frame —
	// a large listing or fan-out broadcast still ships whole.
	defaultMaxMessage = 1 << 20 // 1 MiB

	// defaultMaxRead bounds messages this side READS (inbound) on
	// server connections. Oversized frames are refused BEFORE the
	// payload buffer is allocated (the length header is checked
	// first).
	defaultMaxRead = 16 << 10 // 16 KiB
)

// maxControlPayload is the RFC 6455 limit for control frame payloads.
const maxControlPayload = 125

// controlWriteTimeout bounds each control-frame write (ping, pong,
// close). Control frames are tiny and must never inherit a stale
// write deadline: Go deadlines are sticky until changed, so after an
// idle gap the deadline left by the last data write is already in
// the past and the control write fails instantly with i/o timeout —
// killing idle-but-healthy sessions at the first keepalive tick and
// turning teardown closes into codeless FINs. The prior deadline is
// saved and restored after the write so the data path's per-message
// deadline semantics are untouched.
const controlWriteTimeout = 10 * time.Second

// Conn is a server-side WebSocket connection over a hijacked TCP
// connection. Exactly one goroutine may call ReadMessage and one
// goroutine may write concurrently, as recommended by RFC 6455; the
// internal write mutex additionally serializes interleaved control
// frames, so Ping, WriteMessage and Close may be called from any
// goroutine.
type Conn struct {
	conn        net.Conn
	br          *bufio.Reader
	maxRead     int64  // inbound cap: readFrame + fragment reassembly
	maxWrite    int64  // outbound cap: WriteMessage
	client      bool   // true when operating as client: writes masked, reads unmasked
	subprotocol string // subprotocol agreed in the opening handshake, "" if none

	// idleRefresh, when non-zero, is added to the current time to
	// extend the read deadline whenever a ping or pong control frame is
	// successfully consumed in ReadMessage. Set via SetIdleRefresh; it
	// lets a ponging-but-otherwise-silent peer prove liveness. The
	// initial/per-data-message deadline policy stays with the caller.
	// Stored as nanoseconds and accessed atomically so
	// SetIdleRefresh may be called while a reader is running.
	idleRefresh atomic.Int64

	writeMu sync.Mutex // serializes frame writes and closed flag
	closed  bool       // guarded by writeMu

	// curReader is the most recent reader returned by NextReader.
	curReader *messageReader

	// msgWriterOpen is true while a NextWriter message is open.
	// Guarded by writeMu.
	msgWriterOpen bool

	// readErr is the first read error that left the frame stream
	// unsynchronized (or ended the connection). Once set, every later
	// read returns it. A timeout at a frame boundary leaves the stream
	// synchronized and is not stored, so the caller may retry. Only
	// the reader goroutine touches it.
	readErr error

	// frameRead counts the bytes consumed from the frame currently
	// being read (header, mask key and payload). It is reset to 0 when
	// a frame has been fully consumed, so frameRead == 0 means the
	// stream is at a frame boundary.
	frameRead int

	// Fragmented-message reassembly state for ReadMessage, kept on the
	// Conn so a retryable timeout between fragments can resume the
	// message. fragType is -1 when no fragmented message is in
	// progress.
	fragType MessageType
	fragBuf  []byte

	// priorWriteDeadline mirrors the write deadline last set by the
	// DATA path (SetWriteDeadline), so control-frame writers can
	// install their own fresh deadline and restore this one afterward.
	// Guarded by writeMu.
	priorWriteDeadline time.Time
}

func newConn(nc net.Conn, br *bufio.Reader, maxRead, maxWrite int64) *Conn {
	return &Conn{conn: nc, br: br, maxRead: maxRead, maxWrite: maxWrite, fragType: -1}
}

// SetIdleRefresh arms control-frame deadline refreshes: after a
// successfully consumed ping or pong frame, the read deadline is
// pushed to now+idleRefresh. Zero (the default) disables it.
// It may be called concurrently with reads and writes.
func (c *Conn) SetIdleRefresh(d time.Duration) { c.idleRefresh.Store(int64(d)) }

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// Subprotocol returns the subprotocol agreed during the opening
// handshake (RFC 6455 §1.9), or "" when none was negotiated.
func (c *Conn) Subprotocol() string { return c.subprotocol }

// SetReadDeadline sets the deadline for future Read calls and any
// currently-blocked Read.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for future Write calls and any
// currently-blocked Write.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeMu.Lock()
	c.priorWriteDeadline = t
	c.writeMu.Unlock()
	return c.conn.SetWriteDeadline(t)
}

// ReadMessage reads the next data message, automatically replying to
// ping and pong control frames. Text and binary messages are
// assembled from fragments; control frames interleaved between
// fragments are handled per RFC 6455 §5.4.
//
// Read errors are permanent once the stream is unsynchronized: any
// error after at least one byte of a frame has been consumed, any
// protocol or UTF-8 violation, a peer close, and any non-timeout I/O
// error (EOF, reset) make every later read return that same error.
// Close the connection instead of retrying. A peer close is reported
// as CloseError on every call.
//
// A timeout (an error with Timeout() true) that happens at a frame
// boundary, before any byte of the next frame has been read, is
// retryable: it is returned, the connection stays usable, and a later
// call after extending the deadline reads the next message normally.
// This also holds between the fragments of a fragmented message: the
// fragments already received are kept, and the retry continues
// reassembling the same message.
func (c *Conn) ReadMessage() (MessageType, []byte, error) {
	if c.readErr != nil {
		return 0, nil, c.readErr
	}
	if err := c.retireReader(); err != nil {
		return 0, nil, c.noteReadErr(err)
	}
	mt, data, err := c.readMessage()
	return mt, data, c.noteReadErr(err)
}

// readFull reads exactly len(buf) bytes, counting them toward the
// current frame.
func (c *Conn) readFull(buf []byte) (int, error) {
	n, err := io.ReadFull(c.br, buf)
	c.frameRead += n
	return n, err
}

// isTimeout reports whether err is a timeout (deadline expiry).
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// noteReadErr records err as the connection's permanent read error
// unless it is a timeout at a frame boundary, and returns err.
func (c *Conn) noteReadErr(err error) error {
	if err == nil {
		return nil
	}
	if isTimeout(err) && c.frameRead == 0 {
		return err
	}
	if c.readErr == nil {
		c.readErr = err
	}
	return err
}

func (c *Conn) readMessage() (MessageType, []byte, error) {
	for {
		final, opcode, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch opcode {
		case opPing:
			// A failed pong during the peer's teardown window (socket
			// already closing underneath us) must not abort the read
			// loop: the close frame we are about to read matters more
			// than a control reply nobody is listening for. The failed
			// pong leaves the write side broken; any REAL problem
			// surfaces as the next read error.
			_ = c.writeControl(opPong, payload)
			c.refreshIdle()
		case opPong:
			// Unsolicited pongs are ignored; they simply clear the
			// peer's obligation. Payload size was validated in
			// readFrame. They still count as proof of liveness:
			// refresh the read deadline when armed.
			c.refreshIdle()
		case opClose:
			code := uint16(1005) // "no status" placeholder
			reason := ""
			switch len(payload) {
			case 0:
				// no status body
			case 1:
				return 0, nil, c.protocolViolation("close frame with 1-byte payload")
			default:
				code = binary.BigEndian.Uint16(payload[:2])
				reason = string(payload[2:])
				if !validCloseCode(code) {
					return 0, nil, c.protocolViolation("invalid close code")
				}
				if !utf8.Valid(payload[2:]) {
					return 0, nil, c.payloadViolation("close reason is not valid UTF-8")
				}
			}
			// Echo the peer's code on the wire; a status-less
			// close is answered with 1000 (RFC 6455 §7.4 — the
			// 1005 placeholder must never be sent) while
			// CloseError keeps 1005 for the caller.
			echo := code
			if echo == 1005 {
				echo = 1000
			}
			_ = c.closeOnce(func() ([]byte, error) {
				body := make([]byte, 2)
				binary.BigEndian.PutUint16(body, echo)
				return c.controlFrameFor(opClose, body), nil
			})
			c.conn.Close()
			return 0, nil, CloseError{Code: code, Reason: reason}
		case opContinuation:
			if c.fragType == -1 {
				return 0, nil, c.protocolViolation("continuation without initial frame")
			}
			c.fragBuf = append(c.fragBuf, payload...)
			if int64(len(c.fragBuf)) > c.maxRead {
				return 0, nil, c.protocolViolation("message exceeds maximum size")
			}
			if final {
				// UTF-8 validation runs after reassembly
				// (RFC 6455 §5.6): fragments may split a
				// multi-byte rune; binary is never checked.
				if c.fragType == TextMessage && !utf8.Valid(c.fragBuf) {
					return 0, nil, c.payloadViolation("invalid UTF-8 in text message")
				}
				mt, msg := c.fragType, c.fragBuf
				c.fragType, c.fragBuf = -1, nil
				return mt, msg, nil
			}
		case opText, opBinary:
			if c.fragType != -1 {
				return 0, nil, c.protocolViolation("new data frame during fragmented message")
			}
			c.fragType = MessageType(opcode)
			c.fragBuf = payload
			if int64(len(c.fragBuf)) > c.maxRead {
				return 0, nil, c.protocolViolation("message exceeds maximum size")
			}
			if final {
				if c.fragType == TextMessage && !utf8.Valid(c.fragBuf) {
					return 0, nil, c.payloadViolation("invalid UTF-8 in text message")
				}
				mt, msg := c.fragType, c.fragBuf
				c.fragType, c.fragBuf = -1, nil
				return mt, msg, nil
			}
		default:
			return 0, nil, c.protocolViolation("reserved opcode")
		}
	}
}

// readFrame reads one complete frame from the wire.
func (c *Conn) readFrame() (final bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = c.readFull(hdr[:]); err != nil {
		return
	}
	final = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	if hdr[0]&0x70 != 0 {
		// RFC 6455 §5.2: RSV bits must be 0 unless an extension
		// negotiated their meaning; this library negotiates none.
		err = c.protocolViolation("nonzero RSV bits")
		return
	}
	masked := hdr[1]&0x80 != 0
	length := int64(hdr[1] & 0x7F)
	switch {
	case length == 126:
		var ext [2]byte
		if _, err = c.readFull(ext[:]); err != nil {
			return
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			// RFC 6455 §5.2: the length must use the minimal encoding.
			err = c.protocolViolation("non-minimal 16-bit length encoding")
			return
		}
	case length == 127:
		var ext [8]byte
		if _, err = c.readFull(ext[:]); err != nil {
			return
		}
		u := binary.BigEndian.Uint64(ext[:])
		if u>>63 != 0 {
			// Top bit set: would cast negative. Reject before allocation.
			err = c.protocolViolation("frame exceeds maximum size")
			return
		}
		length = int64(u)
		if length < 65536 {
			err = c.protocolViolation("non-minimal 64-bit length encoding")
			return
		}
	}

	// A 64-bit length with the top bit set was already rejected
	// above, so length is non-negative here.
	if length > c.maxRead {
		err = c.protocolViolation("frame exceeds maximum size")
		return
	}
	if !masked && !c.client {
		// RFC 6455 §5.1: client-to-server frames must be masked.
		err = c.protocolViolation("unmasked client frame")
		return
	}
	if masked && c.client {
		// RFC 6455 §5.1: server-to-client frames must not be masked.
		err = c.protocolViolation("masked server frame")
		return
	}

	// Control frames must be <=125 bytes and must not be fragmented.
	if isControl(opcode) && (length > maxControlPayload || !final) {
		err = c.protocolViolation("invalid control frame")
		return
	}

	var mask [4]byte
	if masked {
		if _, err = c.readFull(mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, length)
	if _, err = c.readFull(payload); err != nil {
		return
	}
	if masked {
		applyMask(mask, payload)
	}
	c.frameRead = 0 // frame fully consumed: back at a boundary
	return
}

// WriteMessage writes a single data message as one unfragmented frame.
//
// An opcode other than TextMessage or BinaryMessage, or a payload
// larger than the write limit, is a caller error: WriteMessage
// returns an error and leaves the connection open (it sends no close
// frame). Both checks run before the write lock is taken.
func (c *Conn) WriteMessage(opcode MessageType, data []byte) error {
	if opcode != TextMessage && opcode != BinaryMessage {
		return fmt.Errorf("websockets: WriteMessage: invalid message type %d", opcode)
	}
	if int64(len(data)) > c.maxWrite {
		return errors.New("websockets: WriteMessage: message exceeds maximum size")
	}
	return c.withWrite(func() ([]byte, error) {
		if c.msgWriterOpen {
			return nil, errors.New("websockets: WriteMessage: a streamed message is open")
		}
		if c.client { // client->server frames must be masked (RFC 6455 §5.3)
			return clientDataFrame(byte(opcode), data), nil
		}
		return dataFrame(opcode, data), nil
	})
}

// Underlying exposes the raw net.Conn for transport-level control
// (test tooling: abrupt TCP teardown without a close frame).
func (c *Conn) Underlying() net.Conn { return c.conn }

// Ping sends a ping control frame with a random nonce payload.
func (c *Conn) Ping() error {
	var nonce [4]byte
	rand.Read(nonce[:])
	return c.withControlWrite(func() ([]byte, error) {
		return c.controlFrameFor(opPing, nonce[:]), nil
	})
}

// controlFrameFor builds a control frame honoring the connection's
// direction: client-mode conns mask all outbound frames (RFC 6455
// §5.3 — client-to-server frames MUST be masked), server-mode conns
// send unmasked.
func (c *Conn) controlFrameFor(opcode byte, payload []byte) []byte {
	if c.client {
		return buildFrame(frameOpts{client: true}, opcode, payload)
	}
	return controlFrame(opcode, payload)
}

// writeControl writes a control frame; control payload limits were
// already validated by the caller.
func (c *Conn) writeControl(opcode byte, payload []byte) error {
	return c.withControlWrite(func() ([]byte, error) {
		return c.controlFrameFor(opcode, payload), nil
	})
}

// refreshIdle pushes the read deadline out by the armed idleRefresh
// duration after a consumed ping/pong control frame. Errors extending
// the deadline surface from the next read; there is nothing useful
// to do here (a failed SetReadDeadline also implies connection woes).
func (c *Conn) refreshIdle() {
	d := time.Duration(c.idleRefresh.Load())
	if d <= 0 {
		return
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(d))
}

// CloseWithCode performs the closing handshake: sends a close frame
// with the given status code, then closes the underlying connection.
// It delegates to CloseWithReason with an empty reason — a code
// outside the allowed set (1000-1003, 1007-1014, 3000-4999) returns
// an error and sends nothing.
func (c *Conn) CloseWithCode(code uint16) error {
	return c.CloseWithReason(code, "")
}

// CloseWithReason performs the closing handshake with a status code
// and optional reason text. The code must be in the allowed set
// (1000-1003, 1007-1014, 3000-4999) and the reason must be valid
// UTF-8 (RFC 6455 §5.5.1/§7.4); otherwise an error is returned and
// NOTHING is sent — the connection stays open and unmarked.
//
// A reason longer than 123 bytes is truncated at a UTF-8 rune
// boundary (never mid-character): the close payload is the 2-byte
// code plus at most 123 bytes (125-byte control-frame cap).
//
// On success the close frame is sent via the one-shot close path
// and the underlying connection is closed, same as CloseWithCode.
func (c *Conn) CloseWithReason(code uint16, reason string) error {
	if !validCloseCode(code) {
		return fmt.Errorf("websockets: close: invalid close code %d", code)
	}
	if !utf8.ValidString(reason) {
		return errors.New("websockets: close: reason is not valid UTF-8")
	}
	reason = truncateReason(reason, maxControlPayload-2)
	err := c.closeOnce(func() ([]byte, error) {
		body := make([]byte, 2, 2+len(reason))
		binary.BigEndian.PutUint16(body, code)
		body = append(body, reason...)
		return c.controlFrameFor(opClose, body), nil
	})
	c.conn.Close()
	return err
}

// truncateReason shortens s to at most max bytes, cutting only at a
// UTF-8 rune boundary (s must already be valid UTF-8).
func truncateReason(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	// s[n] may be a continuation byte when byte max falls
	// mid-rune; walk back to the rune start.
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Close closes the connection without a close frame.
func (c *Conn) Close() error {
	c.writeMu.Lock()
	c.closed = true
	c.writeMu.Unlock()
	return c.conn.Close()
}

// withWrite serializes a DATA-frame write under the write mutex; it is
// a no-op returning ErrClosed after the connection has closed. No
// deadline is managed here: the data path's per-message deadline
// policy (e.g. the writer goroutine's now+8s) stays with the caller.
func (c *Conn) withWrite(build func() ([]byte, error)) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrClosed
	}
	frame, err := build()
	if err != nil {
		return err
	}
	_, err = c.conn.Write(frame)
	return err
}

// withControlWrite serializes a CONTROL-frame write under the write
// mutex with its own fresh deadline, saving and restoring whatever
// deadline the connection carried (so data-path semantics are
// unchanged). It is a no-op returning ErrClosed after the connection
// has closed.
func (c *Conn) withControlWrite(build func() ([]byte, error)) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrClosed
	}
	return c.deadlinedWrite(build)
}

// deadlinedWrite runs build and writes the frame under a fresh
// control-write deadline, restoring the data path's tracked deadline
// afterward so its per-message semantics are unchanged. Caller holds
// writeMu.
func (c *Conn) deadlinedWrite(build func() ([]byte, error)) error {
	prior := c.priorWriteDeadline
	if err := c.conn.SetWriteDeadline(time.Now().Add(controlWriteTimeout)); err != nil {
		return err
	}
	frame, err := build()
	if err == nil {
		_, err = c.conn.Write(frame)
	}
	// Restore the data path's deadline; surface a failure to do so too.
	if rerr := c.conn.SetWriteDeadline(prior); err == nil {
		err = rerr
	}
	return err
}

// closeOnce sends the frame produced by build exactly once, marking
// the connection closed so subsequent writes return ErrClosed. The
// close frame travels under the control-write deadline: inheriting a
// stale (already-expired) deadline from the idle data path is what
// turned teardown closes into codeless FINs.
func (c *Conn) closeOnce(build func() ([]byte, error)) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.closed = true
	return c.deadlinedWrite(build)
}

// isControl reports whether opcode is a control opcode.
func isControl(opcode byte) bool {
	return opcode&0x8 != 0
}

// validCloseCode reports whether code may appear in a close frame
// (RFC 6455 §7.4.1 / RFC 8311 §2): 1000-1003, 1007-1014, and
// 3000-4999. 1004/1005/1006/1015 are reserved / never-on-the-wire;
// 1016-2999 is reserved for future use.
func validCloseCode(code uint16) bool {
	switch {
	case code >= 1000 && code <= 1003:
		return true
	case code >= 1007 && code <= 1014:
		return true
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}
