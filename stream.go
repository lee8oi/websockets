package websockets

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// ErrReaderStale is returned by a reader from NextReader after a
// subsequent NextReader or ReadMessage call has moved the connection
// on to the next message.
var ErrReaderStale = errors.New("websockets: reader is no longer current")

// frameHeader is a parsed frame header (payload not yet read).
type frameHeader struct {
	final  bool
	opcode byte
	masked bool
	length int64
	mask   [4]byte
}

// readFrameHeader reads and validates one frame header, including the
// mask key when present. It applies the same checks as readFrame.
func (c *Conn) readFrameHeader() (h frameHeader, err error) {
	var hdr [2]byte
	if _, err = c.readFull(hdr[:]); err != nil {
		return
	}
	h.final = hdr[0]&0x80 != 0
	h.opcode = hdr[0] & 0x0F
	if hdr[0]&0x70 != 0 {
		err = c.protocolViolation("nonzero RSV bits")
		return
	}
	h.masked = hdr[1]&0x80 != 0
	h.length = int64(hdr[1] & 0x7F)
	switch {
	case h.length == 126:
		var ext [2]byte
		if _, err = c.readFull(ext[:]); err != nil {
			return
		}
		h.length = int64(binary.BigEndian.Uint16(ext[:]))
		if h.length < 126 {
			err = c.protocolViolation("non-minimal 16-bit length encoding")
			return
		}
	case h.length == 127:
		var ext [8]byte
		if _, err = c.readFull(ext[:]); err != nil {
			return
		}
		u := binary.BigEndian.Uint64(ext[:])
		if u>>63 != 0 {
			err = c.protocolViolation("frame exceeds maximum size")
			return
		}
		h.length = int64(u)
		if h.length < 65536 {
			err = c.protocolViolation("non-minimal 64-bit length encoding")
			return
		}
	}
	if h.length > c.maxRead {
		err = c.protocolViolation("frame exceeds maximum size")
		return
	}
	if !h.masked && !c.client {
		err = c.protocolViolation("unmasked client frame")
		return
	}
	if h.masked && c.client {
		err = c.protocolViolation("masked server frame")
		return
	}
	if isControl(h.opcode) && (h.length > maxControlPayload || !h.final) {
		err = c.protocolViolation("invalid control frame")
		return
	}
	if h.masked {
		if _, err = c.readFull(h.mask[:]); err != nil {
			return
		}
	}
	if h.length == 0 {
		c.frameRead = 0 // empty frame fully consumed
	}
	return
}

// handleControlFrame processes a control frame whose header was read
// by the streaming reader. It returns a non-nil error only for close
// frames and protocol violations, mirroring ReadMessage.
func (c *Conn) handleControlFrame(h frameHeader) error {
	payload := make([]byte, h.length)
	if _, err := c.readFull(payload); err != nil {
		return err
	}
	if h.masked {
		applyMask(h.mask, payload)
	}
	c.frameRead = 0 // control frame fully consumed
	switch h.opcode {
	case opPing:
		_ = c.writeControl(opPong, payload)
		c.refreshIdle()
		return nil
	case opPong:
		c.refreshIdle()
		return nil
	case opClose:
		code := uint16(1005)
		reason := ""
		switch len(payload) {
		case 0:
		case 1:
			return c.protocolViolation("close frame with 1-byte payload")
		default:
			code = binary.BigEndian.Uint16(payload[:2])
			reason = string(payload[2:])
			if !validCloseCode(code) {
				return c.protocolViolation("invalid close code")
			}
			if !utf8.Valid(payload[2:]) {
				return c.payloadViolation("close reason is not valid UTF-8")
			}
		}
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
		return CloseError{Code: code, Reason: reason}
	}
	return c.protocolViolation("reserved opcode")
}

// messageReader streams one data message across its fragments.
type messageReader struct {
	c       *Conn
	mt      MessageType
	remain  int64 // unread payload bytes in the current frame
	final   bool  // current frame has FIN
	masked  bool
	mask    [4]byte
	maskOff int
	total   int64
	done    bool // message fully consumed (or failed)
	stale   bool // a later NextReader/ReadMessage superseded this reader
	err     error

	// UTF-8 validation state for text messages: tail holds an
	// incomplete trailing rune carried to the next chunk.
	tail [utf8.UTFMax]byte
	tn   int

	// prefix holds fragments already reassembled by ReadMessage
	// before the message was handed to this reader.
	prefix []byte
}

// NextReader returns the type of the next data message and a reader
// for its payload. Ping frames are answered with pongs, pongs are
// ignored, and a close frame is reported as a CloseError, as in
// ReadMessage. Control frames interleaved between fragments are
// handled the same way while the message is read.
//
// The returned reader streams the payload across continuation frames
// without buffering the whole message. Reads are still bounded by the
// read limit (maxRead): a message exceeding it fails with a
// ProtocolError and the connection is closed with 1002. For text
// messages UTF-8 is validated incrementally as the payload is read;
// invalid UTF-8 fails with a PayloadError (close 1007). Validation
// only covers bytes actually read, so a caller that stops reading
// early does not see a UTF-8 error in the unread tail.
//
// The reader is valid until the next call to NextReader or
// ReadMessage. If the message has not been fully read by then, the
// rest is discarded first. Later reads on the old reader return
// ErrReaderStale.
//
// Read errors follow the same rules as ReadMessage: an error is
// permanent once the stream is unsynchronized (any error after at
// least one byte of a frame has been consumed, a protocol or UTF-8
// violation, a close, or a non-timeout I/O error), and later reads
// and NextReader calls return it. A timeout at a frame boundary,
// before any byte of the next frame has been read, is retryable,
// including between the fragments of a message and while NextReader
// or ReadMessage discards an unread streamed message.
func (c *Conn) NextReader() (MessageType, io.Reader, error) {
	if c.readErr != nil {
		return 0, nil, c.readErr
	}
	if err := c.retireReader(); err != nil {
		return 0, nil, c.noteReadErr(err)
	}
	mt, r, err := c.nextReader()
	return mt, r, c.noteReadErr(err)
}

func (c *Conn) nextReader() (MessageType, io.Reader, error) {
	if c.fragType != -1 {
		// ReadMessage timed out between fragments of a message and
		// the caller switched to NextReader: stream the rest of that
		// message, delivering the fragments already received first.
		mr := &messageReader{c: c, mt: c.fragType, prefix: c.fragBuf}
		c.fragType, c.fragBuf = -1, nil
		c.curReader = mr
		return mr.mt, mr, nil
	}
	for {
		h, herr := c.readFrameHeader()
		if herr != nil {
			return 0, nil, herr
		}
		if isControl(h.opcode) {
			if cerr := c.handleControlFrame(h); cerr != nil {
				return 0, nil, cerr
			}
			continue
		}
		if h.opcode != opText && h.opcode != opBinary {
			if h.opcode == opContinuation {
				return 0, nil, c.protocolViolation("continuation without initial frame")
			}
			return 0, nil, c.protocolViolation("reserved opcode")
		}
		mr := &messageReader{
			c:      c,
			mt:     MessageType(h.opcode),
			remain: h.length,
			final:  h.final,
			masked: h.masked,
			mask:   h.mask,
		}
		c.curReader = mr
		return mr.mt, mr, nil
	}
}

// retireReader discards any unread remainder of the current streamed
// message and marks its reader stale.
func (c *Conn) retireReader() error {
	r := c.curReader
	if r == nil {
		return nil
	}
	if !r.done {
		if err := r.discard(); err != nil {
			if !(isTimeout(err) && c.frameRead == 0 && c.readErr == nil) {
				r.done = true
			}
			// A retryable timeout leaves the reader current so
			// the next call resumes discarding.
			return err
		}
	}
	r.stale = true
	c.curReader = nil
	return nil
}

// fail records err on the reader and returns it. A timeout at a
// frame boundary is retryable: it is returned without ending the
// reader or the connection.
func (r *messageReader) fail(err error) error {
	if isTimeout(err) && r.c.frameRead == 0 {
		return err
	}
	r.done = true
	r.err = err
	if r.c.readErr == nil {
		r.c.readErr = err
	}
	return err
}

// advance moves to the next continuation frame of the message,
// handling interleaved control frames. It sets done at the end of the
// message.
func (r *messageReader) advance() error {
	for {
		h, err := r.c.readFrameHeader()
		if err != nil {
			return r.fail(err)
		}
		if isControl(h.opcode) {
			if cerr := r.c.handleControlFrame(h); cerr != nil {
				return r.fail(cerr)
			}
			continue
		}
		if h.opcode != opContinuation {
			if h.opcode == opText || h.opcode == opBinary {
				return r.fail(r.c.protocolViolation("new data frame during fragmented message"))
			}
			return r.fail(r.c.protocolViolation("reserved opcode"))
		}
		r.remain = h.length
		r.final = h.final
		r.masked = h.masked
		r.mask = h.mask
		r.maskOff = 0
		return nil
	}
}

// finish completes the message, checking for a truncated UTF-8 rune.
func (r *messageReader) finish() error {
	r.done = true
	if r.mt == TextMessage && r.tn > 0 {
		return r.fail(r.c.payloadViolation("invalid UTF-8 in text message"))
	}
	return io.EOF
}

// checkUTF8 validates p as part of a text message, carrying an
// incomplete trailing rune over to the next call.
func (r *messageReader) checkUTF8(p []byte) error {
	if r.mt != TextMessage {
		return nil
	}
	buf := p
	if r.tn > 0 {
		joined := make([]byte, 0, r.tn+len(p))
		joined = append(joined, r.tail[:r.tn]...)
		joined = append(joined, p...)
		buf = joined
		r.tn = 0
	}
	for len(buf) > 0 {
		if !utf8.FullRune(buf) {
			r.tn = copy(r.tail[:], buf)
			return nil
		}
		rn, size := utf8.DecodeRune(buf)
		if rn == utf8.RuneError && size == 1 {
			return r.fail(r.c.payloadViolation("invalid UTF-8 in text message"))
		}
		buf = buf[size:]
	}
	return nil
}

func (r *messageReader) Read(p []byte) (int, error) {
	if r.stale {
		return 0, ErrReaderStale
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.c.readErr != nil {
		return 0, r.c.readErr
	}
	if r.done {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		r.total += int64(n)
		if verr := r.checkUTF8(p[:n]); verr != nil {
			return n, verr
		}
		return n, nil
	}
	for r.remain == 0 {
		if r.final {
			return 0, r.finish()
		}
		if err := r.advance(); err != nil {
			return 0, err
		}
	}
	if int64(len(p)) > r.remain {
		p = p[:r.remain]
	}
	n, err := r.c.readFull(p)
	if n > 0 && r.masked {
		for i := 0; i < n; i++ {
			p[i] ^= r.mask[(r.maskOff+i)&3]
		}
		r.maskOff += n
	}
	r.remain -= int64(n)
	if r.remain == 0 {
		r.c.frameRead = 0 // frame fully consumed
	}
	r.total += int64(n)
	if r.total > r.c.maxRead {
		return n, r.fail(r.c.protocolViolation("message exceeds maximum size"))
	}
	if err != nil {
		return n, r.fail(err)
	}
	if verr := r.checkUTF8(p[:n]); verr != nil {
		return n, verr
	}
	if r.remain == 0 && r.final {
		// Report EOF together with the last bytes only on the next
		// call, after the final UTF-8 check.
		if r.mt == TextMessage && r.tn > 0 {
			return n, r.fail(r.c.payloadViolation("invalid UTF-8 in text message"))
		}
		r.done = true
	}
	return n, nil
}

// discard reads and drops the rest of the message.
func (r *messageReader) discard() error {
	buf := make([]byte, 4096)
	for {
		_, err := r.Read(buf)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// messageWriter streams one outbound data message as fragments.
type messageWriter struct {
	c       *Conn
	opcode  byte
	started bool // first fragment written
	closed  bool
	total   int64
}

// NextWriter returns a writer for one outbound data message of type
// mt (TextMessage or BinaryMessage). Each Write sends one
// non-final fragment, and Close finishes the message with a final
// (possibly empty) fragment. Frames are masked on client connections.
//
// The write lock is taken per fragment and released between
// fragments, so Ping, pong replies and Close can be sent while a
// streamed message is open. Other data messages cannot: WriteMessage
// and NextWriter return an error until the open messageWriter is
// closed.
//
// The message is limited to the write limit (maxWrite) in total;
// exceeding it returns an error from Write and leaves the connection
// open. An invalid mt returns an error without sending anything.
func (c *Conn) NextWriter(mt MessageType) (io.WriteCloser, error) {
	if mt != TextMessage && mt != BinaryMessage {
		return nil, fmt.Errorf("websockets: NextWriter: invalid message type %d", mt)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if c.msgWriterOpen {
		return nil, errors.New("websockets: NextWriter: a streamed message is already open")
	}
	c.msgWriterOpen = true
	return &messageWriter{c: c, opcode: byte(mt)}, nil
}

// writeFragment sends one fragment under the write lock.
func (c *Conn) writeFragment(fin bool, opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrClosed
	}
	_, err := c.conn.Write(fragmentFrame(c.client, fin, opcode, payload))
	return err
}

// fragmentFrame builds a possibly non-final data frame.
func fragmentFrame(client, fin bool, opcode byte, payload []byte) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	hdr := make([]byte, 0, maxFrameHeader)
	hdr = append(hdr, b0)
	hdr = appendLength(hdr, len(payload), client)
	frame := make([]byte, 0, len(hdr)+4+len(payload))
	frame = append(frame, hdr...)
	if client {
		var mask [4]byte
		randomMask(&mask)
		frame = append(frame, mask[:]...)
		frame = append(frame, payload...)
		applyMask(mask, frame[len(frame)-len(payload):])
		return frame
	}
	return append(frame, payload...)
}

func (w *messageWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("websockets: write on closed message writer")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.total+int64(len(p)) > w.c.maxWrite {
		return 0, errors.New("websockets: NextWriter: message exceeds maximum size")
	}
	opcode := byte(opContinuation)
	if !w.started {
		opcode = w.opcode
	}
	if err := w.c.writeFragment(false, opcode, p); err != nil {
		return 0, err
	}
	w.started = true
	w.total += int64(len(p))
	return len(p), nil
}

func (w *messageWriter) Close() error {
	if w.closed {
		return errors.New("websockets: message writer already closed")
	}
	w.closed = true
	opcode := byte(opContinuation)
	if !w.started {
		opcode = w.opcode
	}
	err := w.c.writeFragment(true, opcode, nil)
	w.c.writeMu.Lock()
	w.c.msgWriterOpen = false
	w.c.writeMu.Unlock()
	return err
}
