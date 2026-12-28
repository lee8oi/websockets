package websockets

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// maskFrame builds a masked client frame with explicit header bytes
// and extended-length bytes, for sending malformed frames.
func maskFrame(b0, b1 byte, ext []byte, payload []byte) []byte {
	mask := [4]byte{1, 2, 3, 4}
	f := []byte{b0, b1 | 0x80}
	f = append(f, ext...)
	f = append(f, mask[:]...)
	p := append([]byte(nil), payload...)
	for i := range p {
		p[i] ^= mask[i&3]
	}
	return append(f, p...)
}

// expectProtocolViolation requires the server's read to fail with a
// ProtocolError and the peer to receive a 1002 close frame.
func expectProtocolViolation(t *testing.T, c *Conn, cc *testClient) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.ReadMessage()
		done <- err
	}()
	select {
	case err := <-done:
		var pe ProtocolError
		if !errors.As(err, &pe) {
			t.Fatalf("ReadMessage error = %v, want ProtocolError", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server ReadMessage did not return")
	}
	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		mt, p, err := cc.readMessage()
		if err != nil {
			t.Fatalf("peer did not receive a close frame: %v", err)
		}
		if mt == MessageType(opClose) {
			if len(p) < 2 || p[0] != 0x03 || p[1] != 0xEA {
				t.Fatalf("close payload = %v, want code 1002", p)
			}
			return
		}
	}
}

func TestRSVBitsRejected(t *testing.T) {
	for _, b0 := range []byte{0xC1, 0xA1, 0x91} {
		c, cc := serverConnPair(t)
		if _, err := cc.conn.Write(maskFrame(b0, 2, nil, []byte("hi"))); err != nil {
			t.Fatal(err)
		}
		expectProtocolViolation(t, c, cc)
	}
}

func TestNonMinimalLengthRejected(t *testing.T) {
	cases := [][]byte{
		maskFrame(0x81, 126, []byte{0, 5}, []byte("hello")),
		maskFrame(0x81, 127, []byte{0, 0, 0, 0, 0, 0, 0, 5}, []byte("hello")),
		maskFrame(0x81, 127, []byte{0, 0, 0, 0, 0, 0, 0xFF, 0xFF}, make([]byte, 0)),
	}
	for i, f := range cases {
		c, cc := serverConnPair(t)
		if _, err := cc.conn.Write(f); err != nil {
			t.Fatal(err)
		}
		t.Logf("case %d", i)
		expectProtocolViolation(t, c, cc)
	}
}

// fakeWSServer accepts one TCP connection, completes a valid server
// handshake, then hands the connection to fn.
func fakeWSServer(t *testing.T, fn func(nc net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		br := bufio.NewReader(nc)
		key := ""
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
				key = strings.TrimSpace(line[len("sec-websocket-key:"):])
			}
			if line == "\r\n" {
				break
			}
		}
		h := sha1.Sum([]byte(key + wsGUID))
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			base64.StdEncoding.EncodeToString(h[:]) + "\r\n\r\n"
		if _, err := nc.Write([]byte(resp)); err != nil {
			return
		}
		fn(nc)
	}()
	return ln.Addr().String()
}

func TestClientRejectsMaskedServerFrame(t *testing.T) {
	addr := fakeWSServer(t, func(nc net.Conn) {
		nc.Write(maskFrame(0x81, 2, nil, []byte("hi")))
		time.Sleep(time.Second)
	})
	c, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err = c.ReadMessage()
	var pe ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("client ReadMessage on masked server frame: err = %v, want ProtocolError", err)
	}
}

func TestMidFrameTimeoutIsSticky(t *testing.T) {
	c, cc := serverConnPair(t)
	frame := maskFrame(0x81, 5, nil, []byte("hello"))
	// Send only the first header byte, then let the read time out.
	if _, err := cc.conn.Write(frame[:1]); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _, err1 := c.ReadMessage()
	if err1 == nil {
		t.Fatal("expected a timeout error")
	}
	var ne net.Error
	if !errors.As(err1, &ne) || !ne.Timeout() {
		t.Fatalf("first error = %v, want timeout", err1)
	}
	// Deliver the rest of the frame; a retry must NOT resume parsing.
	if _, err := cc.conn.Write(frame[1:]); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Time{})
	_, _, err2 := c.ReadMessage()
	if err2 != err1 {
		t.Fatalf("second ReadMessage = %v, want the stored error %v", err2, err1)
	}
}

// TestIdleTimeoutIsRetryable: a timeout before any byte of the next
// frame is read leaves the stream synchronized, so a later read after
// extending the deadline succeeds.
func TestIdleTimeoutIsRetryable(t *testing.T) {
	c, cc := serverConnPair(t)
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err1 := c.ReadMessage()
	if !errors.Is(err1, os.ErrDeadlineExceeded) {
		t.Fatalf("first error = %v, want deadline exceeded", err1)
	}
	cc.writeText("late")
	c.SetReadDeadline(time.Time{})
	if _, data, err2 := c.ReadMessage(); err2 != nil || string(data) != "late" {
		t.Fatalf("second ReadMessage = %q, %v, want %q", data, err2, "late")
	}
}

func TestPeerCloseErrorIsSticky(t *testing.T) {
	c, cc := serverConnPair(t)
	if err := cc.writeControlFrame(opClose, []byte{0x03, 0xE8}); err != nil {
		t.Fatal(err)
	}
	_, _, err1 := c.ReadMessage()
	var ce CloseError
	if !errors.As(err1, &ce) || ce.Code != 1000 {
		t.Fatalf("first error = %v, want CloseError 1000", err1)
	}
	if _, _, err2 := c.ReadMessage(); err2 != err1 {
		t.Fatalf("second ReadMessage = %v, want %v", err2, err1)
	}
}
