package websockets

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func wantTimeout(t *testing.T, err error) {
	t.Helper()
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("error = %v, want timeout", err)
	}
}

// (a) A timeout at a frame boundary is retryable: after extending the
// deadline, the next message is read correctly.
func TestFrameBoundaryTimeoutIsRetryable(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.writeText("first")
	if _, data, err := c.ReadMessage(); err != nil || string(data) != "first" {
		t.Fatalf("first ReadMessage = %q, %v", data, err)
	}
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err := c.ReadMessage()
	wantTimeout(t, err)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("timeout error = %v, want deadline exceeded", err)
	}
	cc.writeText("second")
	c.SetReadDeadline(time.Time{})
	if _, data, err := c.ReadMessage(); err != nil || string(data) != "second" {
		t.Fatalf("ReadMessage after boundary timeout = %q, %v, want %q", data, err, "second")
	}
}

// A timeout at a boundary after fully consumed control frames stays
// retryable.
func TestBoundaryTimeoutAfterControlFrameIsRetryable(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.writeControlFrame(opPing, []byte("p"))
	c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	_, _, err := c.ReadMessage()
	wantTimeout(t, err)
	cc.writeText("after")
	c.SetReadDeadline(time.Time{})
	if _, data, err := c.ReadMessage(); err != nil || string(data) != "after" {
		t.Fatalf("ReadMessage after boundary timeout = %q, %v", data, err)
	}
}

// A timeout between fragments of a fragmented message is retryable,
// and the retry continues reassembling the same message.
func TestMidMessageBoundaryTimeoutKeepsReassembly(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opText, []byte("one ")))
	c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	_, _, err := c.ReadMessage()
	wantTimeout(t, err)
	cc.conn.Write(fragFrame(false, opContinuation, []byte("two ")))
	cc.conn.Write(fragFrame(true, opContinuation, []byte("three")))
	c.SetReadDeadline(time.Time{})
	mt, data, err := c.ReadMessage()
	if err != nil || mt != TextMessage || string(data) != "one two three" {
		t.Fatalf("ReadMessage after mid-message timeout = %v %q, %v", mt, data, err)
	}
}

// Switching to NextReader after ReadMessage timed out between
// fragments streams the rest of the same message.
func TestMidMessageTimeoutThenNextReader(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opText, []byte("ab")))
	c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	_, _, err := c.ReadMessage()
	wantTimeout(t, err)
	cc.conn.Write(fragFrame(true, opContinuation, []byte("cd")))
	c.SetReadDeadline(time.Time{})
	mt, r, err := c.NextReader()
	if err != nil || mt != TextMessage {
		t.Fatalf("NextReader = %v, %v", mt, err)
	}
	b, err := io.ReadAll(r)
	if err != nil || string(b) != "abcd" {
		t.Fatalf("streamed = %q, %v, want abcd", b, err)
	}
}

// (b) A timeout after a partial frame payload is sticky.
func TestPartialPayloadTimeoutIsSticky(t *testing.T) {
	c, cc := serverConnPair(t)
	frame := maskFrame(0x82, 5, nil, []byte("hello"))
	// Header plus two payload bytes, then stall.
	cc.conn.Write(frame[:len(frame)-3])
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _, err1 := c.ReadMessage()
	wantTimeout(t, err1)
	cc.conn.Write(frame[len(frame)-3:])
	c.SetReadDeadline(time.Time{})
	if _, _, err2 := c.ReadMessage(); err2 != err1 {
		t.Fatalf("second ReadMessage = %v, want stored %v", err2, err1)
	}
}

// NextReader: boundary timeout is retryable.
func TestNextReaderBoundaryTimeoutIsRetryable(t *testing.T) {
	c, cc := serverConnPair(t)
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err := c.NextReader()
	wantTimeout(t, err)
	cc.writeText("hello")
	c.SetReadDeadline(time.Time{})
	mt, r, err := c.NextReader()
	if err != nil || mt != TextMessage {
		t.Fatalf("NextReader after boundary timeout = %v, %v", mt, err)
	}
	b, err := io.ReadAll(r)
	if err != nil || string(b) != "hello" {
		t.Fatalf("streamed = %q, %v", b, err)
	}
}

// NextReader: partial header timeout is sticky.
func TestNextReaderPartialHeaderTimeoutIsSticky(t *testing.T) {
	c, cc := serverConnPair(t)
	frame := maskFrame(0x81, 5, nil, []byte("hello"))
	cc.conn.Write(frame[:1])
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _, err1 := c.NextReader()
	wantTimeout(t, err1)
	cc.conn.Write(frame[1:])
	c.SetReadDeadline(time.Time{})
	if _, _, err2 := c.NextReader(); err2 != err1 {
		t.Fatalf("second NextReader = %v, want stored %v", err2, err1)
	}
}

// Streaming reader: a timeout between fragments is retryable and the
// same reader continues; a timeout inside a payload is sticky.
func TestStreamReaderTimeouts(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opBinary, []byte("one")))
	_, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != "one" {
		t.Fatalf("first chunk = %q, %v", buf[:n], err)
	}
	c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	_, err = r.Read(buf)
	wantTimeout(t, err)
	cc.conn.Write(fragFrame(true, opContinuation, []byte("two")))
	c.SetReadDeadline(time.Time{})
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "two" {
		t.Fatalf("after between-fragment timeout = %q, %v", buf[:n], err)
	}
	if _, err := r.Read(buf); err != io.EOF {
		t.Fatalf("end = %v, want EOF", err)
	}

	c2, cc2 := serverConnPair(t)
	frame := fragFrame(true, opBinary, []byte("hello"))
	cc2.conn.Write(frame[:len(frame)-3])
	_, r2, err := c2.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err1 := r2.Read(buf)
	wantTimeout(t, err1)
	cc2.conn.Write(frame[len(frame)-3:])
	c2.SetReadDeadline(time.Time{})
	if _, err2 := r2.Read(buf); err2 != err1 {
		t.Fatalf("retry after partial payload timeout = %v, want stored %v", err2, err1)
	}
	if _, _, err3 := c2.NextReader(); err3 != err1 {
		t.Fatalf("NextReader after partial payload timeout = %v, want stored %v", err3, err1)
	}
}

// Discarding an unread streamed message: a timeout at a boundary is
// retryable, and the next call finishes discarding.
func TestRetireReaderBoundaryTimeoutIsRetryable(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opBinary, []byte("one")))
	if _, _, err := c.NextReader(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	_, _, err := c.ReadMessage()
	wantTimeout(t, err)
	cc.conn.Write(fragFrame(true, opContinuation, []byte("two")))
	cc.writeText("next")
	c.SetReadDeadline(time.Time{})
	if _, data, err := c.ReadMessage(); err != nil || string(data) != "next" {
		t.Fatalf("ReadMessage after discard timeout = %q, %v, want next", data, err)
	}
}
