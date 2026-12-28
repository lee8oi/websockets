package websockets

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// fragFrame builds a masked client frame with explicit FIN.
func fragFrame(fin bool, opcode byte, payload []byte) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	n := len(payload)
	var ext []byte
	b1 := byte(n)
	switch {
	case n <= 125:
	case n <= 0xFFFF:
		b1 = 126
		ext = []byte{byte(n >> 8), byte(n)}
	default:
		b1 = 127
		ext = make([]byte, 8)
		for i := 0; i < 8; i++ {
			ext[7-i] = byte(n >> (8 * i))
		}
	}
	return maskFrame(b0, b1, ext, payload)
}

func TestNextReaderLargeFragmentedMessage(t *testing.T) {
	c, cc := serverConnPair(t, MaxReadMessage(1<<20))
	var want bytes.Buffer
	parts := 20
	for i := 0; i < parts; i++ {
		chunk := bytes.Repeat([]byte{byte('a' + i)}, 3000)
		want.Write(chunk)
		op := byte(opContinuation)
		if i == 0 {
			op = opBinary
		}
		if _, err := cc.conn.Write(fragFrame(i == parts-1, op, chunk)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		mt, r, err := c.NextReader()
		if err != nil {
			t.Errorf("NextReader: %v", err)
			return
		}
		if mt != BinaryMessage {
			t.Errorf("type = %d, want binary", mt)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Errorf("ReadAll: %v", err)
			return
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Errorf("streamed %d bytes, want %d", len(got), want.Len())
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestNextReaderInterleavedPing(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opText, []byte("one ")))
	cc.writeControlFrame(opPing, []byte("p1"))
	cc.conn.Write(fragFrame(false, opContinuation, []byte("two ")))
	cc.writeControlFrame(opPing, []byte("p2"))
	cc.conn.Write(fragFrame(true, opContinuation, []byte("three")))

	mt, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	if mt != TextMessage {
		t.Fatalf("type = %d", mt)
	}
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "one two three" {
		t.Fatalf("got %q err %v", got, err)
	}
	// Both pings must have been answered with pongs.
	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, want := range []string{"p1", "p2"} {
		op, p, err := cc.readMessage()
		if err != nil || op != MessageType(opPong) || string(p) != want {
			t.Fatalf("expected pong %q, got op=%d payload=%q err=%v", want, op, p, err)
		}
	}
}

func TestNextReaderSizeCap(t *testing.T) {
	c, cc := serverConnPair(t, MaxReadMessage(100))
	cc.conn.Write(fragFrame(false, opBinary, bytes.Repeat([]byte("x"), 60)))
	cc.conn.Write(fragFrame(true, opContinuation, bytes.Repeat([]byte("y"), 60)))
	_, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(r)
	var pe ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want ProtocolError for message over cap", err)
	}
	if _, _, err := c.NextReader(); !errors.As(err, &pe) {
		t.Fatalf("later NextReader = %v, want stored ProtocolError", err)
	}
}

func TestNextReaderInvalidUTF8(t *testing.T) {
	c, cc := serverConnPair(t)
	// Multi-byte rune split across fragments is fine.
	cc.conn.Write(fragFrame(false, opText, []byte{'a', 0xC3}))
	cc.conn.Write(fragFrame(true, opContinuation, []byte{0xA9, 'b'}))
	// Invalid sequence split across fragments.
	cc.conn.Write(fragFrame(false, opText, []byte{'x', 0xE2}))
	cc.conn.Write(fragFrame(true, opContinuation, []byte{0x28, 0xA1}))
	// Truncated rune at end of message.
	cc.conn.Write(fragFrame(true, opText, []byte{'z', 0xC3}))

	_, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || string(got) != "aéb" {
		t.Fatalf("split rune: got %q err %v", got, err)
	}
	for i := 0; i < 2; i++ {
		_, r, err = c.NextReader()
		if err != nil {
			t.Fatalf("NextReader %d: %v", i, err)
		}
		_, err = io.ReadAll(r)
		var pe PayloadError
		if !errors.As(err, &pe) {
			t.Fatalf("invalid UTF-8 case %d: err = %v, want PayloadError", i, err)
		}
		if i == 0 {
			// Connection closed with 1007; further reads fail.
			break
		}
	}
}

func TestNextReaderStaleAfterNewNextReader(t *testing.T) {
	c, cc := serverConnPair(t)
	cc.conn.Write(fragFrame(false, opBinary, []byte("first-")))
	cc.conn.Write(fragFrame(true, opContinuation, []byte("rest")))
	cc.writeText("second")

	_, r1, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(r1, buf); err != nil || string(buf) != "first-" {
		t.Fatalf("partial read: %q %v", buf, err)
	}
	// Move on without draining r1: remainder is discarded.
	mt, r2, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r1.Read(buf); !errors.Is(err, ErrReaderStale) {
		t.Fatalf("stale reader err = %v, want ErrReaderStale", err)
	}
	got, err := io.ReadAll(r2)
	if err != nil || mt != TextMessage || string(got) != "second" {
		t.Fatalf("second message: mt=%d got=%q err=%v", mt, got, err)
	}
	if _, err := r2.Read(buf); err != io.EOF {
		t.Fatalf("read after EOF = %v", err)
	}
}

func TestNextWriterFragmentsAndInterleavedPing(t *testing.T) {
	c, cc := serverConnPair(t)
	w, err := c.NextWriter(TextMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("hello ")); err != nil {
		t.Fatal(err)
	}
	// Control frames go out while the streamed message is open.
	if err := withTimeout(t, 2*time.Second, "Ping", c.Ping); err != nil {
		t.Fatalf("Ping during streamed message: %v", err)
	}
	if err := c.WriteMessage(TextMessage, []byte("nope")); err == nil {
		t.Fatal("WriteMessage succeeded while a streamed message was open")
	}
	if _, err := c.NextWriter(BinaryMessage); err == nil {
		t.Fatal("second NextWriter succeeded while one was open")
	}
	if _, err := w.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMessage(TextMessage, []byte("after")); err != nil {
		t.Fatalf("WriteMessage after close: %v", err)
	}

	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	type fr struct {
		fin     bool
		op      byte
		payload string
	}
	read := func() fr {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(cc.br, hdr); err != nil {
			t.Fatal(err)
		}
		n := int(hdr[1] & 0x7F)
		p := make([]byte, n)
		io.ReadFull(cc.br, p)
		return fr{hdr[0]&0x80 != 0, hdr[0] & 0x0F, string(p)}
	}
	want := []fr{
		{false, opText, "hello "},
		{true, opPing, ""},
		{false, opContinuation, "world"},
		{true, opContinuation, ""},
		{true, opText, "after"},
	}
	for i, wf := range want {
		got := read()
		if got.fin != wf.fin || got.op != wf.op || (wf.op != opPing && got.payload != wf.payload) {
			t.Fatalf("frame %d = %+v, want %+v", i, got, wf)
		}
	}
}

func TestNextWriterSizeCapAndClientMasking(t *testing.T) {
	c, _ := serverConnPair(t, MaxWriteMessage(10))
	w, err := c.NextWriter(BinaryMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("123456")); err == nil {
		t.Fatal("write exceeding maxWrite succeeded")
	}
	w.Close()

	// Client side: fragments must be masked and readable by the server.
	srv, results := startEchoServer(t)
	cl, err := ClientDial("ws"+srv.URL[len("http"):]+"/ws", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cw, err := cl.NextWriter(TextMessage)
	if err != nil {
		t.Fatal(err)
	}
	cw.Write([]byte("cli"))
	cw.Write([]byte("ent"))
	cw.Close()
	select {
	case v := <-results:
		if v != 6 {
			t.Fatalf("server got %v, want length 6", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive client streamed message")
	}
}
