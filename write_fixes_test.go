package websockets

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// serverConnPair upgrades a test server connection and returns the
// server-side *Conn plus the raw test client on the other end.
func serverConnPair(t *testing.T, opts ...Option) (*Conn, *testClient) {
	t.Helper()
	ch := make(chan *Conn, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, opts...)
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
		// Keep the handler alive until the test ends so net/http
		// does not close the hijacked connection early.
		<-release
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	cc := mustDial(t, srv.URL)
	t.Cleanup(func() { cc.conn.Close() })
	select {
	case c := <-ch:
		if c == nil {
			t.Fatal("upgrade failed")
		}
		t.Cleanup(func() { c.Close() })
		return c, cc
	case <-time.After(2 * time.Second):
		t.Fatal("upgrade did not complete")
	}
	return nil, nil
}

// withTimeout runs fn and fails the test if it does not return in d.
func withTimeout(t *testing.T, d time.Duration, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("%s did not return within %v (deadlock?)", what, d)
	}
	return nil
}

func TestOversizeWriteReturnsErrorAndKeepsConnection(t *testing.T) {
	c, cc := serverConnPair(t)
	err := withTimeout(t, 2*time.Second, "oversize WriteMessage", func() error {
		return c.WriteMessage(TextMessage, make([]byte, defaultMaxMessage+1))
	})
	if err == nil {
		t.Fatal("oversize WriteMessage returned nil error")
	}
	if errors.Is(err, ErrClosed) {
		t.Fatalf("oversize WriteMessage closed the connection: %v", err)
	}
	if err := withTimeout(t, 2*time.Second, "later WriteMessage", func() error {
		return c.WriteMessage(TextMessage, []byte("still open"))
	}); err != nil {
		t.Fatalf("write after oversize write: %v", err)
	}
	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, data, err := cc.readMessage()
	if err != nil {
		t.Fatalf("peer read: %v", err)
	}
	if mt != TextMessage || string(data) != "still open" {
		t.Fatalf("peer got (%d, %q), want the later message", mt, data)
	}
	// Control writes must not be stuck on a lock either.
	if err := withTimeout(t, 2*time.Second, "Ping", c.Ping); err != nil {
		t.Fatalf("Ping after oversize write: %v", err)
	}
}

func TestBadWriteOpcodeReturnsErrorWithoutClose(t *testing.T) {
	c, cc := serverConnPair(t)
	for _, mt := range []MessageType{0, MessageType(opPing), MessageType(opClose), 3} {
		err := withTimeout(t, 2*time.Second, "bad-opcode WriteMessage", func() error {
			return c.WriteMessage(mt, []byte("x"))
		})
		if err == nil {
			t.Fatalf("WriteMessage(%d) returned nil error", mt)
		}
	}
	if err := c.WriteMessage(TextMessage, []byte("ok")); err != nil {
		t.Fatalf("write after bad opcode: %v", err)
	}
	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, data, err := cc.readMessage()
	if err != nil {
		t.Fatalf("peer read: %v", err)
	}
	if got != TextMessage || string(data) != "ok" {
		t.Fatalf("peer got (%d, %q), want the text message and no close frame", got, data)
	}
}
