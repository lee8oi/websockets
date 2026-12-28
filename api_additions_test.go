package websockets

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMaxReadWriteMessageOptions(t *testing.T) {
	// Server defaults: 16 KiB read, 1 MiB write.
	check := func(t *testing.T, opts []Option, wantRead, wantWrite int64) {
		t.Helper()
		c, _ := serverConnPair(t, opts...)
		if c.maxRead != wantRead || c.maxWrite != wantWrite {
			t.Fatalf("maxRead=%d maxWrite=%d, want %d/%d", c.maxRead, c.maxWrite, wantRead, wantWrite)
		}
	}
	check(t, nil, defaultMaxRead, defaultMaxMessage)
	check(t, []Option{MaxMessage(1000)}, 1000, 1000)
	check(t, []Option{MaxMessage(0)}, defaultMaxRead, defaultMaxMessage)
	check(t, []Option{MaxReadMessage(2000)}, 2000, defaultMaxMessage)
	check(t, []Option{MaxWriteMessage(3000)}, defaultMaxRead, 3000)
	check(t, []Option{MaxReadMessage(-1), MaxWriteMessage(0)}, defaultMaxRead, defaultMaxMessage)
	check(t, []Option{MaxMessage(1000), MaxReadMessage(2000)}, 2000, 1000)
	check(t, []Option{MaxReadMessage(2000), MaxMessage(1000)}, 1000, 1000)
	check(t, []Option{MaxMessage(1000), MaxWriteMessage(4000)}, 1000, 4000)

	// Client defaults: 1 MiB both ways.
	cfg := upgradeConfig{maxRead: defaultMaxMessage, maxWrite: defaultMaxMessage}
	MaxReadMessage(123)(&cfg)
	if cfg.maxRead != 123 || cfg.maxWrite != defaultMaxMessage {
		t.Fatalf("client MaxReadMessage: %d/%d", cfg.maxRead, cfg.maxWrite)
	}
}

func TestMaxWriteMessageEnforced(t *testing.T) {
	c, _ := serverConnPair(t, MaxWriteMessage(4), MaxReadMessage(1<<20))
	if err := c.WriteMessage(TextMessage, []byte("12345")); err == nil {
		t.Fatal("write above MaxWriteMessage succeeded")
	}
	if err := c.WriteMessage(TextMessage, []byte("1234")); err != nil {
		t.Fatalf("write within MaxWriteMessage: %v", err)
	}
}

func TestSetIdleRefreshConcurrent(t *testing.T) {
	c, cc := serverConnPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			c.SetIdleRefresh(time.Duration(i) * time.Millisecond)
		}
	}()
	for i := 0; i < 200; i++ {
		if err := cc.writeControlFrame(opPing, []byte("p")); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for i := 0; i < 200; i++ {
			cc.writeText("x")
		}
	}()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 200; i++ {
		if _, _, err := c.ReadMessage(); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	<-done
}

func TestDialContextCancelDuringHandshake(t *testing.T) {
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		time.Sleep(3 * time.Second) // accept, never answer
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := DialContext(ctx, "ws://"+addr+"/ws")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("returned after %v", el)
	}
}

func TestDialContextDeadlineDuringHandshake(t *testing.T) {
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		time.Sleep(3 * time.Second)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := DialContext(ctx, "ws://"+addr+"/ws")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestDialContextSuccessAndCancelAfter(t *testing.T) {
	srv := upgradeServer(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := DialContext(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel() // must not affect the established connection
	time.Sleep(50 * time.Millisecond)
	if err := c.WriteMessage(TextMessage, []byte("after")); err != nil {
		t.Fatalf("write after ctx cancel: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, data, err := c.ReadMessage()
	if err != nil || string(data) != "after" {
		t.Fatalf("echo after ctx cancel: %q %v", data, err)
	}
	if _, err := DialContext(context.Background(), "wss://example.com/"); err == nil {
		t.Fatal("DialContext accepted wss")
	}
}

func TestDialTLSContextCancel(t *testing.T) {
	// TLS server that accepts TCP but never completes the TLS handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(3 * time.Second); nc.Close() }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = DialTLSContext(ctx, "wss://"+ln.Addr().String()+"/ws", &tls.Config{InsecureSkipVerify: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("returned after %v", el)
	}
}

func TestDialTLSContextSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		mt, data, err := c.ReadMessage()
		if err == nil {
			c.WriteMessage(mt, data)
		}
	}))
	defer srv.Close()
	u := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws"
	c, err := ClientDialTLS(u, 2*time.Second, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.WriteMessage(TextMessage, []byte("tls"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, data, err := c.ReadMessage()
	if err != nil || string(data) != "tls" {
		t.Fatalf("tls echo: %q %v", data, err)
	}
}
