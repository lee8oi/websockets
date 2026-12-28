package websockets

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// rawServer listens on addr (or 127.0.0.1:0 when empty) and runs fn
// for each accepted connection after reading the client's handshake
// request. fn receives the request's Sec-WebSocket-Key.
func rawServer(t *testing.T, addr string, fn func(nc net.Conn, key string)) string {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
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
				fn(nc, key)
			}()
		}
	}()
	return ln.Addr().String()
}

func acceptFor(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func respondWith(resp func(key string) string) func(net.Conn, string) {
	return func(nc net.Conn, key string) {
		nc.Write([]byte(resp(key)))
		time.Sleep(500 * time.Millisecond)
	}
}

func TestClientRejectsBadStatusLine(t *testing.T) {
	for _, status := range []string{
		"HTTP/1.1 201 Created 101",
		"HTTP/1.1 1010 Weird",
		"HTTP/1.0 101 Switching Protocols",
		"HTTP/1.1 200 OK",
	} {
		addr := rawServer(t, "", respondWith(func(k string) string {
			return status + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n"
		}))
		c, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
		if err == nil {
			c.Close()
			t.Errorf("status %q: dial succeeded, want HandshakeError", status)
			continue
		}
		var he HandshakeError
		if !errors.As(err, &he) {
			t.Errorf("status %q: err = %v, want HandshakeError", status, err)
		}
	}
}

func TestClientRequiresUpgradeHeader(t *testing.T) {
	for name, up := range map[string]string{
		"missing": "",
		"wrong":   "Upgrade: h2c\r\n",
	} {
		addr := rawServer(t, "", respondWith(func(k string) string {
			return "HTTP/1.1 101 Switching Protocols\r\n" + up + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n"
		}))
		c, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
		if err == nil {
			c.Close()
			t.Errorf("%s Upgrade header: dial succeeded, want HandshakeError", name)
			continue
		}
		var he HandshakeError
		if !errors.As(err, &he) {
			t.Errorf("%s Upgrade header: err = %v, want HandshakeError", name, err)
		}
	}
	// Token lists are accepted, case-insensitively.
	addr := rawServer(t, "", respondWith(func(k string) string {
		return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n"
	}))
	c, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
	if err != nil {
		t.Fatalf("valid response with token list: %v", err)
	}
	c.Close()
}

func TestDialTimeoutCoversHandshake(t *testing.T) {
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		time.Sleep(3 * time.Second) // accept, never answer
	})
	start := time.Now()
	_, err := ClientDial("ws://"+addr+"/ws", 200*time.Millisecond)
	if err == nil {
		t.Fatal("dial to silent server succeeded")
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("dial returned after %v, want about 200ms", el)
	}
}

func TestDialDeadlineClearedAfterHandshake(t *testing.T) {
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		nc.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(key) + "\r\n\r\n"))
		time.Sleep(600 * time.Millisecond) // answer the read only after the dial timeout
		nc.Write([]byte{0x81, 2, 'o', 'k'})
		time.Sleep(500 * time.Millisecond)
	})
	c, err := ClientDial("ws://"+addr+"/ws", 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, data, err := c.ReadMessage()
	if err != nil || string(data) != "ok" {
		t.Fatalf("read after dial timeout elapsed: data=%q err=%v (handshake deadline not cleared?)", data, err)
	}
}

func TestDialAddrDefaultPorts(t *testing.T) {
	cases := []struct{ raw, def, want string }{
		{"ws://[::1]/ws", "80", "[::1]:80"},
		{"ws://[::1]:9000/ws", "80", "[::1]:9000"},
		{"wss://[2001:db8::1]/ws", "443", "[2001:db8::1]:443"},
		{"ws://localhost/ws", "80", "localhost:80"},
		{"ws://localhost:8080/ws", "80", "localhost:8080"},
		{"ws://127.0.0.1/ws", "80", "127.0.0.1:80"},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := dialAddr(u, tc.def); got != tc.want {
			t.Errorf("dialAddr(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestDialIPv6DefaultPort(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	ln.Close()
	ln80, err := net.Listen("tcp", "[::1]:80")
	if err != nil {
		t.Skip("cannot listen on [::1]:80:", err)
	}
	ln80.Close()
	rawServer(t, "[::1]:80", respondWith(func(k string) string {
		return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n"
	}))
	c, err := ClientDial("ws://[::1]/ws", 2*time.Second)
	if err != nil {
		t.Fatalf("ws://[::1]/ws: %v", err)
	}
	c.Close()
}

func TestClientHandshakeHeaderLimits(t *testing.T) {
	// One overlong header line with no CRLF.
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		nc.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nX-Big: "))
		chunk := strings.Repeat("x", 64<<10)
		for i := 0; i < 4; i++ {
			if _, err := nc.Write([]byte(chunk)); err != nil {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	})
	_, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
	var he HandshakeError
	if !errors.As(err, &he) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("overlong header line: err = %v, want 'too long' HandshakeError", err)
	}

	// Many modest lines exceeding the total limit.
	addr = rawServer(t, "", func(nc net.Conn, key string) {
		nc.Write([]byte("HTTP/1.1 101 Switching Protocols\r\n"))
		line := "X-Pad: " + strings.Repeat("y", 1000) + "\r\n"
		for i := 0; i < 100; i++ {
			if _, err := nc.Write([]byte(line)); err != nil {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	})
	_, err = ClientDial("ws://"+addr+"/ws", 2*time.Second)
	if !errors.As(err, &he) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized headers: err = %v, want 'too large' HandshakeError", err)
	}
}

func TestClientHandshakePreservesFollowingFrame(t *testing.T) {
	addr := rawServer(t, "", func(nc net.Conn, key string) {
		// Response and first frame in a single write.
		nc.Write(append([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+acceptFor(key)+"\r\n\r\n"), 0x81, 5, 'h', 'e', 'l', 'l', 'o'))
		time.Sleep(500 * time.Millisecond)
	})
	c, err := ClientDial("ws://"+addr+"/ws", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, data, err := c.ReadMessage()
	if err != nil || string(data) != "hello" {
		t.Fatalf("frame sent with handshake: data=%q err=%v", data, err)
	}
}
