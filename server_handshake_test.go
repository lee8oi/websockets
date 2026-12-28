package websockets

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rawUpgrade sends a raw upgrade request with the given HTTP version
// and key and returns the response status line.
func rawUpgrade(t *testing.T, srvURL, version, key string) string {
	t.Helper()
	host := strings.TrimPrefix(srvURL, "http://")
	nc, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	fmt.Fprintf(nc, "GET /ws %s\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", version, host, key)
	nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(nc).ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	return strings.TrimSpace(line)
}

func upgradeServer(t *testing.T, wrap func(http.ResponseWriter) http.ResponseWriter) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wrap != nil {
			w = wrap(w)
		}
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
	t.Cleanup(srv.Close)
	return srv
}

const sampleKey = "dGhlIHNhbXBsZSBub25jZQ=="

func TestServerRejectsBadKey(t *testing.T) {
	srv := upgradeServer(t, nil)
	for _, key := range []string{
		"k",
		"not base64!!",
		base64.StdEncoding.EncodeToString([]byte("short")),
		base64.StdEncoding.EncodeToString(make([]byte, 17)),
		base64.RawStdEncoding.EncodeToString(make([]byte, 16)), // unpadded
	} {
		if got := rawUpgrade(t, srv.URL, "HTTP/1.1", key); !strings.Contains(got, " 400 ") {
			t.Errorf("key %q: status %q, want 400", key, got)
		}
	}
	if got := rawUpgrade(t, srv.URL, "HTTP/1.1", sampleKey); !strings.Contains(got, " 101 ") {
		t.Errorf("valid key: status %q, want 101", got)
	}
}

func TestServerRejectsHTTP10(t *testing.T) {
	srv := upgradeServer(t, nil)
	if got := rawUpgrade(t, srv.URL, "HTTP/1.0", sampleKey); !strings.Contains(got, " 400 ") {
		t.Errorf("HTTP/1.0 upgrade: status %q, want 400", got)
	}
}

// wrappedWriter hides the underlying writer behind Unwrap, like
// typical middleware response wrappers.
type wrappedWriter struct {
	http.ResponseWriter
}

func (w *wrappedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestUpgradeThroughWrappedResponseWriter(t *testing.T) {
	srv := upgradeServer(t, func(w http.ResponseWriter) http.ResponseWriter {
		return &wrappedWriter{ResponseWriter: w}
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	if err := cc.writeText("hi"); err != nil {
		t.Fatal(err)
	}
	cc.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, data, err := cc.readMessage()
	if err != nil || string(data) != "hi" {
		t.Fatalf("echo through wrapped writer: data=%q err=%v", data, err)
	}
}

// plainWriter implements neither Hijacker nor Unwrap.
type plainWriter struct {
	http.ResponseWriter
}

func TestUpgradeWithoutHijackerKeepsError(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", sampleKey)
	_, err := Upgrade(&plainWriter{rec}, req)
	var he HandshakeError
	if !errors.As(err, &he) || !strings.Contains(err.Error(), "Hijacker") {
		t.Fatalf("err = %v, want Hijacker HandshakeError", err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}
