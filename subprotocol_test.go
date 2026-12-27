package websockets

// Tests for Sec-WebSocket-Protocol negotiation (RFC 6455 §1.9/§4.2.2):
// server preference order, offer parsing (multi-line, comma-separated,
// empty entries, case sensitivity), strict vs non-strict miss, client
// echo validation, and constructor-time name validation.

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// subprotoServer runs Upgrade with the given options and records the
// server-side Subprotocol() value (got) or the handshake error (errc).
func subprotoServer(t *testing.T, opts ...Option) (*httptest.Server, chan string, chan error) {
	t.Helper()
	got := make(chan string, 1)
	errc := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, opts...)
		if err != nil {
			errc <- err
			return
		}
		got <- conn.Subprotocol()
		conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv, got, errc
}

// rawOfferDial performs a raw handshake against rawURL with the
// given extra header lines (each without CRLF) and returns the
// status line plus the trimmed response header lines. The caller
// owns the returned connection (closed via t.Cleanup).
func rawOfferDial(t *testing.T, rawURL string, extra []string) (string, []string) {
	t.Helper()
	host := strings.TrimPrefix(strings.TrimPrefix(rawURL, "ws://"), "http://")
	var kb [16]byte
	if _, err := rand.Read(kb[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(kb[:])
	req := "GET /ws HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n"
	for _, h := range extra {
		req += h + "\r\n"
	}
	req += "\r\n"
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.Dial("tcp", host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	var headers []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
		headers = append(headers, strings.TrimSpace(line))
	}
	return strings.TrimSpace(status), headers
}

// respHeader returns the value of the named response header, if present.
func respHeader(headers []string, name string) (string, bool) {
	prefix := strings.ToLower(name) + ":"
	for _, h := range headers {
		if strings.HasPrefix(strings.ToLower(h), prefix) {
			return strings.TrimSpace(h[len(name)+1:]), true
		}
	}
	return "", false
}

// dialCanned performs ClientHandshake over a pipe whose server side
// replies with a canned 101 carrying the given extra header lines
// (each without CRLF), after parsing the client's key.
func dialCanned(t *testing.T, offer []string, extraHeaders []string) (*Conn, error) {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		var key string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
				key = strings.TrimSpace(line[len("sec-websocket-key:"):])
			}
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n"
		for _, h := range extraHeaders {
			resp += h + "\r\n"
		}
		resp += "\r\n"
		server.Write([]byte(resp))
	}()
	u, err := url.Parse("ws://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	var opts []Option
	if len(offer) > 0 {
		opts = append(opts, Subprotocols(offer...))
	}
	return ClientHandshake(client, u, opts...)
}

// wsURL converts an httptest http:// URL to ws://.
func wsURL(srv *httptest.Server) string {
	return strings.Replace(srv.URL, "http://", "ws://", 1)
}

func TestSubprotocolNegotiatedBothEnds(t *testing.T) {
	srv, got, errc := subprotoServer(t, Subprotocols("chat", "superchat"))
	c, err := ClientDial(wsURL(srv), 3*time.Second, Subprotocols("chat"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if gotSub := c.Subprotocol(); gotSub != "chat" {
		t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "chat")
	}
	select {
	case srvSub := <-got:
		if srvSub != "chat" {
			t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "chat")
		}
	case err := <-errc:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolServerPreferenceOrder(t *testing.T) {
	t.Run("server order wins", func(t *testing.T) {
		srv, got, errc := subprotoServer(t, Subprotocols("b", "a"))
		c, err := ClientDial(wsURL(srv), 3*time.Second, Subprotocols("a", "b"))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if gotSub := c.Subprotocol(); gotSub != "b" {
			t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "b")
		}
		select {
		case srvSub := <-got:
			if srvSub != "b" {
				t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "b")
			}
		case err := <-errc:
			t.Fatalf("server upgrade: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("handler never finished")
		}
	})
	t.Run("first offered server pick", func(t *testing.T) {
		srv, got, errc := subprotoServer(t, Subprotocols("a", "b"))
		c, err := ClientDial(wsURL(srv), 3*time.Second, Subprotocols("b"))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if gotSub := c.Subprotocol(); gotSub != "b" {
			t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "b")
		}
		select {
		case srvSub := <-got:
			if srvSub != "b" {
				t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "b")
			}
		case err := <-errc:
			t.Fatalf("server upgrade: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("handler never finished")
		}
	})
}

func TestSubprotocolOfferParsing(t *testing.T) {
	t.Run("comma-separated", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, Subprotocols("b"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: a, b"})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		v, ok := respHeader(headers, "Sec-WebSocket-Protocol")
		if !ok || v != "b" {
			t.Fatalf("Sec-WebSocket-Protocol = %q (present=%v), want %q", v, ok, "b")
		}
	})
	t.Run("multi-line", func(t *testing.T) {
		// The server must see BOTH lines (r.Header.Values, not Get):
		// only the second line carries the server's protocol.
		srv, _, _ := subprotoServer(t, Subprotocols("y"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{
			"Sec-WebSocket-Protocol: x",
			"Sec-WebSocket-Protocol: y",
		})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		v, ok := respHeader(headers, "Sec-WebSocket-Protocol")
		if !ok || v != "y" {
			t.Fatalf("Sec-WebSocket-Protocol = %q (present=%v), want %q", v, ok, "y")
		}
	})
	t.Run("empty entries skipped", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, Subprotocols("b"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: a,,b,"})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		v, ok := respHeader(headers, "Sec-WebSocket-Protocol")
		if !ok || v != "b" {
			t.Fatalf("Sec-WebSocket-Protocol = %q (present=%v), want %q", v, ok, "b")
		}
	})
	t.Run("only empties never match", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, Subprotocols("a"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: ,,"})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		if v, ok := respHeader(headers, "Sec-WebSocket-Protocol"); ok {
			t.Fatalf("unexpected Sec-WebSocket-Protocol: %q", v)
		}
	})
	t.Run("only empties strict is no-overlap", func(t *testing.T) {
		srv, _, errc := subprotoServer(t, Subprotocols("a"), RequireSubprotocol())
		status, _ := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: ,,"})
		if !strings.Contains(status, "400") {
			t.Fatalf("status = %q, want 400", status)
		}
		select {
		case <-errc:
		case <-time.After(3 * time.Second):
			t.Fatal("handler never finished")
		}
	})
	t.Run("case-sensitive", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, Subprotocols("chat"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: Chat"})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		if v, ok := respHeader(headers, "Sec-WebSocket-Protocol"); ok {
			t.Fatalf("case-mismatched offer matched: %q", v)
		}
	})
	t.Run("case-sensitive positive control", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, Subprotocols("chat"))
		status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: chat"})
		if !strings.Contains(status, "101") {
			t.Fatalf("status = %q, want 101", status)
		}
		v, ok := respHeader(headers, "Sec-WebSocket-Protocol")
		if !ok || v != "chat" {
			t.Fatalf("Sec-WebSocket-Protocol = %q (present=%v), want %q", v, ok, "chat")
		}
	})
}

func TestSubprotocolStrictNoOverlap(t *testing.T) {
	srv, _, errc := subprotoServer(t, Subprotocols("a"), RequireSubprotocol())
	status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: b"})
	if !strings.Contains(status, "400") {
		t.Fatalf("status = %q, want 400", status)
	}
	if strings.Contains(status, "101") {
		t.Fatal("strict miss upgraded the connection")
	}
	if v, ok := respHeader(headers, "Sec-WebSocket-Protocol"); ok {
		t.Fatalf("unexpected Sec-WebSocket-Protocol on 400: %q", v)
	}
	select {
	case err := <-errc:
		if _, ok := err.(HandshakeError); !ok {
			t.Fatalf("server err = %T (%v), want HandshakeError", err, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolNonStrictNoOverlap(t *testing.T) {
	srv, got, errc := subprotoServer(t, Subprotocols("a"))
	c, err := ClientDial(wsURL(srv), 3*time.Second, Subprotocols("b"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if gotSub := c.Subprotocol(); gotSub != "" {
		t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "")
	}
	select {
	case srvSub := <-got:
		if srvSub != "" {
			t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "")
		}
	case err := <-errc:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolServerListEmpty(t *testing.T) {
	srv, _, _ := subprotoServer(t)
	// Header-level: 101 must carry no Sec-WebSocket-Protocol even
	// though the client offered protocols.
	status, headers := rawOfferDial(t, wsURL(srv), []string{"Sec-WebSocket-Protocol: a, b"})
	if !strings.Contains(status, "101") {
		t.Fatalf("status = %q, want 101", status)
	}
	if v, ok := respHeader(headers, "Sec-WebSocket-Protocol"); ok {
		t.Fatalf("unexpected Sec-WebSocket-Protocol: %q", v)
	}
	// End-to-end: an offered-but-unanswered dial succeeds with "".
	got, errc := make(chan string, 1), make(chan error, 1)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r)
		if err != nil {
			errc <- err
			return
		}
		got <- conn.Subprotocol()
		conn.Close()
	}))
	defer srv2.Close()
	c, err := ClientDial(wsURL(srv2), 3*time.Second, Subprotocols("x"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if gotSub := c.Subprotocol(); gotSub != "" {
		t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "")
	}
	select {
	case srvSub := <-got:
		if srvSub != "" {
			t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "")
		}
	case err := <-errc:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolRequireWithoutListIsNoOp(t *testing.T) {
	srv, got, errc := subprotoServer(t, RequireSubprotocol())
	status, _ := rawOfferDial(t, wsURL(srv), nil)
	if !strings.Contains(status, "101") {
		t.Fatalf("status = %q, want 101 (RequireSubprotocol with no list is a no-op)", status)
	}
	select {
	case srvSub := <-got:
		if srvSub != "" {
			t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "")
		}
	case err := <-errc:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolDialRequireSubprotocolNoOp(t *testing.T) {
	srv, got, errc := subprotoServer(t)
	c, err := ClientDial(wsURL(srv), 3*time.Second,
		Subprotocols("x"), RequireSubprotocol())
	if err != nil {
		t.Fatalf("dial with RequireSubprotocol() must succeed (no-op on dial): %v", err)
	}
	defer c.Close()
	if gotSub := c.Subprotocol(); gotSub != "" {
		t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "")
	}
	select {
	case srvSub := <-got:
		if srvSub != "" {
			t.Fatalf("server Subprotocol() = %q, want %q", srvSub, "")
		}
	case err := <-errc:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
	}
}

func TestSubprotocolClientRejectsUnofferedEcho(t *testing.T) {
	_, err := dialCanned(t, []string{"chat"}, []string{"Sec-WebSocket-Protocol: superchat"})
	if err == nil {
		t.Fatal("client accepted an unoffered subprotocol echo")
	}
	if _, ok := err.(HandshakeError); !ok {
		t.Fatalf("err = %T (%v), want HandshakeError", err, err)
	}
}

func TestSubprotocolClientRejectsMultiValueEcho(t *testing.T) {
	t.Run("comma-separated value", func(t *testing.T) {
		_, err := dialCanned(t, []string{"chat"},
			[]string{"Sec-WebSocket-Protocol: chat, superchat"})
		if err == nil {
			t.Fatal("client accepted a comma-separated echo")
		}
		if _, ok := err.(HandshakeError); !ok {
			t.Fatalf("err = %T (%v), want HandshakeError", err, err)
		}
	})
	t.Run("repeated header line", func(t *testing.T) {
		_, err := dialCanned(t, []string{"chat"}, []string{
			"Sec-WebSocket-Protocol: chat",
			"Sec-WebSocket-Protocol: chat",
		})
		if err == nil {
			t.Fatal("client accepted a repeated Sec-WebSocket-Protocol header")
		}
		if _, ok := err.(HandshakeError); !ok {
			t.Fatalf("err = %T (%v), want HandshakeError", err, err)
		}
	})
	t.Run("case-mismatched echo", func(t *testing.T) {
		_, err := dialCanned(t, []string{"Chat"},
			[]string{"Sec-WebSocket-Protocol: chat"})
		if err == nil {
			t.Fatal("client accepted a case-mismatched echo")
		}
		if _, ok := err.(HandshakeError); !ok {
			t.Fatalf("err = %T (%v), want HandshakeError", err, err)
		}
	})
	t.Run("echo with nothing offered", func(t *testing.T) {
		_, err := dialCanned(t, nil, []string{"Sec-WebSocket-Protocol: chat"})
		if err == nil {
			t.Fatal("client accepted an echo when nothing was offered")
		}
		if _, ok := err.(HandshakeError); !ok {
			t.Fatalf("err = %T (%v), want HandshakeError", err, err)
		}
	})
}

func TestSubprotocolClientAbsentEchoSucceeds(t *testing.T) {
	c, err := dialCanned(t, []string{"chat"}, nil)
	if err != nil {
		t.Fatalf("offered but unanswered dial must succeed: %v", err)
	}
	defer c.Close()
	if gotSub := c.Subprotocol(); gotSub != "" {
		t.Fatalf("client Subprotocol() = %q, want %q", gotSub, "")
	}
}

func TestSubprotocolsPanicsOnInvalidName(t *testing.T) {
	for _, name := range []string{"", "has space", "has,comma", "has\"quote", "tab\there", "ctl\x00chr"} {
		t.Run(strconv.Quote(name), func(t *testing.T) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("Subprotocols(%q) did not panic", name)
				}
				msg := fmt.Sprint(r)
				if !strings.Contains(msg, strconv.Quote(name)) {
					t.Fatalf("panic %q does not name offending value %q", msg, name)
				}
			}()
			_ = Subprotocols(name)
		})
	}
}

func TestSubprotocolsValidNamesAccepted(t *testing.T) {
	for _, name := range []string{"chat", "v2.1", "SuperChat-2", "a!#$%&'*+-.^_`|~0"} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Subprotocols(%q) panicked: %v", name, r)
				}
			}()
			_ = Subprotocols(name)
		})
	}
}
