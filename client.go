package websockets

// client.go implements the client side of RFC 6455 over a raw URL
// dial. It exists for tests and local tooling (e.g. exercising a
// locally running or deployed server); the production
// server uses only the Upgrade path.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrScheme reports an unsupported URL scheme.
var ErrScheme = errors.New("websockets: URL scheme must be ws or wss")

// Origin sets the Origin request header sent by the dial paths
// (ClientDial, ClientDialTLS, ClientHandshake) when non-empty; an
// empty string emits no header. The value is otherwise passed
// through verbatim — no URL parsing (it is client-controlled data).
//
// The value is validated AT CONSTRUCTION: it must not contain CR,
// LF, TAB or any other control character (byte < 0x20 or 0x7f) — a
// line break would slip extra headers into the request — and an
// invalid value panics naming the offending value.
//
// On Upgrade this is a documented no-op: Origin is a request header
// the SERVER checks (AllowOrigins / CheckOrigin), not one the
// server sets.
func Origin(origin string) Option {
	for i := 0; i < len(origin); i++ {
		if b := origin[i]; b < 0x20 || b == 0x7f {
			panic("websockets: Origin: invalid origin value " + strconv.Quote(origin))
		}
	}
	return func(c *upgradeConfig) { c.origin = origin }
}

// ClientDial connects to rawURL (ws://host/path) and performs the
// opening handshake, returning the resulting connection. The
// connection writes masked frames and reads unmasked ones, per RFC
// 6455 §5.1.
//
// ClientDial is plaintext-only (it targets local plain-HTTP testing);
// for wss:// (or https://) URLs use ClientDialTLS.
//
// opts share the package Option type with Upgrade: Subprotocols
// offers the list to the server, while server-only options
// (RequireSubprotocol) are documented no-ops on this path.
//
// timeout bounds the whole dial: TCP connect plus the opening
// handshake. Zero or negative means no timeout.
func ClientDial(rawURL string, timeout time.Duration, opts ...Option) (*Conn, error) {
	ctx, cancel := timeoutContext(timeout)
	defer cancel()
	return DialContext(ctx, rawURL, opts...)
}

// timeoutContext returns a context bounded by timeout, or an
// unbounded context when timeout is not positive.
func timeoutContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(context.Background(), timeout)
	}
	return context.WithCancel(context.Background())
}

// DialContext connects to rawURL (ws:// or http://) and performs the
// opening handshake, like ClientDial, but bounded by ctx instead of a
// timeout. Canceling ctx or reaching its deadline aborts the TCP
// dial and the handshake, and DialContext returns ctx.Err(). The
// context governs only the dial and handshake; it does not affect
// the returned connection afterwards.
//
// opts behave as in ClientDial.
func DialContext(ctx context.Context, rawURL string, opts ...Option) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "ws", "http":
	case "wss", "https":
		return nil, errors.New("websockets: DialContext does not support TLS; use DialTLSContext")
	default:
		return nil, ErrScheme
	}
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddr(u, "80"))
	if err != nil {
		return nil, err
	}
	return handshakeContext(ctx, nc, u, opts...)
}

// handshakeContext runs ClientHandshake on nc, closing nc if ctx is
// done first so a blocked handshake read or write returns promptly.
func handshakeContext(ctx context.Context, nc net.Conn, u *url.URL, opts ...Option) (*Conn, error) {
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	c, err := ClientHandshake(nc, u, opts...)
	if !stop() {
		// The cancel callback ran (or is running): ctx ended.
		if err == nil {
			c.Close()
		} else {
			nc.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c, err
}

// dialAddr returns the TCP address for u, adding the default port
// when the URL has none. IPv6 literals are handled correctly:
// u.Host "[::1]" has no port even though it contains colons.
func dialAddr(u *url.URL, defaultPort string) string {
	if _, _, err := net.SplitHostPort(u.Host); err == nil {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), defaultPort)
}

// ClientDialTLS connects to rawURL (wss://host/path or https://host/path)
// and performs the opening handshake over TLS, returning the resulting
// connection. The TLS session wraps the raw TCP connection before the
// opening handshake, so the handshake path is shared with ClientDial.
//
// When cfg is nil a default *tls.Config is used; when cfg.ServerName is
// empty it defaults to the URL's host so virtual-host routing works.
//
// opts behave as in ClientDial (server-only options are no-ops).
//
// timeout bounds the whole dial: TCP connect, TLS handshake and
// opening handshake. Zero or negative means no timeout.
func ClientDialTLS(rawURL string, timeout time.Duration, cfg *tls.Config, opts ...Option) (*Conn, error) {
	ctx, cancel := timeoutContext(timeout)
	defer cancel()
	return DialTLSContext(ctx, rawURL, cfg, opts...)
}

// DialTLSContext connects to rawURL (wss:// or https://) over TLS and
// performs the opening handshake, like ClientDialTLS, but bounded by
// ctx as described for DialContext. Canceling ctx aborts the TCP
// dial, the TLS handshake and the opening handshake.
//
// cfg and opts behave as in ClientDialTLS.
func DialTLSContext(ctx context.Context, rawURL string, cfg *tls.Config, opts ...Option) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "wss", "https":
	default:
		return nil, errors.New("websockets: ClientDialTLS requires a wss:// or https:// URL")
	}
	host := dialAddr(u, "443")
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		c2 := cfg.Clone()
		c2.ServerName = hostnameOnly(u.Host)
		cfg = c2
	}
	tc := tls.Client(nc, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		nc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return handshakeContext(ctx, tc, u, opts...)
}

// hostnameOnly strips the port from a host:port authority.
func hostnameOnly(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return authority
}

// ClientHandshake performs the client opening handshake over an
// established connection for the given URL's request path (query
// string included; a path-less URL defaults to "/").
//
// opts share the package Option type with Upgrade: Subprotocols
// offers the list and validates the server's echo against it;
// server-only options (RequireSubprotocol) are documented no-ops.
func ClientHandshake(nc net.Conn, u *url.URL, opts ...Option) (*Conn, error) {
	// Client conns keep the 1 MiB default in BOTH directions: the
	// security boundary is the SERVER's read cap (sweep B11) — our
	// client must still tolerate a full-size server frame and be
	// able to drive an oversized frame at the server for tests.
	cfg := upgradeConfig{maxRead: defaultMaxMessage, maxWrite: defaultMaxMessage}
	for _, opt := range opts {
		opt(&cfg)
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var kb [16]byte
	if _, err := rand.Read(kb[:]); err != nil {
		nc.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(kb[:])
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n"
	if len(cfg.subprotocols) > 0 {
		req += "Sec-WebSocket-Protocol: " + strings.Join(cfg.subprotocols, ", ") + "\r\n"
	}
	if cfg.origin != "" {
		req += "Origin: " + cfg.origin + "\r\n"
	}
	req += "\r\n"
	if _, err := nc.Write([]byte(req)); err != nil {
		nc.Close()
		return nil, err
	}

	hr := &handshakeReader{br: bufio.NewReader(nc)}
	line, err := hr.readLine()
	if err != nil {
		nc.Close()
		return nil, err
	}
	if err := checkStatusLine(line); err != nil {
		nc.Close()
		return nil, err
	}
	var accept, connection, upgrade string
	var subproto []string
	for {
		line, err = hr.readLine()
		if err != nil {
			nc.Close()
			return nil, err
		}
		if line == "\r\n" {
			break
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "sec-websocket-accept:"):
			accept = strings.TrimSpace(line[len("Sec-WebSocket-Accept:"):])
		case strings.HasPrefix(lower, "connection:"):
			connection = strings.TrimSpace(line[len("Connection:"):])
		case strings.HasPrefix(lower, "upgrade:"):
			upgrade = strings.TrimSpace(line[len("Upgrade:"):])
		case strings.HasPrefix(lower, "sec-websocket-protocol:"):
			subproto = append(subproto, strings.TrimSpace(line[len("Sec-WebSocket-Protocol:"):]))
		}
	}
	if !tokenList(upgrade, "websocket") {
		nc.Close()
		return nil, HandshakeError{"'Upgrade: websocket' missing in response"}
	}
	if !tokenList(connection, "upgrade") {
		nc.Close()
		return nil, HandshakeError{"'Connection: Upgrade' missing in response"}
	}
	if want := acceptKey(key); accept != want {
		nc.Close()
		return nil, HandshakeError{"Sec-WebSocket-Accept mismatch"}
	}
	// Subprotocol echo validation (RFC 6455 §4.2.2): the echo must
	// be EXACTLY ONE token and it must have been offered. An ABSENT
	// header is fine — the dial succeeds with Subprotocol()=="".
	sub := ""
	switch {
	case len(subproto) == 0:
	case len(subproto) > 1:
		nc.Close()
		return nil, HandshakeError{"multiple Sec-WebSocket-Protocol headers in response"}
	default:
		tok := subproto[0]
		if strings.Contains(tok, ",") {
			nc.Close()
			return nil, HandshakeError{"multiple subprotocols echoed: " + tok}
		}
		offered := false
		for _, o := range cfg.subprotocols {
			if o == tok {
				offered = true
				break
			}
		}
		if !offered {
			nc.Close()
			return nil, HandshakeError{"subprotocol not offered: " + tok}
		}
		sub = tok
	}
	c := newConn(nc, hr.br, cfg.maxRead, cfg.maxWrite)
	c.client = true
	c.subprotocol = sub
	return c, nil
}

// Handshake response size limits: a misbehaving server must not be
// able to make the client buffer an unbounded header.
const (
	maxHandshakeLine    = 8 << 10  // per status/header line, CRLF included
	maxHandshakeHeaders = 64 << 10 // status line plus all header lines
)

// handshakeReader reads CRLF-terminated handshake lines with bounds.
// Bytes buffered past the end of the headers stay in br, which is
// handed to the Conn.
type handshakeReader struct {
	br    *bufio.Reader
	total int
}

// readLine reads one CRLF-terminated line, failing when the line
// exceeds maxHandshakeLine or the response exceeds
// maxHandshakeHeaders.
func (h *handshakeReader) readLine() (string, error) {
	var buf []byte
	for {
		chunk, err := h.br.ReadSlice('\n')
		buf = append(buf, chunk...)
		h.total += len(chunk)
		if len(buf) > maxHandshakeLine {
			return "", HandshakeError{"handshake header line too long"}
		}
		if h.total > maxHandshakeHeaders {
			return "", HandshakeError{"handshake response headers too large"}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	s := string(buf)
	if !strings.HasSuffix(s, "\r\n") {
		return "", HandshakeError{"malformed header line"}
	}
	return s, nil
}

// checkStatusLine requires an HTTP/1.1 status line with code 101
// (RFC 6455 §4.1).
func checkStatusLine(line string) error {
	bad := HandshakeError{"unexpected response: " + strings.TrimSpace(line)}
	parts := strings.SplitN(strings.TrimSuffix(line, "\r\n"), " ", 3)
	if len(parts) < 2 || parts[0] != "HTTP/1.1" || parts[1] != "101" {
		return bad
	}
	return nil
}

// ClientSendMessage writes one masked text message. Conn methods may
// be used directly as well; this is a convenience wrapper for tests.
func ClientSendMessage(c *Conn, text string) error {
	return c.withWrite(func() ([]byte, error) {
		return clientDataFrame(opText, []byte(text)), nil
	})
}
