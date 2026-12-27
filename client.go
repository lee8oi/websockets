package websockets

// client.go implements the client side of RFC 6455 over a raw URL
// dial. It exists for tests and local tooling (e.g. exercising a
// locally running or deployed server); the production
// server uses only the Upgrade path.

import (
	"bufio"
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
func ClientDial(rawURL string, timeout time.Duration, opts ...Option) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	switch u.Scheme {
	case "ws":
		if !strings.Contains(host, ":") {
			host += ":80"
		}
	case "http":
		if !strings.Contains(host, ":") {
			host += ":80"
		}
	case "wss", "https":
		return nil, errors.New("websockets: ClientDial does not support TLS; use ClientDialTLS")
	default:
		return nil, ErrScheme
	}
	nc, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return nil, err
	}
	return ClientHandshake(nc, u, opts...)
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
func ClientDialTLS(rawURL string, timeout time.Duration, cfg *tls.Config, opts ...Option) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "wss", "https":
	default:
		return nil, errors.New("websockets: ClientDialTLS requires a wss:// or https:// URL")
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	nc, err := net.DialTimeout("tcp", host, timeout)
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
	return ClientHandshake(tls.Client(nc, cfg), u, opts...)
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

	br := bufio.NewReader(nc)
	line, err := readHTTPHeaderLine(br)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if !strings.Contains(line, "101") {
		nc.Close()
		return nil, HandshakeError{"unexpected response: " + strings.TrimSpace(line)}
	}
	var accept, connection string
	var subproto []string
	for {
		line, err = readHTTPHeaderLine(br)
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
		case strings.HasPrefix(lower, "sec-websocket-protocol:"):
			subproto = append(subproto, strings.TrimSpace(line[len("Sec-WebSocket-Protocol:"):]))
		}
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
	c := newConn(nc, br, cfg.maxRead, cfg.maxWrite)
	c.client = true
	c.subprotocol = sub
	return c, nil
}

// readHTTPHeaderLine reads one CRLF-terminated header line.
func readHTTPHeaderLine(br *bufio.Reader) (string, error) {
	s, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(s, "\r\n") {
		return "", HandshakeError{"malformed header line"}
	}
	return s, nil
}

// ClientSendMessage writes one masked text message. Conn methods may
// be used directly as well; this is a convenience wrapper for tests.
func ClientSendMessage(c *Conn, text string) error {
	return c.withWrite(func() ([]byte, error) {
		return clientDataFrame(opText, []byte(text)), nil
	})
}
