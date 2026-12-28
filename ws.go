// Package websockets implements the server side of RFC 6455 (The WebSocket
// Protocol) using only the Go standard library.
//
// It intentionally supports a focused subset: text and
// binary messages, ping/pong keepalive, the close handshake, and
// read/write deadlines. Compression extensions are not negotiated.
package websockets

import (
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// MessageType identifies a complete data message, mirroring the RFC
// 6455 opcodes for complete (unfragmented or reassembled) messages.
type MessageType int

// Message types returned by ReadMessage and accepted by WriteMessage.
const (
	TextMessage   MessageType = 1
	BinaryMessage MessageType = 2
)

// Frame opcodes (RFC 6455 §5.2).
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// ErrClosed is returned by ReadMessage and WriteMessage after the
// connection has been closed locally.
var ErrClosed = errors.New("websockets: connection closed")

// HandshakeError reports a malformed WebSocket upgrade request.
type HandshakeError struct{ msg string }

func (e HandshakeError) Error() string { return "websockets: bad handshake: " + e.msg }

// CloseError is returned by ReadMessage when the peer closes the
// connection via a close frame. Echoing the close is handled
// automatically before the error is returned. Reason carries the
// close-frame payload after the 2-byte status code, if any.
//
// CloseError is a value type; extract it with errors.As:
//
//	var ce websockets.CloseError
//	if errors.As(err, &ce) {
//		// ce.Code, ce.Reason
//	}
//
// When the peer sent a close frame with no status body, Code is the
// 1005 placeholder (1005 is never sent on the wire; the reply uses
// 1000).
type CloseError struct {
	Code   uint16
	Reason string
}

func (e CloseError) Error() string {
	s := fmt.Sprintf("websockets: peer closed connection (code %d)", e.Code)
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// tokenList reports whether a comma separated header value contains
// the given token (RFC 7230 list rule, case-insensitive).
func tokenList(header, token string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// acceptKey computes the Sec-WebSocket-Accept value for a given
// Sec-WebSocket-Key (RFC 6455 §4.2.2).
func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// Option configures Upgrade and the client dial/handshake paths.
// Both sides share this type; server-only options are documented
// no-ops on dial paths.
type Option func(*upgradeConfig)

type upgradeConfig struct {
	maxRead      int64
	maxWrite     int64
	subprotocols []string
	requireSub   bool
	allowOrigins []string
	checkOrigin  func(*http.Request) bool
	origin       string // dial-side Origin header value; no-op on Upgrade
}

// MaxMessage sets the maximum message size in BOTH directions.
// Non-positive values leave the defaults in place: 16 KiB reads /
// 1 MiB writes on the server (defaultMaxRead / defaultMaxMessage),
// and 1 MiB in both directions on the client dial paths.
func MaxMessage(n int64) Option {
	return func(c *upgradeConfig) {
		if n > 0 {
			c.maxRead, c.maxWrite = n, n
		}
	}
}

// MaxReadMessage sets the maximum size of an inbound message
// (including reassembly across fragments), leaving the write limit
// unchanged. Non-positive values leave the current value in place.
// When combined with MaxMessage, the option applied last wins for
// the direction it sets.
func MaxReadMessage(n int64) Option {
	return func(c *upgradeConfig) {
		if n > 0 {
			c.maxRead = n
		}
	}
}

// MaxWriteMessage sets the maximum size of an outbound message
// written by WriteMessage, leaving the read limit unchanged.
// Non-positive values leave the current value in place. When
// combined with MaxMessage, the option applied last wins for the
// direction it sets.
func MaxWriteMessage(n int64) Option {
	return func(c *upgradeConfig) {
		if n > 0 {
			c.maxWrite = n
		}
	}
}

// isTChar reports whether s is a non-empty RFC 7230 token (tchar).
func isTChar(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

// Subprotocols sets the subprotocol candidates in server preference
// order (RFC 6455 §1.9/§4.2.2). The server picks the first entry the
// client offered (case-sensitive); a client dial offers the same list
// in its request header and validates the echo against it.
//
// Every name is validated AT CONSTRUCTION as a non-empty RFC 7230
// token; an invalid name panics naming the offending value. Build the
// option once at setup time (not inline per-request) so the panic
// fires at startup rather than mid-request.
func Subprotocols(list ...string) Option {
	for _, name := range list {
		if !isTChar(name) {
			panic("websockets: Subprotocols: invalid subprotocol name " + strconv.Quote(name))
		}
	}
	return func(c *upgradeConfig) {
		c.subprotocols = append([]string(nil), list...)
	}
}

// RequireSubprotocol makes a server-side upgrade fail with HTTP 400
// when a non-empty Subprotocols list has no overlap with the client's
// offer. Server-only: it is a documented no-op on ClientDial,
// ClientDialTLS and ClientHandshake. With an empty (or unset)
// Subprotocols list it does nothing.
func RequireSubprotocol() Option {
	return func(c *upgradeConfig) { c.requireSub = true }
}

// validOrigin reports whether v is an absolute http:// or https://
// origin: scheme http/https only, host non-empty, no userinfo, no
// path (validOrigin itself rejects even a trailing slash — the
// AllowOrigins constructor strips ONE trailing "/" before calling),
// no query, no fragment, no wildcard. The literal "null" (sandboxed
// iframe / file://) is handled by callers before URL validation.
func validOrigin(v string) bool {
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.ForceQuery {
		return false
	}
	if strings.Contains(v, "#") || strings.Contains(u.Host, "*") {
		return false
	}
	return true
}

// normalizeOrigin lowercases scheme and host and strips default
// ports (:80 for http, :443 for https), returning "scheme://host"
// with any non-default port kept. Returns "" when v does not parse
// as an absolute URL with a host.
func normalizeOrigin(v string) string {
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	} else if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	return scheme + "://" + host
}

// originAllowed applies the AllowOrigins allowlist to a single
// Origin value: "null" matches only when listed literally; other
// values are normalized (lowercase scheme+host, default port
// stripped) and exact-matched. Non-default ports stay significant.
func originAllowed(allowlist []string, value string) bool {
	if value == "null" {
		for _, a := range allowlist {
			if a == "null" {
				return true
			}
		}
		return false
	}
	want := normalizeOrigin(value)
	if want == "" {
		return false
	}
	for _, a := range allowlist {
		if a == "null" {
			continue
		}
		if normalizeOrigin(a) == want {
			return true
		}
	}
	return false
}

// AllowOrigins allowlists browser Origin headers for the upgrade
// (RFC 6455 §10.2 cross-site WebSocket hijacking defence) by exact
// match after normalization: lowercase scheme and host, default
// port (:80 http, :443 https) stripped, non-default ports
// significant. Each entry is validated AT CONSTRUCTION as an
// absolute http:// or https:// origin with a host and no userinfo,
// path, query, fragment or wildcard — or the literal "null"
// (sandboxed iframe / file://), which is matched exactly. A single
// trailing slash is stripped before validation ("https://host/" is
// accepted and equivalent to "https://host"); a real path ("/path",
// "/path/", "//") still fails. An invalid entry panics naming the
// offending value; build the option once at setup time (not
// inline per-request) so the panic fires at startup.
//
// When an origin check is configured (AllowOrigins or CheckOrigin),
// a request carrying MORE THAN ONE Origin header line is rejected
// with 403 before any matching runs. A MISSING Origin is allowed:
// browsers always send Origin on cross-site WebSocket requests,
// while non-browser clients (e.g. the Go client) do not and cannot
// mount cross-site attacks. "null" matches only when listed.
//
// Server-only: a documented no-op on ClientDial, ClientDialTLS and
// ClientHandshake.
func AllowOrigins(origins ...string) Option {
	normalized := make([]string, 0, len(origins))
	for _, orig := range origins {
		if orig == "null" {
			normalized = append(normalized, orig)
			continue
		}
		// Strip ONE trailing slash so "https://host/" is
		// accepted as "https://host"; anything else (a real
		// path, "//") still fails validOrigin. Constructor
		// only — validOrigin itself stays strict.
		v := strings.TrimSuffix(orig, "/")
		if !validOrigin(v) {
			panic("websockets: AllowOrigins: invalid origin " + strconv.Quote(orig))
		}
		normalized = append(normalized, v)
	}
	return func(c *upgradeConfig) {
		c.allowOrigins = normalized
	}
}

// CheckOrigin installs a custom origin check for the upgrade. It
// WINS OVER AllowOrigins when both are set: when the hook is
// present it alone decides (after the multi-Origin 403 check). A
// nil fn clears the hook, falling back to the allowlist (if any).
// The hook receives the full request so it can compare raw values,
// consult session state, or reject a missing Origin — use it when
// exact parity with a stricter upstream check is needed.
//
// Server-only: a documented no-op on ClientDial, ClientDialTLS and
// ClientHandshake.
func CheckOrigin(fn func(*http.Request) bool) Option {
	return func(c *upgradeConfig) { c.checkOrigin = fn }
}

// offeredSubprotocols parses the client's Sec-WebSocket-Protocol
// offer: every header line, split on commas, trimmed, empty entries
// skipped (RFC 6455 §4.2.2). Order is preserved; matching against
// the server list is case-sensitive — tokenList (EqualFold) is not
// used for subprotocol tokens.
func offeredSubprotocols(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(v, ",") {
			if tok := strings.TrimSpace(part); tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

// chooseSubprotocol returns the first server-preferred protocol the
// client offered, or "" when there is no overlap.
func chooseSubprotocol(serverList, offered []string) string {
	for _, p := range serverList {
		for _, o := range offered {
			if o == p {
				return p
			}
		}
	}
	return ""
}

// Upgrade performs the server side of the opening handshake and
// returns the resulting connection. The request must already be routed
// here for the WebSocket endpoint; Upgrade validates the handshake
// headers, hijacks the connection, and writes the 101 response.
//
// The ResponseWriter must implement http.Hijacker (all net/http
// server writers do), directly or through an Unwrap()
// http.ResponseWriter method on a wrapper.
//
// Handshake order: request validation, then the origin check
// (AllowOrigins / CheckOrigin — RFC 6455 §10.2, forbidden origins
// rejected with 403), then subprotocol negotiation (strict miss
// rejected with 400), then the hijack and the 101 response — so a
// forbidden origin is never masked by a 400 and never upgraded.
func Upgrade(w http.ResponseWriter, r *http.Request, opts ...Option) (*Conn, error) {
	cfg := upgradeConfig{maxRead: defaultMaxRead, maxWrite: defaultMaxMessage}
	for _, opt := range opts {
		opt(&cfg)
	}
	if !r.ProtoAtLeast(1, 1) {
		http.Error(w, "websocket: HTTP/1.1 required", http.StatusBadRequest)
		return nil, HandshakeError{"HTTP/1.1 or later required"}
	}
	if r.Method != http.MethodGet {
		http.Error(w, "websocket: method not allowed", http.StatusMethodNotAllowed)
		return nil, HandshakeError{"request method is not GET"}
	}
	if !tokenList(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "websocket: missing 'Connection: Upgrade'", http.StatusBadRequest)
		return nil, HandshakeError{"'Connection: Upgrade' header required"}
	}
	if !tokenList(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket: missing 'Upgrade: websocket'", http.StatusBadRequest)
		return nil, HandshakeError{"'Upgrade: websocket' header required"}
	}
	if v := r.Header.Get("Sec-Websocket-Version"); v != "13" {
		w.Header().Set("Sec-Websocket-Version", "13")
		http.Error(w, "websocket: unsupported version", http.StatusUpgradeRequired)
		return nil, HandshakeError{"unsupported websocket version"}
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "websocket: missing 'Sec-WebSocket-Key'", http.StatusBadRequest)
		return nil, HandshakeError{"'Sec-WebSocket-Key' header required"}
	}
	// RFC 6455 §4.1: the key is a base64-encoded 16-byte nonce.
	if kb, err := base64.StdEncoding.DecodeString(key); err != nil || len(kb) != 16 {
		http.Error(w, "websocket: invalid 'Sec-WebSocket-Key'", http.StatusBadRequest)
		return nil, HandshakeError{"'Sec-WebSocket-Key' must be base64 for 16 bytes"}
	}

	// Origin check (RFC 6455 §10.2) runs before subprotocol
	// negotiation and before the hijack so a forbidden origin is
	// always 403 — never a 400 for a subprotocol miss, never a
	// 101. No options configured means no check at all.
	if cfg.checkOrigin != nil || len(cfg.allowOrigins) > 0 {
		values := r.Header.Values("Origin")
		switch {
		case len(values) > 1:
			// Repeated Origin lines are ambiguous — reject
			// before any hook or allowlist runs.
			http.Error(w, "websocket: origin not allowed", http.StatusForbidden)
			return nil, HandshakeError{"origin not allowed"}
		case cfg.checkOrigin != nil:
			if !cfg.checkOrigin(r) {
				http.Error(w, "websocket: origin not allowed", http.StatusForbidden)
				return nil, HandshakeError{"origin not allowed"}
			}
		case len(values) == 0:
			// Missing Origin allowed (see AllowOrigins godoc).
		case !originAllowed(cfg.allowOrigins, values[0]):
			http.Error(w, "websocket: origin not allowed", http.StatusForbidden)
			return nil, HandshakeError{"origin not allowed"}
		}
	}

	// Subprotocol negotiation runs before the hijack so a strict
	// miss can still write a plain HTTP error response (RFC 6455
	// §4.2.2). An empty server list never matches and never sends
	// the header; RequireSubprotocol is a no-op then.
	chosen := ""
	if len(cfg.subprotocols) > 0 {
		chosen = chooseSubprotocol(cfg.subprotocols, offeredSubprotocols(r))
		if chosen == "" && cfg.requireSub {
			http.Error(w, "websocket: no subprotocol in common", http.StatusBadRequest)
			return nil, HandshakeError{"no subprotocol in common"}
		}
	}

	// ResponseController follows Unwrap on wrapped ResponseWriters
	// (middleware), so hijacking works behind such wrappers.
	netConn, brw, err := http.NewResponseController(w).Hijack()
	if errors.Is(err, http.ErrNotSupported) {
		http.Error(w, "websocket: connection cannot be hijacked", http.StatusInternalServerError)
		return nil, HandshakeError{"ResponseWriter does not implement http.Hijacker"}
	}
	if err != nil {
		return nil, err
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n"
	if chosen != "" {
		resp += "Sec-WebSocket-Protocol: " + chosen + "\r\n"
	}
	resp += "\r\n"
	if _, err := brw.WriteString(resp); err != nil {
		netConn.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		netConn.Close()
		return nil, err
	}

	conn := newConn(netConn, brw.Reader, cfg.maxRead, cfg.maxWrite)
	conn.subprotocol = chosen
	return conn, nil
}
