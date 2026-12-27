# WebSockets

A hand-rolled RFC 6455 (WebSocket Protocol) implementation using only
the Go standard library — no Gorilla, no third-party transport.

This is a reusable module originally designed for the soshell project. 

## Feature scope

* Text and binary messages (`websockets.TextMessage`, `websockets.BinaryMessage` —
  typed `MessageType`)
* Ping/pong keepalive (server `Ping`, automatic pong replies)
* Close handshake with status codes; `CloseError` carries both the
  code and the peer's reason text
* Read/write deadlines on the connection; control-frame writes carry
  their own fresh deadline so they never inherit a stale data-path
  deadline
* Client dialing: `ClientDial` (plaintext `ws://`) and `ClientDialTLS`
  (`wss://` / `https://`, with a configurable `*tls.Config`;
  `ServerName` defaults from the URL host)
* Configurable maximum message size on the server side:
  `websockets.Upgrade(w, r, websockets.MaxMessage(bytes))` — defaults are split
  (sweep B11): 16 KiB reads / 1 MiB writes
* Subprotocol negotiation (RFC 6455 §1.9): `websockets.Subprotocols`
  lists candidates in server preference order on `Upgrade`, or the
  client's offer on `ClientDial`; `conn.Subprotocol()` reports the
  agreed token (`""` when none). `websockets.RequireSubprotocol()`
  rejects a server upgrade with no overlap (HTTP 400) and is a
  documented no-op on dials
* Origin checking (RFC 6455 §10.2): `websockets.AllowOrigins`
  allowlists browser origins (exact match after normalization) and
  `websockets.CheckOrigin` installs a custom hook. Browser-facing
  servers SHOULD set `AllowOrigins`. A missing Origin is allowed
  (non-browser clients cannot mount cross-site attacks)
* UTF-8 validation for text messages (RFC 6455 §5.6): complete
  TEXT messages are checked after reassembly. **Behaviour change:**
  invalid UTF-8 now closes the connection with status 1007
  (invalid payload data) and the message is NOT delivered. Binary
  messages are never charset-checked
* Close reasons (RFC 6455 §5.5.1): `conn.CloseWithReason(code,
  reason)` (and `CloseWithCode`) validates the code (1000-1003,
  1007-1014, 3000-4999) and the reason's UTF-8 — rejections send
  nothing and leave the connection open. Reasons longer than 123
  bytes are truncated at a rune boundary

Not supported: compression extensions (never negotiated).

## Usage example

See `example_test.go` for runnable godoc examples
(`ExampleUpgrade`, `ExampleClientDial`) — they run as part of
`go test`.

```go
conn, err := websockets.Upgrade(w, r)
if err != nil {
    log.Fatal(err)
}
defer conn.Close()

for {
    mt, data, err := conn.ReadMessage()
    if err != nil {
        return
    }
    _ = conn.WriteMessage(mt, data)
    _ = conn.Ping()
}
```

Client side:

```go
conn, err := websockets.ClientDial("ws://127.0.0.1:8080/ws", 5*time.Second)
// TLS: websockets.ClientDialTLS("wss://example.com/ws", 5*time.Second, nil)
```

Subprotocol negotiation:

```go
// Server: pick the first listed protocol the client offered;
// RequireSubprotocol() rejects the upgrade when none match.
conn, err := websockets.Upgrade(w, r,
    websockets.Subprotocols("chat", "superchat"),
    websockets.RequireSubprotocol())
// ...
conn.Subprotocol() // "chat" if the client offered it, "" otherwise

// Client: offer the same list (server-only options are no-ops).
conn, err := websockets.ClientDial(u, 5*time.Second,
    websockets.Subprotocols("chat", "superchat"))
conn.Subprotocol() // the server's choice, or "" if it picked none
```

Origin checking (browser-facing servers SHOULD pin origins):

```go
conn, err := websockets.Upgrade(w, r,
    websockets.AllowOrigins("https://app.example.com"))
// or a custom hook (wins over AllowOrigins; rejects missing Origin
// if you need that):
conn, err := websockets.Upgrade(w, r,
    websockets.CheckOrigin(func(r *http.Request) bool {
        return r.Header.Get("Origin") == "https://app.example.com"
    }))
```

Close errors carry the peer's status:

```go
mt, data, err := conn.ReadMessage()
if err != nil {
    var ce websockets.CloseError
    if errors.As(err, &ce) {
        log.Printf("peer closed: code=%d reason=%q", ce.Code, ce.Reason)
    }
    // A PayloadError means invalid UTF-8 text / close reason —
    // the connection was closed with status 1007.
}
```

## Scope notes

* The server side (`Upgrade`) is the production path; it performs the
  RFC 6455 opening handshake over `net/http` connections. Functional
  options (`websockets.MaxMessage`, `websockets.Subprotocols`,
  `websockets.AllowOrigins`) configure message limits, subprotocol
  negotiation and origin checks; the message defaults are 16 KiB
  reads / 1 MiB writes.
* `ClientDial` is plaintext-only (`ws://` URLs) — a convenience for
  local tests and tooling. TLS dialing goes through `ClientDialTLS`,
  which composes `tls.Client` around the TCP connection before the
  shared opening handshake.
