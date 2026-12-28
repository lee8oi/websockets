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
  16 KiB reads / 1 MiB writes. `websockets.MaxReadMessage(bytes)` and
  `websockets.MaxWriteMessage(bytes)` set one direction only
  (`MaxMessage` still sets both; when options are combined, the one
  applied last wins for the direction it sets)
* Context-aware dialing: `websockets.DialContext(ctx, url, opts...)`
  and `websockets.DialTLSContext(ctx, url, tlsConfig, opts...)`.
  Canceling the context or reaching its deadline aborts the TCP dial,
  the TLS handshake and the opening handshake. `ClientDial` and
  `ClientDialTLS` are unchanged and now apply their timeout to the
  whole dial, handshake included
* Streaming: `conn.NextReader()` returns the next data message's type
  and an `io.Reader` that streams it across fragments without
  buffering the whole message; `conn.NextWriter(mt)` returns an
  `io.WriteCloser` that sends each `Write` as a fragment and finishes
  the message on `Close`. Control frames interleaved with fragments
  are handled (pings get pongs), and pings can be sent between
  fragments of an open writer. The read and write limits apply to
  streamed messages, and streamed text is UTF-8 checked as it is read
* Read errors are permanent only once the stream is unsynchronized:
  any error after at least one byte of a frame has been consumed, any
  protocol or UTF-8 violation, a peer close, and any non-timeout I/O
  error (EOF, reset) make every later `ReadMessage`, `NextReader` or
  streamed read return that same error. Close the connection instead
  of retrying. A timeout that happens at a frame boundary, before any
  byte of the next frame has been read, is retryable: it is returned
  and the connection stays usable, so a later read after extending the
  deadline works as in v0.3.0. This includes a timeout between the
  fragments of a fragmented message; the fragments already received
  are kept and the retry continues the same message
* **Behaviour change: stricter protocol validation.** Connections
  are now failed (1002) for nonzero RSV bits, masked frames sent by a
  server, and non-minimal payload length encodings. The server
  rejects `Sec-WebSocket-Key` values that are not base64 for exactly
  16 bytes, and upgrade requests below HTTP/1.1, with 400. The client
  requires an HTTP/1.1 101 status line and an `Upgrade: websocket`
  response header, limits handshake response headers (8 KiB per line,
  64 KiB total), and its dial timeout now covers the handshake.
  `Upgrade` also works behind middleware that wraps the
  `ResponseWriter`, as long as the wrapper has an `Unwrap()` method.
  `WriteMessage` with an invalid message type or a payload over the
  write limit now returns an error and leaves the connection open,
  instead of sending the peer a 1002 close (the oversize case
  previously deadlocked)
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
