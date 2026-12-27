package websockets

// Tests for Origin checking (RFC 6455 §10.2): allowlist matching
// with normalization, the CheckOrigin hook, multi-Origin rejection,
// missing/"null" handling, check ordering vs subprotocol negotiation,
// constructor panics, and the client-side Origin dial option.
// Reuses rawOfferDial / dialCanned / subprotoServer / wsURL from
// subprotocol_test.go (same package; those files are not edited).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// waitOriginResult drains the subprotoServer channels.
func waitOriginResult(t *testing.T, got chan string, errc chan error) (string, error) {
	t.Helper()
	select {
	case s := <-got:
		return s, nil
	case err := <-errc:
		return "", err
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
		return "", nil
	}
}

// dialOrigin performs a raw handshake with the given Origin header
// (omitted when origin == "") plus optional extra headers.
func dialOrigin(t *testing.T, srv *httptest.Server, origin string, extra ...string) (string, []string) {
	t.Helper()
	var headers []string
	if origin != "" {
		headers = append(headers, "Origin: "+origin)
	}
	headers = append(headers, extra...)
	return rawOfferDial(t, wsURL(srv), headers)
}

func assertStatus(t *testing.T, status string, want string) {
	t.Helper()
	if !strings.Contains(status, want) {
		t.Fatalf("status = %q, want %q", status, want)
	}
	if want == "101" && strings.Contains(status, "403") {
		t.Fatalf("status = %q, unexpected 403", status)
	}
}

func TestOriginAllowedExactMatch(t *testing.T) {
	srv, got, errc := subprotoServer(t, AllowOrigins("http://example.com"))
	status, _ := dialOrigin(t, srv, "http://example.com")
	assertStatus(t, status, "101")
	if _, err := waitOriginResult(t, got, errc); err != nil {
		t.Fatalf("server upgrade: %v", err)
	}
}

func TestOriginDisallowed(t *testing.T) {
	srv, got, errc := subprotoServer(t, AllowOrigins("http://example.com"))
	status, _ := dialOrigin(t, srv, "http://evil.example")
	assertStatus(t, status, "403")
	if strings.Contains(status, "101") {
		t.Fatalf("forbidden origin upgraded: %q", status)
	}
	if _, err := waitOriginResult(t, got, errc); err == nil {
		t.Fatal("handler upgraded a forbidden origin")
	} else if _, ok := err.(HandshakeError); !ok {
		t.Fatalf("err = %T (%v), want HandshakeError", err, err)
	}
}

func TestOriginNormalization(t *testing.T) {
	t.Run("host case-insensitive", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com"))
		status, _ := dialOrigin(t, srv, "http://EXAMPLE.com")
		assertStatus(t, status, "101")
	})
	t.Run("allowlist host case-insensitive", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://Example.COM"))
		status, _ := dialOrigin(t, srv, "http://example.com")
		assertStatus(t, status, "101")
	})
	t.Run("explicit default port http", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com"))
		status, _ := dialOrigin(t, srv, "http://example.com:80")
		assertStatus(t, status, "101")
	})
	t.Run("explicit default port https", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("https://example.com"))
		status, _ := dialOrigin(t, srv, "https://example.com:443")
		assertStatus(t, status, "101")
	})
	t.Run("non-default port must not match default", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com"))
		status, _ := dialOrigin(t, srv, "http://example.com:8080")
		assertStatus(t, status, "403")
	})
	t.Run("default port must not match non-default", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com:8080"))
		status, _ := dialOrigin(t, srv, "http://example.com")
		assertStatus(t, status, "403")
	})
	t.Run("non-default ports match each other", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com:8080"))
		status, _ := dialOrigin(t, srv, "http://EXAMPLE.com:8080")
		assertStatus(t, status, "101")
	})
}

func TestOriginSchemeMismatch(t *testing.T) {
	srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com"))
	status, _ := dialOrigin(t, srv, "https://example.com")
	assertStatus(t, status, "403")
}

func TestOriginMissingAllowed(t *testing.T) {
	srv, got, errc := subprotoServer(t, AllowOrigins("http://example.com"))
	status, _ := rawOfferDial(t, wsURL(srv), nil) // no Origin header
	assertStatus(t, status, "101")
	if _, err := waitOriginResult(t, got, errc); err != nil {
		t.Fatalf("server upgrade: %v", err)
	}
}

func TestOriginNull(t *testing.T) {
	t.Run("rejected by default", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("http://example.com"))
		status, _ := dialOrigin(t, srv, "null")
		assertStatus(t, status, "403")
	})
	t.Run("allowed when listed", func(t *testing.T) {
		srv, got, errc := subprotoServer(t, AllowOrigins("null"))
		status, _ := dialOrigin(t, srv, "null")
		assertStatus(t, status, "101")
		if _, err := waitOriginResult(t, got, errc); err != nil {
			t.Fatalf("server upgrade: %v", err)
		}
	})
	t.Run("AllowOrigins(null) does not panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("AllowOrigins(\"null\") panicked: %v", r)
			}
		}()
		_ = AllowOrigins("null")
	})
	t.Run("null does not match URL entries", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("null", "http://example.com"))
		status, _ := dialOrigin(t, srv, "http://example.com")
		assertStatus(t, status, "101")
	})
}

func TestOriginMultipleValues(t *testing.T) {
	t.Run("AllowOrigins path", func(t *testing.T) {
		srv, _, errc := subprotoServer(t, AllowOrigins("http://example.com"))
		// Both lines match — still 403: >1 value is rejected
		// before the allowlist runs.
		status, _ := rawOfferDial(t, wsURL(srv), []string{
			"Origin: http://example.com",
			"Origin: http://example.com",
		})
		assertStatus(t, status, "403")
		if _, err := waitOriginResult(t, make(chan string, 1), errc); err == nil {
			t.Fatal("handler upgraded multi-Origin request")
		}
	})
	t.Run("CheckOrigin path rejects before hook", func(t *testing.T) {
		called := false
		srv, _, errc := subprotoServer(t, CheckOrigin(func(*http.Request) bool {
			called = true
			return true
		}))
		status, _ := rawOfferDial(t, wsURL(srv), []string{
			"Origin: http://a.example",
			"Origin: http://b.example",
		})
		assertStatus(t, status, "403")
		if _, err := waitOriginResult(t, make(chan string, 1), errc); err == nil {
			t.Fatal("handler upgraded multi-Origin request")
		}
		if called {
			t.Fatal("CheckOrigin hook ran before the multi-Origin reject")
		}
	})
	t.Run("no check configured allows multiple", func(t *testing.T) {
		srv, _, _ := subprotoServer(t)
		status, _ := rawOfferDial(t, wsURL(srv), []string{
			"Origin: http://a.example",
			"Origin: http://b.example",
		})
		assertStatus(t, status, "101")
	})
}

func TestOriginCheckOverridesAllowlist(t *testing.T) {
	hook := func(want string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.Header.Get("Origin") == want }
	}
	t.Run("hook allows value outside allowlist", func(t *testing.T) {
		srv, _, _ := subprotoServer(t,
			AllowOrigins("http://evil.example"),
			CheckOrigin(hook("http://good.example")))
		status, _ := dialOrigin(t, srv, "http://good.example")
		assertStatus(t, status, "101")
	})
	t.Run("hook rejects value inside allowlist", func(t *testing.T) {
		srv, _, errc := subprotoServer(t,
			AllowOrigins("http://evil.example"),
			CheckOrigin(hook("http://good.example")))
		status, _ := dialOrigin(t, srv, "http://evil.example")
		assertStatus(t, status, "403")
		if _, err := waitOriginResult(t, make(chan string, 1), errc); err == nil {
			t.Fatal("handler upgraded hook-rejected origin")
		}
	})
	t.Run("nil clears hook, allowlist applies", func(t *testing.T) {
		srv, _, _ := subprotoServer(t,
			AllowOrigins("http://example.com"),
			CheckOrigin(hook("http://good.example")),
			CheckOrigin(nil))
		status, _ := dialOrigin(t, srv, "http://example.com")
		assertStatus(t, status, "101")
	})
}

func TestOriginNoOptionsAnyOrigin(t *testing.T) {
	srv, got, errc := subprotoServer(t)
	status, _ := dialOrigin(t, srv, "http://anything.example")
	assertStatus(t, status, "101")
	if _, err := waitOriginResult(t, got, errc); err != nil {
		t.Fatalf("server upgrade: %v", err)
	}
}

func TestOriginForbiddenBeforeSubprotocol(t *testing.T) {
	t.Run("valid offer still 403", func(t *testing.T) {
		srv, _, errc := subprotoServer(t,
			AllowOrigins("http://ok.example"),
			Subprotocols("chat"), RequireSubprotocol())
		status, _ := rawOfferDial(t, wsURL(srv), []string{
			"Origin: http://evil.example",
			"Sec-WebSocket-Protocol: chat",
		})
		assertStatus(t, status, "403")
		if _, err := waitOriginResult(t, make(chan string, 1), errc); err == nil {
			t.Fatal("handler upgraded forbidden origin")
		}
	})
	t.Run("forbidden origin wins over subprotocol 400", func(t *testing.T) {
		// Both checks would fail: origin first must yield 403,
		// not the subprotocol miss's 400.
		srv, _, errc := subprotoServer(t,
			AllowOrigins("http://ok.example"),
			Subprotocols("chat"), RequireSubprotocol())
		status, _ := rawOfferDial(t, wsURL(srv), []string{
			"Origin: http://evil.example",
			"Sec-WebSocket-Protocol: other",
		})
		assertStatus(t, status, "403")
		if strings.Contains(status, "400") {
			t.Fatalf("status = %q, subprotocol check ran before origin", status)
		}
		if _, err := waitOriginResult(t, make(chan string, 1), errc); err == nil {
			t.Fatal("handler upgraded forbidden origin")
		}
	})
}

func TestOriginAllowOriginsPanics(t *testing.T) {
	for _, v := range []string{
		"",                             // empty
		"http://example.com/path",      // path
		"/path",                        // path (no scheme)
		"/path/",                       // path with trailing slash
		"//",                           // "//" — one strip leaves "/"
		"http://example.com//",         // double trailing slash — one strip leaves "/"
		"http://*.example.com",         // wildcard
		"ftp://example.com",            // bad scheme
		"ws://example.com",             // bad scheme (ws)
		"http://example.com#frag",      // fragment
		"http://example.com?q=1",       // query
		"http://user@example.com",      // userinfo
		"example.com",                  // no scheme
	} {
		t.Run(strconv.Quote(v), func(t *testing.T) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("AllowOrigins(%q) did not panic", v)
				}
				msg := fmt.Sprint(r)
				if !strings.Contains(msg, strconv.Quote(v)) {
					t.Fatalf("panic %q does not name offending value %q", msg, v)
				}
			}()
			_ = AllowOrigins(v)
		})
	}
}

func TestOriginAllowOriginsTrailingSlashAccepted(t *testing.T) {
	t.Run("no panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("AllowOrigins with trailing slash panicked: %v", r)
			}
		}()
		_ = AllowOrigins("https://mudmoor.example/")
	})
	t.Run("slash allowlist matches plain Origin", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("https://mudmoor.example/"))
		status, _ := dialOrigin(t, srv, "https://mudmoor.example")
		assertStatus(t, status, "101")
	})
	t.Run("plain allowlist matches slash Origin", func(t *testing.T) {
		srv, _, _ := subprotoServer(t, AllowOrigins("https://mudmoor.example"))
		status, _ := dialOrigin(t, srv, "https://mudmoor.example/")
		assertStatus(t, status, "101")
	})
}

func TestOriginOptionPanicsOnControlChars(t *testing.T) {
	for _, v := range []string{
		"http://x\r\nX-Injected: yes", // CR LF
		"http://x\nY: z",              // LF
		"http://x\rY: z",              // CR
		"http://x\ty",                 // TAB
		"http://x\x00y",               // NUL (< 0x20)
		"http://x\x1fy",               // US (< 0x20)
		"http://x\x7fy",               // DEL (0x7f)
		"\r",                          // bare CR
		"\n",                          // bare LF
		"\t",                          // bare TAB
	} {
		t.Run(strconv.Quote(v), func(t *testing.T) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("Origin(%q) did not panic", v)
				}
				msg := fmt.Sprint(r)
				if !strings.Contains(msg, strconv.Quote(v)) {
					t.Fatalf("panic %q does not name offending value %q", msg, v)
				}
			}()
			_ = Origin(v)
		})
	}
}

func TestOriginOptionAcceptsOrdinaryValues(t *testing.T) {
	for _, v := range []string{
		"", // empty: emit no header
		"http://example.com",
		"https://app.example.com:8443",
		"null",
		"http://例子.测试", // non-ASCII, no control bytes
	} {
		t.Run(strconv.Quote(v), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Origin(%q) panicked: %v", v, r)
				}
			}()
			_ = Origin(v)
		})
	}
}

func TestOriginDialSendsOriginHeader(t *testing.T) {
	capture := func(t *testing.T, opts ...Option) string {
		t.Helper()
		gotOrigin := make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotOrigin <- r.Header.Get("Origin")
			conn, err := Upgrade(w, r)
			if err != nil {
				return
			}
			conn.Close()
		}))
		defer srv.Close()
		c, err := ClientDial(wsURL(srv), 3*time.Second, opts...)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		c.Close()
		select {
		case v := <-gotOrigin:
			return v
		case <-time.After(3 * time.Second):
			t.Fatal("handler never finished")
			return ""
		}
	}
	t.Run("non-empty emits header", func(t *testing.T) {
		if v := capture(t, Origin("http://example.com")); v != "http://example.com" {
			t.Fatalf("server saw Origin = %q, want %q", v, "http://example.com")
		}
	})
	t.Run("empty emits no header", func(t *testing.T) {
		if v := capture(t, Origin("")); v != "" {
			t.Fatalf("server saw Origin = %q, want none", v)
		}
	})
}

func TestOriginOptionNoOpOnUpgrade(t *testing.T) {
	// Origin() on the server side must not break the handshake or
	// inject a response header: it is a documented no-op.
	srv, got, errc := subprotoServer(t, Origin("http://client.example"))
	status, headers := rawOfferDial(t, wsURL(srv), nil)
	assertStatus(t, status, "101")
	if v, ok := respHeader(headers, "Origin"); ok {
		t.Fatalf("unexpected response Origin header: %q", v)
	}
	if _, err := waitOriginResult(t, got, errc); err != nil {
		t.Fatalf("server upgrade: %v", err)
	}
}
