package websockets

// Tests for UTF-8 validation of text messages (RFC 6455 §5.6/§8.1)
// and close-frame reason/code handling (§5.5.1/§7.4): 1007 payload
// errors, CloseWithReason send validation + rune-boundary
// truncation, malformed received closes, and the close-code echo.

import (
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type readResult struct {
	mt   MessageType
	data []byte
	err  error
}

// utf8Server upgrades and runs fn on the connection (t.Cleanup
// closes the server).
func utf8Server(t *testing.T, fn func(*Conn)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r)
		if err != nil {
			return
		}
		defer conn.Close()
		fn(conn)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func waitRead(t *testing.T, ch chan readResult) readResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
		return readResult{}
	}
}

func waitErr(t *testing.T, ch chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("handler never finished")
		return nil
	}
}

// readClose reads one close frame from the test client and returns
// its status code (and full payload for reason assertions).
func readClose(t *testing.T, cc *testClient) (uint16, []byte) {
	t.Helper()
	mt, payload, err := cc.readMessage()
	if err != nil {
		t.Fatalf("read close: %v", err)
	}
	if mt != MessageType(opClose) {
		t.Fatalf("frame opcode = %d, want close (%d)", mt, opClose)
	}
	if len(payload) < 2 {
		t.Fatalf("close payload too short: %d bytes", len(payload))
	}
	return binary.BigEndian.Uint16(payload[:2]), payload
}

func TestUTF8ValidTextDelivered(t *testing.T) {
	t.Run("single frame", func(t *testing.T) {
		got := make(chan readResult, 1)
		srv := utf8Server(t, func(c *Conn) {
			mt, data, err := c.ReadMessage()
			got <- readResult{mt, data, err}
		})
		cc := mustDial(t, srv.URL)
		defer cc.conn.Close()
		const msg = "héllo 🌍 café"
		if err := cc.writeText(msg); err != nil {
			t.Fatalf("write: %v", err)
		}
		r := waitRead(t, got)
		if r.err != nil {
			t.Fatalf("ReadMessage: %v", r.err)
		}
		if r.mt != TextMessage || string(r.data) != msg {
			t.Fatalf("got (%d, %q), want (%d, %q)", r.mt, r.data, TextMessage, msg)
		}
	})
	t.Run("split across fragments mid-rune", func(t *testing.T) {
		got := make(chan readResult, 1)
		srv := utf8Server(t, func(c *Conn) {
			mt, data, err := c.ReadMessage()
			got <- readResult{mt, data, err}
		})
		cc := mustDial(t, srv.URL)
		defer cc.conn.Close()
		payload := []byte("hi 🌍!") // emoji starts at byte 3, is 4 bytes
		// Split INSIDE the emoji (byte 5): the first fragment is
		// invalid UTF-8 on its own; only the reassembly is valid.
		if err := cc.writeRawFrame(false, opText, payload[:5]); err != nil {
			t.Fatalf("write part1: %v", err)
		}
		if err := cc.writeRawFrame(true, opContinuation, payload[5:]); err != nil {
			t.Fatalf("write part2: %v", err)
		}
		r := waitRead(t, got)
		if r.err != nil {
			t.Fatalf("ReadMessage: %v", r.err)
		}
		if r.mt != TextMessage || string(r.data) != string(payload) {
			t.Fatalf("got (%d, %q), want (%d, %q)", r.mt, r.data, TextMessage, payload)
		}
	})
}

func TestUTF8InvalidTextCloses1007(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parts [][]byte
	}{
		{"single frame", [][]byte{{0xff, 0xfe, 0xfd}}},
		{"across fragments", [][]byte{{'a', 0xc3}, {0x28}}}, // reassembles to invalid
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan readResult, 1)
			srv := utf8Server(t, func(c *Conn) {
				mt, data, err := c.ReadMessage()
				got <- readResult{mt, data, err}
			})
			cc := mustDial(t, srv.URL)
			defer cc.conn.Close()
			if len(tc.parts) == 1 {
				if err := cc.writeRawFrame(true, opText, tc.parts[0]); err != nil {
					t.Fatalf("write: %v", err)
				}
			} else {
				if err := cc.writeRawFrame(false, opText, tc.parts[0]); err != nil {
					t.Fatalf("write part1: %v", err)
				}
				if err := cc.writeRawFrame(true, opContinuation, tc.parts[1]); err != nil {
					t.Fatalf("write part2: %v", err)
				}
			}
			r := waitRead(t, got)
			if r.err == nil {
				t.Fatal("invalid UTF-8 text accepted")
			}
			if r.data != nil {
				t.Fatalf("invalid message delivered: %q", r.data)
			}
			var pe PayloadError
			if !errors.As(r.err, &pe) {
				t.Fatalf("err = %T (%v), want PayloadError", r.err, r.err)
			}
			var ce CloseError
			if errors.As(r.err, &ce) {
				t.Fatalf("got CloseError (%+v), want PayloadError", ce)
			}
			// Peer observes the 1007 close.
			code, _ := readClose(t, cc)
			if code != 1007 {
				t.Fatalf("close code = %d, want 1007", code)
			}
		})
	}
}

func TestUTF8BinaryNotChecked(t *testing.T) {
	got := make(chan readResult, 1)
	srv := utf8Server(t, func(c *Conn) {
		mt, data, err := c.ReadMessage()
		got <- readResult{mt, data, err}
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	raw := []byte{0xff, 0xfe, 0x00, 0x80}
	if err := cc.writeRawFrame(true, opBinary, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	r := waitRead(t, got)
	if r.err != nil {
		t.Fatalf("binary rejected: %v", r.err)
	}
	if r.mt != BinaryMessage || string(r.data) != string(raw) {
		t.Fatalf("got (%d, %v), want (%d, %v)", r.mt, r.data, BinaryMessage, raw)
	}
}

func TestCloseWithReasonRoundTrip(t *testing.T) {
	errc := make(chan error, 1)
	srv := utf8Server(t, func(c *Conn) {
		errc <- c.CloseWithReason(3001, "going away!")
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	if err := waitErr(t, errc); err != nil {
		t.Fatalf("CloseWithReason: %v", err)
	}
	code, payload := readClose(t, cc)
	if code != 3001 {
		t.Fatalf("close code = %d, want 3001", code)
	}
	if got := string(payload[2:]); got != "going away!" {
		t.Fatalf("reason = %q, want %q", got, "going away!")
	}
}

func TestCloseWithCodeUnchanged(t *testing.T) {
	errc := make(chan error, 1)
	srv := utf8Server(t, func(c *Conn) {
		errc <- c.CloseWithCode(1000)
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	if err := waitErr(t, errc); err != nil {
		t.Fatalf("CloseWithCode: %v", err)
	}
	code, payload := readClose(t, cc)
	if code != 1000 {
		t.Fatalf("close code = %d, want 1000", code)
	}
	if len(payload) != 2 {
		t.Fatalf("reason = %q, want empty", payload[2:])
	}
}

func TestCloseReasonTruncation(t *testing.T) {
	cases := []struct {
		name     string
		reason   string
		wantLen  int
		wantFull bool // reason arrives intact (no truncation)
	}{
		{"123 bytes intact", strings.Repeat("a", 123), 123, true},
		{"longer ascii truncated at 123", strings.Repeat("b", 200), 123, false},
		// "é" is 2 bytes: byte 123 falls mid-rune, so the cut
		// walks back to 122 — never a split character.
		{"byte 123 mid-rune", strings.Repeat("é", 100), 122, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errc := make(chan error, 1)
			srv := utf8Server(t, func(c *Conn) {
				errc <- c.CloseWithReason(1000, tc.reason)
			})
			cc := mustDial(t, srv.URL)
			defer cc.conn.Close()
			if err := waitErr(t, errc); err != nil {
				t.Fatalf("CloseWithReason: %v", err)
			}
			code, payload := readClose(t, cc)
			if code != 1000 {
				t.Fatalf("close code = %d, want 1000", code)
			}
			got := string(payload[2:])
			if len(got) != tc.wantLen {
				t.Fatalf("reason len = %d, want %d", len(got), tc.wantLen)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("truncated reason is not valid UTF-8: %q", got)
			}
			if tc.wantFull && got != tc.reason {
				t.Fatalf("reason = %q, want intact %q", got, tc.reason)
			}
			if !tc.wantFull && !strings.HasPrefix(tc.reason, got) {
				t.Fatalf("reason %q is not a prefix of the original", got)
			}
		})
	}
}

func TestCloseWithReasonRejectsInvalid(t *testing.T) {
	got := make(chan readResult, 1)
	srv := utf8Server(t, func(c *Conn) {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		mt, data, err := c.ReadMessage()
		got <- readResult{mt, data, err}
	})
	c, err := ClientDial(wsURL(srv), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	// Non-UTF-8 reason: error, nothing sent.
	if err := c.CloseWithReason(1000, "\xff\xfe"); err == nil {
		t.Fatal("non-UTF-8 reason accepted")
	}
	// Forbidden send codes: error, nothing sent.
	for _, code := range []uint16{1005, 1006, 1015, 1004, 999} {
		if err := c.CloseWithCode(code); err == nil {
			t.Fatalf("CloseWithCode(%d) accepted, want error", code)
		}
	}
	// The connection stayed open and NO close frame was sent: a
	// data write must arrive at the server as a data message (a
	// premature close would surface as CloseError instead).
	if err := c.WriteMessage(TextMessage, []byte("still open")); err != nil {
		t.Fatalf("write after rejected closes: %v", err)
	}
	r := waitRead(t, got)
	if r.err != nil {
		t.Fatalf("server saw an error (close was sent?): %v", r.err)
	}
	if r.mt != TextMessage || string(r.data) != "still open" {
		t.Fatalf("server got (%d, %q), want the data message", r.mt, r.data)
	}
}

func TestCloseReceivedMalformed1002(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"1-byte payload", []byte{0x03}},
		{"code 1005", []byte{0x03, 0xED}},
		{"code 2000", []byte{0x07, 0xD0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan error, 1)
			srv := utf8Server(t, func(c *Conn) {
				_, _, err := c.ReadMessage()
				got <- err
			})
			cc := mustDial(t, srv.URL)
			defer cc.conn.Close()
			if err := cc.writeControlFrame(opClose, tc.body); err != nil {
				t.Fatalf("write close: %v", err)
			}
			err := waitErr(t, got)
			var pe ProtocolError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %T (%v), want ProtocolError", err, err)
			}
			code, _ := readClose(t, cc)
			if code != 1002 {
				t.Fatalf("server reply close code = %d, want 1002", code)
			}
		})
	}
}

func TestCloseReceivedInvalidUTF8Reason1007(t *testing.T) {
	got := make(chan error, 1)
	srv := utf8Server(t, func(c *Conn) {
		_, _, err := c.ReadMessage()
		got <- err
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	// Code 1000 + one invalid UTF-8 reason byte.
	if err := cc.writeControlFrame(opClose, []byte{0x03, 0xE8, 0xff}); err != nil {
		t.Fatalf("write close: %v", err)
	}
	err := waitErr(t, got)
	var pe PayloadError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %T (%v), want PayloadError", err, err)
	}
	var ce CloseError
	if errors.As(err, &ce) {
		t.Fatalf("got CloseError (%+v), want PayloadError", ce)
	}
	code, _ := readClose(t, cc)
	if code != 1007 {
		t.Fatalf("server reply close code = %d, want 1007", code)
	}
}

func TestCloseNoStatusEchoes1000(t *testing.T) {
	got := make(chan error, 1)
	srv := utf8Server(t, func(c *Conn) {
		_, _, err := c.ReadMessage()
		got <- err
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	// Empty payload: no status body.
	if err := cc.writeControlFrame(opClose, nil); err != nil {
		t.Fatalf("write close: %v", err)
	}
	err := waitErr(t, got)
	var ce CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %T (%v), want CloseError", err, err)
	}
	if ce.Code != 1005 {
		t.Fatalf("CloseError.Code = %d, want the 1005 placeholder", ce.Code)
	}
	// On the wire the echo must be 1000 — 1005 is never sent.
	code, _ := readClose(t, cc)
	if code != 1000 {
		t.Fatalf("echo code = %d, want 1000 (1005 must not appear on the wire)", code)
	}
}

func TestCloseEchoesPeerCode(t *testing.T) {
	got := make(chan error, 1)
	srv := utf8Server(t, func(c *Conn) {
		_, _, err := c.ReadMessage()
		got <- err
	})
	cc := mustDial(t, srv.URL)
	defer cc.conn.Close()
	// 1001 + reason "bye".
	if err := cc.writeControlFrame(opClose, []byte{0x03, 0xE9, 'b', 'y', 'e'}); err != nil {
		t.Fatalf("write close: %v", err)
	}
	err := waitErr(t, got)
	var ce CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %T (%v), want CloseError", err, err)
	}
	if ce.Code != 1001 || ce.Reason != "bye" {
		t.Fatalf("CloseError = {%d, %q}, want {1001, %q}", ce.Code, ce.Reason, "bye")
	}
	code, _ := readClose(t, cc)
	if code != 1001 {
		t.Fatalf("echo code = %d, want 1001", code)
	}
}

func TestCloseValidCodeSet(t *testing.T) {
	t.Run("received 1012 accepted", func(t *testing.T) {
		got := make(chan error, 1)
		srv := utf8Server(t, func(c *Conn) {
			_, _, err := c.ReadMessage()
			got <- err
		})
		cc := mustDial(t, srv.URL)
		defer cc.conn.Close()
		if err := cc.writeControlFrame(opClose, []byte{0x03, 0xF4}); err != nil { // 1012
			t.Fatalf("write close: %v", err)
		}
		err := waitErr(t, got)
		var ce CloseError
		if !errors.As(err, &ce) {
			t.Fatalf("err = %T (%v), want CloseError for 1012", err, err)
		}
		if ce.Code != 1012 {
			t.Fatalf("CloseError.Code = %d, want 1012", ce.Code)
		}
		code, _ := readClose(t, cc)
		if code != 1012 {
			t.Fatalf("echo code = %d, want 1012", code)
		}
	})
	t.Run("send 1014 accepted", func(t *testing.T) {
		errc := make(chan error, 1)
		srv := utf8Server(t, func(c *Conn) {
			errc <- c.CloseWithCode(1014)
		})
		cc := mustDial(t, srv.URL)
		defer cc.conn.Close()
		if err := waitErr(t, errc); err != nil {
			t.Fatalf("CloseWithCode(1014): %v", err)
		}
		code, _ := readClose(t, cc)
		if code != 1014 {
			t.Fatalf("close code = %d, want 1014", code)
		}
	})
}
