package content

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Unix(1700000000, 0)

func seg(ms int, client bool, seq uint32, data string) Packet {
	return Packet{Time: t0.Add(time.Duration(ms) * time.Millisecond), FromClient: client, TCP: true, Seq: seq, Data: []byte(data), Len: len(data)}
}

func syn(ms int, client bool, seq uint32) Packet {
	p := seg(ms, client, seq, "")
	p.SYN = true
	return p
}

func text(c *Conversation) string {
	var b strings.Builder
	for _, m := range c.Messages {
		if m.Missing > 0 {
			fmt.Fprintf(&b, "[-%d]", m.Missing)
		}
		fmt.Fprintf(&b, "%c:%s ", m.From[0], m.Data)
	}
	return strings.TrimSpace(b.String())
}

func TestAssemble(t *testing.T) {
	cut := seg(1, true, 11, "abc")
	cut.Len = 10
	dgram := func(client bool, data string) Packet {
		return Packet{Time: t0, FromClient: client, Data: []byte(data), Len: len(data)}
	}
	for _, tt := range []struct {
		name, want string
		midway     bool
		packets    []Packet
	}{
		{"in order", "c:hello s:hi c:bye", false, []Packet{syn(0, true, 10), syn(0, false, 90), seg(1, true, 11, "hel"), seg(2, true, 14, "lo"), seg(3, false, 91, "hi"), seg(4, true, 16, "bye")}},
		{"retransmitted, overlapping", "c:hello", false, []Packet{syn(0, true, 10), seg(1, true, 11, "hel"), seg(2, true, 11, "hel"), seg(3, true, 12, "ello")}},
		{"reordered", "c:hello", false, []Packet{syn(0, true, 10), seg(1, true, 14, "l"), seg(2, true, 15, "o"), seg(3, true, 11, "hel")}},
		{"keep-alive probe", "c:hi", false, []Packet{syn(0, true, 10), seg(1, true, 11, "hi"), seg(2, true, 12, "\x00")}},
		{"packet not recorded", "c:he [-2]c:o s:ok", false, []Packet{syn(0, true, 10), syn(0, false, 90), seg(1, true, 11, "he"), seg(2, true, 15, "o"), seg(1500, false, 91, "ok")}},
		{"gap at the end", "c:he [-2]c:o", false, []Packet{syn(0, true, 10), seg(1, true, 11, "he"), seg(2, true, 15, "o")}},
		{"packet cut short", "c:abc [-7]c:next", false, []Packet{syn(0, true, 10), cut, seg(2, true, 21, "next")}},
		{"started before the recording", "s:lo c:x", true, []Packet{seg(0, false, 500, "lo"), seg(1, true, 7, "x")}},
		{"sequence wraps around", "c:abcdef", false, []Packet{syn(0, true, 0xfffffffd), seg(1, true, 0xfffffffe, "abc"), seg(2, true, 1, "def")}},
		{"datagrams", "c:a c:b s:c", false, []Packet{dgram(true, "a"), dgram(true, "b"), dgram(false, "c")}},
		{"nothing", "", false, []Packet{syn(0, true, 1), seg(1, true, 2, "")}},
	} {
		c := Assemble(tt.packets)
		if got := text(c); got != tt.want || c.Midway != tt.midway || c.Truncated {
			t.Errorf("%s: %q midway=%v, want %q midway=%v", tt.name, got, c.Midway, tt.want, tt.midway)
		}
	}
}

// Whatever order segments arrive in, the stream comes out the same.
func TestAssembleShuffled(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	want := make([]byte, 20000)
	for i := range want {
		want[i] = byte(rnd.Uint32())
	}
	for range 50 {
		ps := []Packet{}
		for at := 0; at < len(want); {
			n := min(1+rnd.IntN(1400), len(want)-at)
			p := seg(1, true, uint32(at)+0xfffff000, string(want[at:at+n]))
			ps = append(ps, p)
			if rnd.IntN(4) == 0 {
				ps = append(ps, p)
			}
			at += n
		}
		rnd.Shuffle(len(ps), func(i, j int) { ps[i], ps[j] = ps[j], ps[i] })
		c := Assemble(slices.Insert(ps, 0, syn(0, true, 0xffffefff)))
		if len(c.Messages) != 1 || !bytes.Equal(c.Messages[0].Data, want) {
			t.Fatalf("%d messages", len(c.Messages))
		}
	}
}

func TestAssembleBounded(t *testing.T) {
	ps := []Packet{syn(0, true, 0)}
	for i := range 200 {
		ps = append(ps, seg(1, true, uint32(1+i*10000), strings.Repeat("x", 10000)))
	}
	if c := Assemble(ps); !c.Truncated || len(c.Messages) != 1 || len(c.Messages[0].Data) != MaxBytes {
		t.Errorf("truncated=%v", c.Truncated)
	}
	ps = nil
	for range 3 * maxMessages {
		ps = append(ps, Packet{Data: []byte("x"), Len: 1})
	}
	if c := Assemble(ps); !c.Truncated || len(c.Messages) != maxMessages {
		t.Errorf("%d datagrams", len(c.Messages))
	}
}

func zipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func deflated(s string) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func say(from, data string) Message { return Message{Time: t0, From: from, Data: []byte(data)} }

func TestHTTP(t *testing.T) {
	get := "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
	gz := zipped("compressed text")
	ok := func(h, body string) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s", h, len(body), body)
	}
	for _, tt := range []struct {
		name string
		ms   []Message
		want string // request body > response body, ! marks an incomplete one
	}{
		{"post", []Message{say("client", "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 7\r\n\r\n{\"a\":1}"), say("server", ok("", "done"))}, `{"a":1}>done`},
		{"keep-alive", []Message{say("client", get), say("server", ok("", "one")), say("client", get), say("server", ok("", "two"))}, ">one >two"},
		{"pipelined", []Message{say("client", get+get), say("server", ok("", "one")+ok("", "two"))}, ">one >two"},
		{"chunked", []Message{say("client", get), say("server", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")}, ">abcde"},
		{"gzip", []Message{say("client", get), say("server", ok("Content-Encoding: gzip\r\n", gz))}, ">compressed text"},
		{"deflate", []Message{say("client", get), say("server", ok("Content-Encoding: deflate\r\n", deflated("zlib text")))}, ">zlib text"},
		{"mislabelled", []Message{say("client", get), say("server", ok("Content-Encoding: gzip\r\n", "plain"))}, ">plain"},
		{"head", []Message{say("client", "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"+get), say("server", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"+ok("", "x"))}, "> >x"},
		{"continue", []Message{say("client", "POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n"), say("server", "HTTP/1.1 100 Continue\r\n\r\n"), say("client", "hi"), say("server", ok("", "yes"))}, "hi>yes"},
		{"websocket", []Message{say("client", get), say("server", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n\x81\x02hi"), say("client", get)}, ">"},
		{"until the end", []Message{say("client", get), say("server", "HTTP/1.0 200 OK\r\n\r\nall of it")}, ">all of it"},
		{"unfinished body", []Message{say("client", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 50\r\n\r\nhalf")}, "half!"},
		{"joined midway", []Message{say("server", "rest of something"), say("client", "tail"), say("client", get), say("server", ok("", "one"))}, ">one"},
		{"gap in the response", []Message{say("client", get), say("server", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"), {From: "server", Data: []byte("ghi"), Missing: 3}}, ">abc!"},
		{"body without a length", []Message{say("client", "POST / HTTP/1.1\r\nHost: a\r\n\r\nq=1"), say("server", ok("", "x"))}, ">x"},
		{"no response", []Message{say("client", get)}, ""},
		{"not HTTP", []Message{say("client", "EHLO there\r\n\r\n"), say("server", "250 ok")}, "none"},
		{"garbage", []Message{say("client", "GET \x00\xff / HTTP/1.1\r\n:\r\n\r\n")}, "none"},
	} {
		xs, more := parseHTTP(tt.ms)
		var got []string
		show := func(m *HTTPMessage) string {
			if m.Incomplete {
				return string(m.Body) + "!"
			}
			return string(m.Body)
		}
		for _, x := range xs {
			s := show(x.Request)
			if x.Response != nil {
				s += ">" + show(x.Response)
			}
			got = append(got, s)
		}
		if want := slices.Contains([]string{"websocket", "joined midway", "gap in the response", "not HTTP", "garbage", "body without a length"}, tt.name); more != want {
			t.Errorf("%s: other data = %v", tt.name, more)
		}
		if xs == nil {
			got = []string{"none"}
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, s, tt.want)
		}
	}
	x, _ := parseHTTP([]Message{say("client", "PUT /a HTTP/1.1\r\nhost: B\r\nX-odd-Case: 1\r\n\r\n")})
	if len(x) != 1 || x[0].Request.Head != "PUT /a HTTP/1.1\r\nhost: B\r\nX-odd-Case: 1" {
		t.Errorf("headers must be shown as sent: %+v", x)
	}
}

func TestInflateBounded(t *testing.T) {
	bomb := zipped(strings.Repeat("0", 3*maxInflated/4))
	var ms []Message
	for range 10 {
		ms = append(ms, say("client", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), say("server", fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(bomb), bomb)))
	}
	total := 0
	xs, _ := parseHTTP(ms)
	for _, x := range xs {
		total += len(x.Response.Body)
	}
	if len(xs) != 10 || total > maxInflated+10*len(bomb) || !xs[1].Response.Incomplete {
		t.Errorf("%d exchanges, %d bytes", len(xs), total)
	}
}

func FuzzHTTP(f *testing.F) {
	f.Add([]byte("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi"), []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.0\r\n\r\n"), []byte("HTTP/1.1 100 \r\n\r\nHTTP/1.1 200 OK\r\n\r\n"+zipped("x")))
	f.Fuzz(func(t *testing.T, c, s []byte) {
		half := len(c) / 2
		ms := []Message{{Time: t0, From: "client", Data: c[:half]}, {Time: t0, From: "server", Data: s}, {Time: t0, From: "client", Data: c[half:]}}
		xs, _ := parseHTTP(ms)
		if _, err := json.Marshal(xs); err != nil {
			t.Error(err)
		}
	})
}

// The input is a list of 8-byte packet descriptions.
func FuzzAssemble(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 2, 5, 1, 2, 0, 0, 0, 0, 9, 5, 200})
	f.Fuzz(func(t *testing.T, b []byte) {
		var ps []Packet
		at, sent := t0, 0
		for ; len(b) >= 8; b = b[8:] {
			at = at.Add(time.Duration(b[7]) * 10 * time.Millisecond)
			p := Packet{Time: at, FromClient: b[0]&1 != 0, TCP: b[0]&2 == 0, SYN: b[1]&1 != 0, Seq: binary.BigEndian.Uint32(b[2:]), Data: make([]byte, b[6]), Len: int(b[6]) + int(b[1]>>4)}
			sent += len(p.Data)
			ps = append(ps, p)
		}
		got := 0
		for _, m := range Assemble(ps).Messages {
			if got += len(m.Data); m.Missing < 0 {
				t.Errorf("message %+v", m)
			}
		}
		if got > sent {
			t.Errorf("%d bytes out of %d", got, sent)
		}
	})
}
