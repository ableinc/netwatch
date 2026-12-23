package content

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	maxExchanges = 200
	maxInflated  = 4 << 20 // of all bodies together
)

// Exchange is an HTTP/1 request and its response.
type Exchange struct {
	Request  *HTTPMessage `json:"request"`
	Response *HTTPMessage `json:"response,omitempty"`
}

// HTTPMessage is one request or response as sent, but with the body
// de-chunked and, if Decoded is set, decompressed.
type HTTPMessage struct {
	Time       time.Time `json:"time"`
	Head       string    `json:"head"` // start line and headers
	Body       []byte    `json:"body,omitempty"`
	Encoding   string    `json:"encoding,omitzero"` // Content-Encoding
	Decoded    bool      `json:"decoded,omitzero"`
	Incomplete bool      `json:"incomplete,omitzero"` // the rest was not recorded, is too long or has not been sent yet
}

// stream is the gapless data of one side from its first HTTP message on.
type stream struct {
	data   []byte
	starts []int // offset at which each message starts
	times  []time.Time
	r      *bufio.Reader
	src    *bytes.Reader
}

// from collects the data of one side, starting at the first message in ms that
// looks right and ending at the first gap.
func from(ms []Message, name string, looksRight func([]byte) bool) (*stream, int) {
	s, first := &stream{}, -1
	for i, m := range ms {
		if m.From != name {
			continue
		}
		if first < 0 {
			if !looksRight(m.Data) {
				continue
			}
			first = i
		} else if m.Missing > 0 {
			break
		}
		s.starts, s.times = append(s.starts, len(s.data)), append(s.times, m.Time)
		s.data = append(s.data, m.Data...)
	}
	s.src = bytes.NewReader(s.data)
	s.r = bufio.NewReader(s.src)
	return s, first
}

func (s *stream) pos() int { return len(s.data) - s.src.Len() - s.r.Buffered() }

// head starts a message at the current position. It is nil at the end or when
// the headers are incomplete.
func (s *stream) head() *HTTPMessage {
	rest := s.data[s.pos():]
	end := bytes.Index(rest, []byte("\r\n\r\n"))
	if end < 0 {
		return nil
	}
	i := sort.SearchInts(s.starts, s.pos()+1) - 1
	return &HTTPMessage{Time: s.times[i], Head: strings.ToValidUTF8(string(rest[:end]), "\uFFFD")}
}

func isRequest(b []byte) bool {
	line, _, _ := bytes.Cut(b[:min(len(b), 8192)], []byte("\r\n"))
	return bytes.HasSuffix(line, []byte(" HTTP/1.1")) || bytes.HasSuffix(line, []byte(" HTTP/1.0"))
}

func isResponse(b []byte) bool { return bytes.HasPrefix(b, []byte("HTTP/1.")) }

// parseHTTP returns the HTTP/1 exchanges in a conversation, if there are any,
// and whether it contains anything else.
func parseHTTP(ms []Message) (out []Exchange, more bool) {
	client, first := from(ms, "client", isRequest)
	if first < 0 {
		return nil, len(ms) > 0
	}
	server, _ := from(ms[first:], "server", isResponse)
	replies := server // stays when server is given up on
	budget := maxInflated
	for len(out) < maxExchanges {
		m := client.head()
		if m == nil {
			break
		}
		req, err := http.ReadRequest(client.r)
		if err != nil {
			break
		}
		m.read(req.Body, req.Header, &budget)
		x := Exchange{Request: m}
		upgraded := false
		for server != nil {
			if x.Response = server.head(); x.Response == nil {
				server = nil
				break
			}
			resp, err := http.ReadResponse(server.r, req)
			if err != nil {
				x.Response, server = nil, nil
				break
			}
			x.Response.read(resp.Body, resp.Header, &budget)
			upgraded = resp.StatusCode == http.StatusSwitchingProtocols || (req.Method == http.MethodConnect && resp.StatusCode/100 == 2)
			if resp.StatusCode >= 200 || upgraded {
				break // otherwise the final response is still to come
			}
		}
		out = append(out, x)
		if m.Incomplete || upgraded { // what follows is not HTTP
			break
		}
	}
	total := 0
	for _, m := range ms {
		total += len(m.Data)
	}
	return out, client.pos()+replies.pos() < total
}

func (m *HTTPMessage) read(body io.Reader, h http.Header, budget *int) {
	raw, err := io.ReadAll(io.LimitReader(body, MaxBytes)) // MaxBytes also limits the input
	m.Body, m.Incomplete = raw, err != nil
	m.Encoding = strings.ToLower(strings.TrimSpace(strings.ToValidUTF8(h.Get("Content-Encoding"), "")))
	if len(raw) == 0 || m.Encoding == "" || m.Encoding == "identity" {
		return
	}
	var r io.Reader
	switch m.Encoding {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(raw))
	case "deflate": // zlib by the standard, but some servers leave its header out
		if r, err = zlib.NewReader(bytes.NewReader(raw)); err != nil {
			r, err = flate.NewReader(bytes.NewReader(raw)), nil
		}
	default:
		return
	}
	if err != nil {
		return
	}
	plain, err := io.ReadAll(io.LimitReader(r, int64(*budget)))
	*budget -= len(plain)
	if len(plain) == 0 {
		return // not compressed after all, or no budget left
	}
	m.Body, m.Decoded = plain, true
	m.Incomplete = m.Incomplete || err != nil || *budget == 0
}
