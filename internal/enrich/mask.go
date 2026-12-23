package enrich

import (
	"bytes"
	"strings"
)

// Masker overwrites passwords, tokens and card numbers in the plaintext of one
// flow with asterisks. Lengths do not change, so the result can still be
// reassembled and parsed. It looks at one packet at a time, in the order they
// arrive, and only knows common ways to send a secret: it reduces what leaks but
// cannot promise that nothing does.
type Masker struct {
	open [2]ending // per direction, a secret that goes on in the next packet
	auth bool      // the client is answering a mail server's login prompts
}

// ending is what ends a secret.
type ending uint8

const (
	endNone  ending = iota
	endLine         // the end of the line
	endParam        // whatever cannot be in a form field or URL parameter
	endQuote        // a quote that is not escaped
	endTag          // an XML tag
)

var (
	secretHeaders = []string{"auth", "cookie", "token", "secret", "password", "key"} // parts of names
	secretParams  = []string{"password=", "passwd=", "passphrase=", "pwd=", "pass=", "token=", "secret=", "api_key=", "apikey="}
	secretFields  = []string{`password"`, `passwd"`, `passphrase"`, `pwd"`, `token"`, `secret"`, `api_key"`, `apikey"`}
	secretTags    = []string{"password>", "passwd>", "token>", "secret>"}
)

// Mask overwrites secrets in b, a packet of the named protocol.
func (m *Masker) Mask(b []byte, app string, fromClient bool) {
	dir := 0
	if fromClient {
		dir = 1
		switch app {
		case "telnet": // passwords arrive one key at a time; the server echoes the rest
			fill(b)
			return
		case "mqtt":
			if i := mqttConnect(b); i > 0 && b[i]&0x40 != 0 {
				fill(b[min(i+3, len(b)):])
				return
			}
		}
	}
	if m.auth {
		if fromClient {
			fill(b)
			return
		}
		m.auth = bytes.HasPrefix(b, []byte("334")) || bytes.HasPrefix(b, []byte("+"))
	}
	from := 0
	if e := m.open[dir]; e != endNone {
		from = m.value(b, 0, e, dir)
	}
	low := lower(b)
	for i := from; i < len(b); {
		end := len(b)
		if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
			end = i + n + 1
		}
		if at := m.line(low[i:end], app, fromClient); at > 0 {
			m.value(b, i+at, endLine, dir)
		}
		i = end
	}
	find := func(names []string, fn func(after int)) {
		for _, name := range names {
			for i := from; ; {
				n := bytes.Index(low[i:], []byte(name))
				if n < 0 {
					break
				}
				i += n + len(name)
				fn(i)
			}
		}
	}
	find(secretParams, func(i int) { m.value(b, i, endParam, dir) })
	find(secretFields, func(i int) {
		if bytes.HasPrefix(b[i:], []byte("\r\n\r\n")) { // a part of a multipart form
			m.value(b, i+4, endLine, dir)
			return
		}
		rest := bytes.TrimLeft(b[i:], " \t\r\n")
		if len(rest) == 0 || rest[0] != ':' {
			return
		}
		if rest = bytes.TrimLeft(rest[1:], " \t\r\n"); len(rest) > 0 && rest[0] == '"' {
			m.value(b, len(b)-len(rest)+1, endQuote, dir)
		}
	})
	find(secretTags, func(i int) { m.value(b, i, endTag, dir) })
	if textual(b) {
		eachCard(b, func(start, end int) bool { fill(b[start:end]); return true })
	}
}

// line returns where the secret in a line of lower-case text starts, or 0.
func (m *Masker) line(l []byte, app string, fromClient bool) int {
	if name, _, ok := bytes.Cut(l[:min(len(l), 64)], []byte(":")); ok && !bytes.ContainsAny(name, " \t\"'<>{}/") {
		for _, s := range secretHeaders {
			if bytes.Contains(name, []byte(s)) {
				return len(name) + 1
			}
		}
	}
	if !fromClient {
		return 0
	}
	switch app {
	case "ftp", "pop3", "smtp":
		if bytes.HasPrefix(l, []byte("pass ")) {
			return 5
		}
		if app != "ftp" && bytes.HasPrefix(l, []byte("auth ")) {
			m.auth = true
			return 5
		}
	case "imap":
		tag, cmd, _ := bytes.Cut(l, []byte(" "))
		for _, c := range []string{"login ", "authenticate "} {
			if bytes.HasPrefix(cmd, []byte(c)) {
				m.auth = c != "login "
				return len(tag) + 1 + len(c)
			}
		}
	}
	return 0
}

// value masks from i to where e says and returns the position after that.
func (m *Masker) value(b []byte, i int, e ending, dir int) int {
	m.open[dir] = endNone
	for ; i < len(b); i++ {
		c := b[i]
		switch e {
		case endLine:
			if c == '\r' || c == '\n' {
				return i
			}
			if c == ' ' {
				continue
			}
		case endParam:
			if c <= ' ' || strings.IndexByte(`&;,"'<`, c) >= 0 {
				return i
			}
		case endQuote:
			if c == '"' {
				return i
			}
			if c == '\\' && i+1 < len(b) {
				b[i] = '*'
				i++
			}
		case endTag:
			if c == '<' {
				return i
			}
		}
		b[i] = '*'
	}
	m.open[dir] = e
	return i
}

// fill masks everything but line ends.
func fill(b []byte) {
	for i, c := range b {
		if c != '\r' && c != '\n' {
			b[i] = '*'
		}
	}
}

// lower converts ASCII only: bytes.ToLower can change the length.
func lower(b []byte) []byte {
	out := bytes.Clone(b)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return out
}
