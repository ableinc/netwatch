package decode

import (
	"encoding/binary"
	"strings"
)

// MaxClientHello bounds the bytes buffered while waiting for a ClientHello.
const MaxClientHello = 16 << 10

// ClientHello holds the metadata taken from a TLS ClientHello.
type ClientHello struct {
	SNI  string
	ALPN []string
	ECH  bool // encrypted client hello offered: SNI may be only the outer name
}

// IsTLSHandshake reports whether b looks like the start of a TLS handshake record.
func IsTLSHandshake(b []byte) bool {
	return len(b) >= 3 && b[0] == 22 && b[1] == 3 && b[2] <= 4
}

// ParseTLSRecords extracts a ClientHello from the start of a TLS byte stream.
// It returns ErrTruncated while more bytes are needed.
func ParseTLSRecords(b []byte) (*ClientHello, error) {
	var hs []byte
	for first := true; ; first = false {
		if len(b) < 5 {
			return nil, ErrTruncated
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		if !IsTLSHandshake(b) || n == 0 || n > MaxClientHello {
			return nil, errMalformed
		}
		body := b[5:min(len(b), 5+n)]
		if first && len(body) >= 4 && len(body) == n {
			// Common case: the whole message is in one record, no copy needed.
			if ch, err := ParseClientHello(body); err != ErrTruncated {
				return ch, err
			}
		}
		hs = append(hs, body...)
		if ch, err := ParseClientHello(hs); err != ErrTruncated {
			return ch, err
		}
		if len(b) < 5+n {
			return nil, ErrTruncated
		}
		b = b[5+n:]
	}
}

// ParseClientHello decodes a ClientHello handshake message, header included.
func ParseClientHello(b []byte) (*ClientHello, error) {
	if len(b) < 4 {
		return nil, ErrTruncated
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if b[0] != 1 || n > MaxClientHello {
		return nil, errMalformed
	}
	if len(b) < 4+n {
		return nil, ErrTruncated
	}
	r := reader{b: b[4 : 4+n]}
	r.skip(2 + 32) // version, random
	r.skip(int(r.u8()))
	r.skip(int(r.u16()))
	r.skip(int(r.u8()))
	exts := reader{b: r.take(int(r.u16()))}
	if r.bad {
		return nil, errMalformed
	}
	ch := &ClientHello{}
	for len(exts.b) > 0 && !exts.bad {
		typ := exts.u16()
		ext := reader{b: exts.take(int(exts.u16()))}
		switch typ {
		case 0: // server_name
			list := reader{b: ext.take(int(ext.u16()))}
			for len(list.b) > 0 && !list.bad {
				kind, name := list.u8(), list.take(int(list.u16()))
				if kind == 0 && ch.SNI == "" {
					ch.SNI = CleanHost(name)
				}
			}
		case 16: // ALPN
			list := reader{b: ext.take(int(ext.u16()))}
			for len(list.b) > 0 && !list.bad && len(ch.ALPN) < 8 {
				if p := CleanText(list.take(int(list.u8())), 32); p != "" {
					ch.ALPN = append(ch.ALPN, p)
				}
			}
		case 0xfe0d:
			ch.ECH = true
		}
	}
	if exts.bad {
		return nil, errMalformed
	}
	return ch, nil
}

// CleanHost validates a hostname from the wire, returning "" if it contains
// anything that does not belong in one.
func CleanHost(b []byte) string {
	if len(b) == 0 || len(b) > 253 {
		return ""
	}
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return ""
		}
	}
	return strings.TrimSuffix(strings.ToLower(string(b)), ".")
}

// reader is a bounds-checked cursor. After a short read it reports bad and
// yields zero values.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad, r.b = true, nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) skip(n int) { r.take(n) }

func (r *reader) u8() uint8 {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

// varint reads a QUIC variable-length integer.
func (r *reader) varint() uint64 {
	if len(r.b) == 0 {
		r.bad = true
		return 0
	}
	b := r.take(1 << (r.b[0] >> 6))
	if b == nil {
		return 0
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:] {
		v = v<<8 | uint64(c)
	}
	return v
}
