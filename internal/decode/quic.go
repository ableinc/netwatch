package decode

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf

	maxQUICInitials = 12 // Initial packets examined per connection
	maxCryptoChunks = 64
)

var (
	quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// QUICHello reassembles the ClientHello of one QUIC connection from client
// Initial packets. Initial keys derive from a connection ID that is sent in the
// clear, so this reads a public handshake; application data stays opaque.
type QUICHello struct {
	aead   cipher.AEAD
	hp     cipher.Block
	iv     []byte
	seen   int
	size   int
	chunks []cryptoChunk
}

type cryptoChunk struct {
	off  int
	data []byte
}

// IsQUICInitial reports whether b starts with a QUIC v1 or v2 Initial packet.
func IsQUICInitial(b []byte) bool {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return false
	}
	switch binary.BigEndian.Uint32(b[1:]) {
	case quicV1:
		return b[0]>>4&3 == 0
	case quicV2:
		return b[0]>>4&3 == 1
	}
	return false
}

// Add processes one client datagram. It returns ErrTruncated while more packets
// are needed; any other error is final.
func (q *QUICHello) Add(datagram []byte) (*ClientHello, error) {
	for IsQUICInitial(datagram) { // Initials can be coalesced
		if q.seen++; q.seen > maxQUICInitials {
			return nil, errMalformed
		}
		rest, err := q.packet(datagram)
		if err != nil {
			return nil, err
		}
		datagram = rest
	}
	if len(q.chunks) == 0 {
		if q.seen == 0 {
			return nil, errMalformed
		}
		return nil, ErrTruncated
	}
	return ParseClientHello(q.contiguous())
}

func (q *QUICHello) packet(b []byte) (rest []byte, err error) {
	version := binary.BigEndian.Uint32(b[1:])
	r := reader{b: b[5:]}
	dcid := r.take(int(r.u8()))
	scid := r.take(int(r.u8()))
	r.skip(int(min(r.varint(), 1<<20))) // token
	length := int(min(r.varint(), 1<<20))
	pnOff := len(b) - len(r.b)
	if r.bad || len(dcid) > 20 || len(scid) > 20 || length < 20 || length > len(r.b) {
		return nil, errMalformed
	}
	rest = r.b[length:]
	if q.aead == nil {
		if err := q.deriveKeys(version, dcid); err != nil {
			return nil, err
		}
	}
	// Work on a copy: header protection and AEAD opening modify the packet.
	pkt := slices.Clone(b[:pnOff+length])
	var mask [16]byte
	q.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&3) + 1
	nonce := slices.Clone(q.iv)
	for i := range pnLen {
		pkt[pnOff+i] ^= mask[1+i]
		// Client Initial packet numbers start at 0 and stay tiny, so the
		// truncated number is the full number.
		nonce[len(nonce)-pnLen+i] ^= pkt[pnOff+i]
	}
	hdr, body := pkt[:pnOff+pnLen], pkt[pnOff+pnLen:]
	plain, err := q.aead.Open(body[:0], nonce, body, hdr)
	if err != nil {
		return nil, errMalformed
	}
	return rest, q.frames(plain)
}

func (q *QUICHello) frames(b []byte) error {
	r := reader{b: b}
	for len(r.b) > 0 && !r.bad {
		switch typ := r.varint(); typ {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK
			r.varint()
			r.varint()
			ranges := r.varint()
			r.varint()
			for i := uint64(0); i < ranges && !r.bad; i++ {
				r.varint()
				r.varint()
			}
			if typ == 3 {
				r.varint()
				r.varint()
				r.varint()
			}
		case 6: // CRYPTO
			off, n := r.varint(), r.varint()
			if off > MaxClientHello || n > MaxClientHello {
				return errMalformed
			}
			data := r.take(int(n))
			if r.bad || q.size+len(data) > MaxClientHello || len(q.chunks) >= maxCryptoChunks {
				return errMalformed
			}
			q.size += len(data)
			q.chunks = append(q.chunks, cryptoChunk{int(off), data})
		default: // CONNECTION_CLOSE or something that does not belong here
			return errMalformed
		}
	}
	if r.bad {
		return errMalformed
	}
	return nil
}

// contiguous joins the received chunks up to the first gap.
func (q *QUICHello) contiguous() []byte {
	slices.SortFunc(q.chunks, func(a, b cryptoChunk) int { return a.off - b.off })
	var out []byte
	for _, c := range q.chunks {
		if c.off > len(out) {
			break
		}
		if skip := len(out) - c.off; skip < len(c.data) {
			out = append(out, c.data[skip:]...)
		}
	}
	return out
}

func (q *QUICHello) deriveKeys(version uint32, dcid []byte) error {
	salt, prefix := quicSaltV1, "quic "
	if version == quicV2 {
		salt, prefix = quicSaltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return err
	}
	secret, err := expandLabel(initial, "client in", 32)
	if err != nil {
		return err
	}
	key, err1 := expandLabel(secret, prefix+"key", 16)
	iv, err2 := expandLabel(secret, prefix+"iv", 12)
	hp, err3 := expandLabel(secret, prefix+"hp", 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return errMalformed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	if q.hp, err = aes.NewCipher(hp); err != nil {
		return err
	}
	q.iv = iv
	q.aead, err = cipher.NewGCM(block)
	return err
}

// expandLabel is HKDF-Expand-Label from RFC 8446 with an empty context.
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	info := []byte{byte(n >> 8), byte(n), byte(6 + len(label))}
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}
