package decode_test

import (
	"bytes"
	"testing"
	"time"

	. "github.com/ableinc/netwatch/internal/decode"
)

// Hostile framing must not make parsing expensive: a handshake message split
// into thousands of one-byte records, the largest input the inspector buffers.
func TestClientHelloWorstCaseIsCheap(t *testing.T) {
	msg := append([]byte{1, 0, 0x3f, 0xff}, make([]byte, 4000)...)
	var b []byte
	for _, c := range msg {
		b = append(b, 22, 3, 1, 0, 1, c)
	}
	b = b[:min(len(b), MaxClientHello)]
	start := time.Now()
	const rounds = 100
	for range rounds {
		_, _ = ParseTLSRecords(b)
	}
	if per := time.Since(start) / rounds; per > 5*time.Millisecond {
		t.Errorf("%s per parse", per)
	} else {
		t.Logf("%s per parse", per)
	}
	_, _ = ParseDNS(bytes.Repeat([]byte{0xc0}, 65535))
}
