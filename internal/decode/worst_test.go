package decode_test

import (
	"bytes"
	"testing"
	"time"

	. "github.com/ableinc/netwatch/internal/decode"
)

// Hostile framing must not make parsing expensive: a handshake message split
// into thousands of one-byte records, up to the largest input the inspector
// buffers. The cost must grow with the size, not with its square. Comparing two
// sizes works on slow machines too, where a time limit does not.
func TestClientHelloWorstCaseIsCheap(t *testing.T) {
	msg := append([]byte{1, 0, 0x3f, 0xff}, make([]byte, 4000)...)
	var b []byte
	for _, c := range msg {
		b = append(b, 22, 3, 1, 0, 1, c)
	}
	b = b[:min(len(b), MaxClientHello)]
	const factor = 16 // a square would make it 256 times as expensive
	small, large := time.Duration(1<<62), time.Duration(1<<62)
	for range 200 { // the fastest round is the one least disturbed by other processes
		start := time.Now()
		for range factor {
			_, _ = ParseTLSRecords(b[:len(b)/factor])
		}
		mid := time.Now()
		_, _ = ParseTLSRecords(b)
		small, large = min(small, mid.Sub(start)), min(large, time.Since(mid))
	}
	t.Logf("%s for %d bytes, %s for %d times a part of that", large, len(b), small, factor)
	if large > 4*small {
		t.Error("the cost grows faster than the size")
	}
	_, _ = ParseDNS(bytes.Repeat([]byte{0xc0}, 65535))
}
