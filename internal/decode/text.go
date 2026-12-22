package decode

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// CleanText makes a network-supplied string safe to store and print: invalid
// UTF-8, control and formatting characters are removed and the length is capped
// at limit bytes. This stops terminal escape and bidi tricks at the source.
func CleanText(b []byte, limit int) string {
	plain := len(b) <= limit
	if plain {
		for _, c := range b {
			if c < 0x20 || c >= 0x7f {
				plain = false
				break
			}
		}
	}
	if plain {
		return strings.TrimSpace(string(b))
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		if (r == utf8.RuneError && n <= 1) || !unicode.IsPrint(r) {
			continue
		}
		if sb.Len()+utf8.RuneLen(r) > limit {
			break
		}
		sb.WriteRune(r)
	}
	return strings.TrimSpace(sb.String())
}
