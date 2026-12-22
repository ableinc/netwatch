package decode

import (
	"encoding/hex"
	"testing"
)

// Client Initial IV from RFC 9001, appendix A.1.
func TestQUICKeyDerivationRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	var q QUICHello
	if err := q.deriveKeys(quicV1, dcid); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(q.iv); got != "fa044b2f42a3fd3b46fb255c" {
		t.Errorf("iv = %s", got)
	}
}
