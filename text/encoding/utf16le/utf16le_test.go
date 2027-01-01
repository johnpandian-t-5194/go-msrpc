// Added by ZOHO Corporation, see README.md in third_party.

package utf16le

import (
	"bytes"
	"testing"
)

func TestTexts(t *testing.T) {
	for text, want := range map[string][]byte{
		"":           {},
		"aé":         {0x61, 0, 0xe9, 0},
		"\u20ac":     {0xac, 0x20},
		"\U0001f4be": {0x3d, 0xd8, 0xbe, 0xdc},
	} {
		if b, err := Encode(text); err != nil || !bytes.Equal(b, want) {
			t.Errorf("%q: % x, %v", text, b, err)
		}
		if s, err := Decode(want); err != nil || s != text {
			t.Errorf("% x: %q, %v", want, s, err)
		}
	}
}

func TestWhatIsNoLetter(t *testing.T) {
	for name, b := range map[string][]byte{"half a letter": {0x61, 0, 0x62}, "half a pair": {0x61, 0, 0x3d, 0xd8}} {
		if s, err := Decode(b); err != nil || s != "a\ufffd" {
			t.Errorf("%s: %q, %v", name, s, err)
		}
	}
	if b, err := Encode("a\xff"); err != nil || !bytes.Equal(b, []byte{0x61, 0, 0xfd, 0xff}) {
		t.Errorf("% x, %v", b, err)
	}
}
