// Changed by ZOHO Corporation, see README.md in third_party.

package utf16le

import (
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"
)

type UTF16LECodec struct{}

func NewEncoding() *UTF16LECodec {
	return &UTF16LECodec{}
}

func (c *UTF16LECodec) Encode(s string) ([]byte, error) {
	b := make([]byte, 0, 2*len(s))
	for _, r := range s {
		if hi, lo := utf16.EncodeRune(r); hi != utf8.RuneError {
			b = binary.LittleEndian.AppendUint16(b, uint16(hi))
			r = lo
		}
		b = binary.LittleEndian.AppendUint16(b, uint16(r))
	}
	return b, nil
}

// Decode writes U+FFFD for what is no letter, also for a last half letter.
func (c *UTF16LECodec) Decode(b []byte) (string, error) {
	u := make([]uint16, 0, len(b)/2+1)
	for ; len(b) > 1; b = b[2:] {
		u = append(u, binary.LittleEndian.Uint16(b))
	}
	if len(b) > 0 {
		u = append(u, utf8.RuneError)
	}
	return string(utf16.Decode(u)), nil
}

func Encode(s string) ([]byte, error) {
	return NewEncoding().Encode(s)
}

func Decode(b []byte) (string, error) {
	return NewEncoding().Decode(b)
}
