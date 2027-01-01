// Changed by ZOHO Corporation, see README.md in third_party.

package crypto

import (
	"encoding/binary"
	"errors"
	"hash"
	"io"

	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"hash/crc32"

	"golang.org/x/crypto/md4"
)

func MD4(ms ...any) ([]byte, error) {
	return MakeHash(md4.New(), ms...)
}

func HMACSHA256(k []byte, ms ...any) ([]byte, error) {
	return HMAC(k, sha256.New, ms...)
}

func MD5(ms ...any) ([]byte, error) {
	return MakeHash(md5.New(), ms...)
}

func HMACMD5(k []byte, ms ...any) ([]byte, error) {
	return HMAC(k, md5.New, ms...)
}

func HMAC(k []byte, h func() hash.Hash, ms ...any) ([]byte, error) {
	return MakeHash(hmac.New(h, k), ms...)
}

func RC4K(k []byte, m []byte) error {
	cipher, err := rc4.NewCipher(k)
	if err != nil {
		return err
	}
	cipher.XORKeyStream(m, m)
	return nil
}

func WriteHash(h io.Writer, ms ...any) error {
	for _, m := range ms {
		switch m := m.(type) {
		case [][]byte:
			for _, b := range m {
				if _, err := h.Write(b); err != nil {
					return err
				}
			}
		case []byte:
			if _, err := h.Write(m); err != nil {
				return err
			}
		default:
			if err := binary.Write(h, binary.LittleEndian, m); err != nil {
				return err
			}
		}
	}
	return nil
}

func MakeHash(h hash.Hash, ms ...any) ([]byte, error) {
	if err := WriteHash(h, ms...); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func Nonce(n int) ([]byte, error) {
	var b = make([]byte, n)
	if r, err := rand.Read(b); err != nil {
		return nil, err
	} else if r != n {
		return nil, errors.New("nonce generation number read mismatch.")
	}

	return b, nil
}

func CRC32(m []byte) ([]byte, error) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, crc32.ChecksumIEEE(m))
	return b, nil
}
