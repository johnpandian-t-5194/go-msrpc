// Added by ZOHO Corporation, see README.md in third_party.

package crypto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"

	krb_crypto "github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/types"
)

// kinds are the types of encryption with the length of their keys.
var kinds = map[int32]int{17: 16, 18: 32, 19: 16, 20: 32}

// side is one direction of a session: the messages of the client, or those of the server.
func side(t *testing.T, kind int32, client, subkey bool) *AESCTSHMACSHA1 {
	t.Helper()
	e, err := krb_crypto.GetEtype(kind)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCipher(context.Background(), CipherSetting{Type: e, Key: types.EncryptionKey{KeyType: kind, KeyValue: bytes.Repeat([]byte{7}, kinds[kind])}, IsSubKey: subkey, IsLocal: client})
	if err != nil {
		t.Fatal(err)
	}
	return c.(*AESCTSHMACSHA1)
}

// message is one message on its way. head and trailer are only signed, and a message of HTTP has none.
type message struct{ head, text, trailer, token []byte }

func (m message) clone() message {
	return message{slices.Clone(m.head), slices.Clone(m.text), slices.Clone(m.trailer), slices.Clone(m.token)}
}

// said is the text of the message with a number.
func said(n uint64) string {
	return fmt.Sprintf("what the server says in more than one block, %d", n)
}

// form is one way to protect a message.
type form struct {
	name string
	make func(c Cipher, number uint64) (message, error)
	read func(c Cipher, number uint64, m message) (bool, error)
	// open says that the text goes out as it is.
	open bool
}

var forms = []form{
	{"sealed, HTTP", func(c Cipher, n uint64) (message, error) {
		m := message{text: []byte(said(n))}
		token, err := c.Wrap(context.Background(), n, m.text, true)
		m.token = token
		return m, err
	}, func(c Cipher, n uint64, m message) (bool, error) {
		_, ok, err := c.Unwrap(context.Background(), n, m.text, m.token)
		return ok, err
	}, false},
	{"sealed, RPC", func(c Cipher, n uint64) (message, error) {
		m := message{head: []byte("the head"), text: []byte(said(n)), trailer: []byte("the end.")}
		token, err := c.WrapEx(context.Background(), n, [][]byte{m.head, m.text, m.trailer}, [][]byte{m.text})
		m.token = token
		return m, err
	}, func(c Cipher, n uint64, m message) (bool, error) {
		return c.UnwrapEx(context.Background(), n, [][]byte{m.head, m.text, m.trailer}, [][]byte{m.text}, m.token)
	}, false},
	{"signed", func(c Cipher, n uint64) (message, error) {
		m := message{head: []byte("the head"), text: []byte(said(n)), trailer: []byte("the end.")}
		token, err := c.MakeSignature(context.Background(), n, [][]byte{m.head, m.text, m.trailer})
		m.token = token
		return m, err
	}, func(c Cipher, n uint64, m message) (bool, error) {
		return c.VerifySignature(context.Background(), n, [][]byte{m.head, m.text, m.trailer}, m.token)
	}, true},
}

func each(t *testing.T, do func(t *testing.T, f form, kind int32, server *AESCTSHMACSHA1)) {
	for _, kind := range []int32{17, 18, 19, 20} {
		for _, f := range forms {
			t.Run(fmt.Sprintf("%s, type %d", f.name, kind), func(t *testing.T) { do(t, f, kind, side(t, kind, false, true)) })
		}
	}
}

func made(t *testing.T, f form, c Cipher, number uint64) message {
	t.Helper()
	m, err := f.make(c, number)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// refused reads a message that must not be taken.
func refused(t *testing.T, what string, f form, c Cipher, number uint64, m message, want error) {
	t.Helper()
	ok, err := f.read(c, number, m.clone())
	if ok || want != nil && !errors.Is(err, want) {
		t.Errorf("%s: taken %v, %v", what, ok, err)
	}
}

const first = 0xfffffffe

func TestAMessageIsReadOnceInItsPlace(t *testing.T) {
	each(t, func(t *testing.T, f form, kind int32, server *AESCTSHMACSHA1) {
		one, two := made(t, f, server, first), made(t, f, server, first+1)
		if bytes.Contains(one.text, []byte("server")) != f.open {
			t.Fatalf("the text went out as %q", one.text)
		}
		// The number of a signature is not told apart from another change of it.
		other := ErrSequence
		if f.open {
			other = nil
		}
		refused(t, "the second message first", f, server, first, two, other)
		for i, m := range []message{one, two} {
			got := m.clone()
			if ok, err := f.read(server, first+uint64(i), got); !ok || err != nil || string(got.text) != said(first+uint64(i)) {
				t.Fatalf("message %d: %v, %v, %q", i, ok, err, got.text)
			}
		}
		refused(t, "the first message twice", f, server, first+1, one, other)
		// The number in the open header is easily changed, the encrypted one is not.
		again := one.clone()
		binary.BigEndian.PutUint64(again.token[8:], first+1)
		want := ErrHeader
		if f.open {
			want = nil
		}
		refused(t, "the first message with the number of the second", f, server, first+1, again, want)
		mixed := message{two.head, two.text, two.trailer, one.token}
		refused(t, "the text of another message", f, server, first, mixed, nil)
	})
}

func TestEveryChangedByteIsSeen(t *testing.T) {
	each(t, func(t *testing.T, f form, kind int32, server *AESCTSHMACSHA1) {
		m := made(t, f, server, first)
		for part, b := range map[string]func(*message) []byte{"head": func(m *message) []byte { return m.head }, "text": func(m *message) []byte { return m.text },
			"trailer": func(m *message) []byte { return m.trailer }, "token": func(m *message) []byte { return m.token }} {
			for at := range b(&m) {
				for _, bit := range []byte{1, 8, 128} {
					c := m.clone()
					b(&c)[at] ^= bit
					refused(t, fmt.Sprintf("bit %d of byte %d of the %s", bit, at, part), f, server, first, c, nil)
				}
			}
		}
		for n := range m.token {
			c := m.clone()
			c.token = c.token[:n]
			refused(t, fmt.Sprintf("%d bytes of the token", n), f, server, first, c, nil)
		}
		if !f.open {
			c := m.clone()
			c.text = nil
			refused(t, "no text", f, server, first, c, nil)
		}
	})
}

// Our own message that comes back has the right key, and the wrong direction.
func TestOurOwnMessageIsNotTheirs(t *testing.T) {
	each(t, func(t *testing.T, f form, kind int32, server *AESCTSHMACSHA1) {
		m := made(t, f, side(t, kind, true, true), first)
		want := ErrSender
		if f.open {
			want = nil
		}
		refused(t, "our own message", f, server, first, m, want)
		m.token[2] |= CFXFlagSendByAcceptor
		refused(t, "our own message under the flag of the other side", f, server, first, m, nil)
		refused(t, "a message with the key of the ticket", f, server, first, made(t, f, side(t, kind, false, false), first), nil)
	})
}

// Gokrb5 has the encryption of RFC 3962 and RFC 8009 from another source, and reads what stands inside a token of RFC 4121.
func TestATokenHoldsAnEncryptedMessageOfItsType(t *testing.T) {
	for kind := range kinds {
		for _, client := range []bool{true, false} {
			c := side(t, kind, client, true)
			text := bytes.Repeat([]byte("16 bytes of text"), 3)
			token, err := c.Wrap(context.Background(), 5, text, true)
			if err != nil {
				t.Fatal(err)
			}
			usage := uint32(22)
			if client {
				usage = 24
			}
			plain, err := krb_crypto.DecryptMessage(Rotate(append(slices.Clone(token[16:]), text...), -int(binary.BigEndian.Uint16(token[6:]))), c.setting.Key, usage)
			head := slices.Clone(token[:16])
			head[6], head[7] = 0, 0
			if want := append(bytes.Repeat([]byte("16 bytes of text"), 3), head...); err != nil || !bytes.Equal(plain, want) {
				t.Errorf("type %d, client %v: %q, %v", kind, client, plain, err)
			}
		}
	}
}

// The headers are those of Windows Server 2016 and 2025: over RPC the numbers follow the one of the login, over HTTP each is 0.
func TestTheHeadersOfWindows(t *testing.T) {
	rpc, http := forms[1], forms[0]
	server := side(t, 18, false, true)
	counted := made(t, rpc, server, 2000705012)
	if got := fmt.Sprintf("%x", counted.token[:16]); got != "050407ff0010001c00000000774055f4" {
		t.Error("over RPC:", got)
	}
	if ok, err := rpc.read(server, 2000705012, counted); !ok {
		t.Error("over RPC:", err)
	}
	zero := made(t, http, server, 0)
	if got := fmt.Sprintf("%x", zero.token[:16]); got != "050407ff0000001c0000000000000000" {
		t.Error("over HTTP:", got)
	}
	refused(t, "the number 0 where the login asked to count", http, server, 1966071160, zero, ErrSequence)
	client := side(t, 18, false, true)
	client.setting.NotCounted = true
	for _, number := range []uint64{1966071160, 1966071161} {
		m := zero.clone()
		if ok, err := http.read(client, number, m); !ok || string(m.text) != said(0) {
			t.Errorf("the number 0 in place of %d: %v", number, err)
		}
	}
	refused(t, "another number than 0", http, client, 1966071160, made(t, http, server, 7), ErrSequence)
	hidden := made(t, http, server, 7)
	binary.BigEndian.PutUint64(hidden.token[8:], 0)
	refused(t, "a number that was changed to 0", http, client, 1966071160, hidden, ErrHeader)
}
