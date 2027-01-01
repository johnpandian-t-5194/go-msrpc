// Changed by ZOHO Corporation, see README.md in third_party.

package crypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"github.com/oiweiwei/go-msrpc/ssp/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto/common"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto/etype"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/keyusage"
)

var (
	CFXFlagSendByAcceptor = uint8(0x01)
	CFXFlagSealed         = uint8(0x02)
	CFXFlagAcceptorSubKey = uint8(0x04)
)

// The parts of an inbound token that are not those of the next message of the other side (RFC 4121, sections 4.2.2, 4.2.4 and 4.2.6).
var (
	ErrToken    = errors.New("the header of the token is not that of an encrypted message")
	ErrSender   = errors.New("the token is not from the other side")
	ErrSequence = errors.New("the sequence number of the token is not the expected one")
	ErrHeader   = errors.New("the header of the token is not the encrypted one")
)

// AESCTSHMACSHA1 represents the integrity/confidentiality routines
// for the aes128-cts-hmac-sha1 and aes256-cts-hmac-sha1, and for
// the aes128-cts-hmac-sha256 and aes256-cts-hmac-sha384 (RFC 8009).
type AESCTSHMACSHA1 struct {
	setting CipherSetting
}

// signsEncrypted is true for the types that sign what is encrypted (RFC 8009), not what it was before.
func (c *AESCTSHMACSHA1) signsEncrypted() bool {
	switch c.setting.Type.GetETypeID() {
	case etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192:
		return true
	}
	return false
}

func (c *AESCTSHMACSHA1) checksumSize() int {
	return c.setting.Type.GetHMACBitLength() / 8
}

// rrc is the rotation of an encrypted token: the encrypted header and the checksum.
func (c *AESCTSHMACSHA1) rrc() int {
	return HeaderSize + c.checksumSize()
}

func NewAESCipher(ctx context.Context, setting CipherSetting) (Cipher, error) {
	return &AESCTSHMACSHA1{setting: setting}, nil
}

func (c *AESCTSHMACSHA1) ChecksumHash() (hash.Hash, error) {
	ckU := keyusage.GSSAPI_INITIATOR_SIGN
	if !c.setting.IsLocal {
		ckU = keyusage.GSSAPI_ACCEPTOR_SIGN
	}
	return c.newHash(common.GetUsageKc(uint32(ckU)))
}

func (c *AESCTSHMACSHA1) IntegrityHash() (hash.Hash, error) {
	ecU := keyusage.GSSAPI_INITIATOR_SEAL
	if !c.setting.IsLocal {
		ecU = keyusage.GSSAPI_ACCEPTOR_SEAL
	}
	return c.newHash(common.GetUsageKi(uint32(ecU)))
}

func (c *AESCTSHMACSHA1) newHash(usage []byte) (hash.Hash, error) {
	k, err := c.setting.Type.DeriveKey(c.setting.Key.KeyValue, usage)
	if err != nil {
		return nil, fmt.Errorf("unable to derive key for checksum: %w", err)
	}
	return &SizedHash{Hash: hmac.New(c.setting.Type.GetHashFunc(), k), etype: c.setting.Type}, nil
}

func (c *AESCTSHMACSHA1) flags() uint8 {
	flags := uint8(0)
	if !c.setting.IsLocal {
		flags |= CFXFlagSendByAcceptor
	}
	if c.setting.IsSubKey {
		flags |= CFXFlagAcceptorSubKey
	}
	return flags
}

const (
	EC         = 16
	HeaderSize = 16
)

func (c *AESCTSHMACSHA1) DeriveEncryptionKey() ([]byte, error) {
	ecU := keyusage.GSSAPI_INITIATOR_SEAL
	if !c.setting.IsLocal {
		ecU = keyusage.GSSAPI_ACCEPTOR_SEAL
	}
	return c.setting.Type.DeriveKey(c.setting.Key.KeyValue, common.GetUsageKe(uint32(ecU)))
}

func (c *AESCTSHMACSHA1) Wrap(ctx context.Context, seqNum uint64, payload []byte, conf bool) ([]byte, error) {
	var forSeal [][]byte
	if conf {
		forSeal = [][]byte{payload}
	}

	b, err := c.wrap(ctx, seqNum, [][]byte{payload}, forSeal, false)
	if err != nil {
		return nil, fmt.Errorf("aes-cts-hmac-sha1: wrap: %w", err)
	}
	return b, nil
}

func (c *AESCTSHMACSHA1) WrapEx(ctx context.Context, seqNum uint64, forSign, forSeal [][]byte) ([]byte, error) {
	b, err := c.wrap(ctx, seqNum, forSign, forSeal, true)
	if err != nil {
		return nil, fmt.Errorf("aes-cts-hmac-sha1: wrap_ex: %w", err)
	}
	return b, nil
}

func (c *AESCTSHMACSHA1) wrap(ctx context.Context, seqNum uint64, forSign, forSeal [][]byte, isEx bool) ([]byte, error) {

	eB, hdr := bytes.NewBuffer(nil), c.WrapHeader(ctx, seqNum)

	// gen confounder.
	confounder := make([]byte, c.setting.Type.GetConfounderByteSize())
	if _, err := rand.Read(confounder); err != nil {
		return nil, fmt.Errorf("read confounder: %w", err)
	}

	ec := EC

	if !isEx /* it's a Wrap call, compute EC according to RFC 4121, section 4.3.2. */ {
		sz, block := 0, c.setting.Type.GetMessageBlockByteSize()
		for _, b := range forSeal {
			sz += len(b)
		}
		if ec = (block - (sz % block)) % block; sz == 0 {
			ec = 16 // if the payload is empty, EC is 16 (the block size).
		}
	}

	// gen ec.
	ecB := bytes.Repeat([]byte{0xFF}, ec)
	// set ec value.
	binary.BigEndian.PutUint16(hdr[4:6], uint16(ec))

	iH, err := c.IntegrityHash()
	if err != nil {
		return nil, fmt.Errorf("make integrity hash: %w", err)
	}

	if !c.signsEncrypted() {
		if err := crypto.WriteHash(iH, confounder, forSign, ecB, hdr); err != nil {
			return nil, fmt.Errorf("write hash: %w", err)
		}
	}

	key, err := c.DeriveEncryptionKey()
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	if err := crypto.WriteHash(eB, confounder, forSeal, ecB, hdr); err != nil {
		return nil, fmt.Errorf("write encryption buffers: %w", err)
	}

	_, b, err := c.setting.Type.EncryptData(key, eB.Bytes())
	if err != nil {
		return nil, fmt.Errorf("encrypt data: %w", err)
	}

	if c.signsEncrypted() {
		// { confounder | E"data" | ec | E"header" }, the data in the place where it is signed.
		first, rest := b[:len(confounder)], b[len(confounder):]
		for i := range forSeal {
			rest = rest[copy(forSeal[i], rest):]
		}
		if err := crypto.WriteHash(iH, make([]byte, len(confounder)), first, forSign, rest); err != nil {
			return nil, fmt.Errorf("write hash: %w", err)
		}
	}

	b = Rotate(iH.Sum(b), ec+c.rrc())

	sgn := make([]byte, ec+c.rrc()+len(confounder))
	b = b[copy(sgn, b):]

	for i := range forSeal {
		b = b[copy(forSeal[i], b):]
	}

	// set rrc value.
	binary.BigEndian.PutUint16(hdr[6:8], uint16(c.rrc()))

	return append(hdr, sgn...), nil
}

func (c *AESCTSHMACSHA1) Unwrap(ctx context.Context, seqNum uint64, payload []byte, sgn []byte) ([]byte, bool, error) {

	var err error

	if len(sgn) == 0 {
		if sgn, payload, err = c.ParseSignature(ctx, payload); err != nil {
			return nil, false, fmt.Errorf("aes-cts-hmac-sha1: unwrap: parse token: %w", err)
		}
	}

	ok, err := c.unwrapEx(ctx, seqNum, [][]byte{payload}, [][]byte{payload}, sgn)
	if err != nil {
		return nil, false, fmt.Errorf("aes-cts-hmac-sha1: unwrap: %w", err)
	}
	return sgn, ok, nil
}

func (c *AESCTSHMACSHA1) UnwrapEx(ctx context.Context, seqNum uint64, forSign, forSeal [][]byte, sgn []byte) (bool, error) {
	ok, err := c.unwrapEx(ctx, seqNum, forSign, forSeal, sgn)
	if err != nil {
		return ok, fmt.Errorf("aes-cts-hmac-sha1: unwrap_ex: %w", err)
	}
	return ok, nil
}

// ParseSignature parses the header of the signature and returns the header and the remaining of the signature.
func (c *AESCTSHMACSHA1) ParseSignature(ctx context.Context, payload []byte) ([]byte, []byte, error) {

	if len(payload) < 16 {
		return nil, nil, fmt.Errorf("invalid payload size: %d < 16", len(payload))
	}

	rrc, ec := int(binary.BigEndian.Uint16(payload[6:])), int(binary.BigEndian.Uint16(payload[4:]))

	sgn := ec + rrc + 16 /* hdr */ + c.setting.Type.GetConfounderByteSize()
	if len(payload) < sgn {
		return nil, nil, fmt.Errorf("invalid payload size: %d < %d", len(payload), sgn)
	}

	return payload[:sgn], payload[sgn:], nil

}

// checkHeader compares the open header of a token with that of the next message.
func (c *AESCTSHMACSHA1) checkHeader(ctx context.Context, seqNum uint64, hdr []byte) error {
	want := c.WrapHeader(ctx, seqNum)
	switch other := hdr[2] ^ want[2]; {
	case !bytes.Equal(hdr[:2], want[:2]) || hdr[3] != want[3] || other&(CFXFlagSealed|CFXFlagAcceptorSubKey) != 0:
		return ErrToken
	case other&CFXFlagSendByAcceptor != 0:
		return ErrSender
	case !bytes.Equal(hdr[8:], want[8:]) && !(c.setting.NotCounted && binary.BigEndian.Uint64(hdr[8:]) == 0):
		return ErrSequence
	}
	return nil
}

func (c *AESCTSHMACSHA1) unwrapEx(ctx context.Context, seqNum uint64, forSign, forSeal [][]byte, sgn []byte) (bool, error) {

	confSize, cksumSize := c.setting.Type.GetConfounderByteSize(), c.checksumSize()

	if len(sgn) < HeaderSize+confSize {
		return false, fmt.Errorf("invalid signature size: %d < %d", len(sgn), HeaderSize+confSize)
	}

	// buffer for decryption.
	eB, hdr := bytes.NewBuffer(nil), sgn[:HeaderSize]

	if err := c.checkHeader(ctx, seqNum, hdr); err != nil {
		return false, err
	}

	rrc, ec := int(binary.BigEndian.Uint16(hdr[6:])), int(binary.BigEndian.Uint16(hdr[4:]))

	if rrc != c.rrc() {
		return false, fmt.Errorf("invalid rotation: %d != %d", rrc, c.rrc())
	}

	sgnSize := ec + rrc + HeaderSize + confSize

	if len(sgn) < sgnSize {
		return false, fmt.Errorf("invalid signature size: %d < %d", len(sgn), sgnSize)
	}

	// write { ec | E"header" | confounder }
	// write { E"data" }
	if err := crypto.WriteHash(eB, sgn[HeaderSize:sgnSize], forSeal); err != nil {
		return false, fmt.Errorf("write encryption buffers: %w", err)
	}

	// rotate { ec | E"header" | mic | confounder | E"data" } ->
	//        { confounder | E"data" | ec | E"header" | mic }
	b := Rotate(eB.Bytes(), -(rrc + ec))

	// trim mic.
	b, cksum := b[:len(b)-cksumSize], b[len(b)-cksumSize:]

	iH, err := c.IntegrityHash()
	if err != nil {
		return false, fmt.Errorf("make integrity hash: %w", err)
	}

	if c.signsEncrypted() {
		// the data is still encrypted in its place.
		if err := crypto.WriteHash(iH, make([]byte, confSize), b[:confSize], forSign, b[len(b)-ec-HeaderSize:]); err != nil {
			return false, fmt.Errorf("write hash: %w", err)
		}
	}

	key, err := c.DeriveEncryptionKey()
	if err != nil {
		return false, fmt.Errorf("derive key: %w", err)
	}

	b, err = c.setting.Type.DecryptData(key, b)
	if err != nil {
		return false, fmt.Errorf("decrypt data: %w", err)
	}

	confounder := make([]byte, confSize)
	b = b[copy(confounder, b):]
	for i := range forSeal {
		// decrypt the encrypred data.
		b = b[copy(forSeal[i], b):]
	}

	if !c.signsEncrypted() {
		// write confounder, signing data, and remaining of the header.
		if err := crypto.WriteHash(iH, confounder, forSign, b); err != nil {
			return false, fmt.Errorf("write hash: %w", err)
		}
	}

	if !hmac.Equal(iH.Sum(nil), cksum) {
		return false, nil
	}

	// the encrypted header is the open one, but for the rotation, which the checksum has proven.
	if inner := b[ec:]; !bytes.Equal(inner[:6], hdr[:6]) || !bytes.Equal(inner[8:], hdr[8:]) {
		return false, ErrHeader
	}

	return true, nil
}

func (c *AESCTSHMACSHA1) MakeSignature(ctx context.Context, seqNum uint64, forSgn [][]byte) ([]byte, error) {
	b, err := c.makeSignature(ctx, seqNum, forSgn)
	if err != nil {
		return nil, fmt.Errorf("aes-cts-hmac-sha1: make signature: %w", err)
	}
	return b, nil
}

func (c *AESCTSHMACSHA1) makeSignature(ctx context.Context, seqNum uint64, forSgn [][]byte) ([]byte, error) {

	hdr := c.MICHeader(ctx, seqNum)

	// checksum hash.
	ckH, err := c.ChecksumHash()
	if err != nil {
		return nil, err
	}

	if err := crypto.WriteHash(ckH, forSgn, hdr); err != nil {
		return nil, fmt.Errorf("write hash: %w", err)
	}

	return append(hdr, ckH.Sum(nil)...), nil
}

func (c *AESCTSHMACSHA1) Size(ctx context.Context, conf bool) int {
	sz := HeaderSize + c.checksumSize()
	if conf {
		sz += (16 /* confounder */ + 16 /* E"header" */ + 16 /* ec */)
	}
	return sz
}

func (c *AESCTSHMACSHA1) WrapHeader(ctx context.Context, seqNum uint64) []byte {
	hdr := make([]byte, 16)
	// token_type 0x05 0x04
	hdr[0] = 0x05
	hdr[1] = 0x04
	// flags
	hdr[2] = c.flags() | CFXFlagSealed
	// filler.
	hdr[3] = 0xff
	// sequence_number.
	binary.BigEndian.PutUint64(hdr[8:], uint64(seqNum))
	return hdr
}

func (c *AESCTSHMACSHA1) MICHeader(ctx context.Context, seqNum uint64) []byte {
	hdr := make([]byte, 16)
	// token_type 0x04 0x04
	hdr[0] = 0x04
	hdr[1] = 0x04
	// flags
	hdr[2] = c.flags()
	// filler.
	hdr[3] = 0xff
	hdr[4] = 0xff
	hdr[5] = 0xff
	hdr[6] = 0xff
	hdr[7] = 0xff
	// sequence_number.
	binary.BigEndian.PutUint64(hdr[8:], uint64(seqNum))
	return hdr
}

// VerifySignature compares a signature with that of the next message.
func (c *AESCTSHMACSHA1) VerifySignature(ctx context.Context, seqNum uint64, forSgn [][]byte, sgn []byte) (bool, error) {
	want, err := c.makeSignature(ctx, seqNum, forSgn)
	if err != nil {
		return false, fmt.Errorf("aes-cts-hmac-sha1: verify signature: %w", err)
	}
	return hmac.Equal(want, sgn), nil
}

type SizedHash struct {
	hash.Hash
	etype etype.EType
	usage uint32
}

func (h *SizedHash) Sum(b []byte) []byte {
	return h.Hash.Sum(b)[:len(b)+h.etype.GetHMACBitLength()/8]
}

// Rotate function rotates the buffer over rotation point `rc`, ie
// out = in[rc:] + in[:rc].
func Rotate(b []byte, rc int) []byte {
	out, left := make([]byte, len(b)), (len(b)-rc)%len(b)
	copy(out[copy(out, b[left:]):], b[:left])
	return out
}
