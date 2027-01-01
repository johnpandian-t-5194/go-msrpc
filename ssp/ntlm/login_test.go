// Added by ZOHO Corporation, see README.md in third_party.

package ntlm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	"github.com/oiweiwei/go-msrpc/ssp/name"
	"github.com/oiweiwei/go-msrpc/text/encoding/utf16le"
)

const private = gssapi.Confidentiality | gssapi.Integrity

// sides are a client and a server that knows its password.
func sides(cred credential.Password, conf *Config) (client, server context.Context) {
	db := credential.NewLocalDatabase()
	db.Add(cred)
	return gssapi.NewSecurityContext(context.Background(), gssapi.WithCredential(cred), gssapi.WithMechanismFactory(Mechanism{}, conf)),
		gssapi.NewSecurityContext(context.Background(), gssapi.WithMechanismFactory(Mechanism{}, NewConfig()), gssapi.WithCredentialDatabase(gssapi.NewCredentialDatabase(db)),
			gssapi.WithServerNames(&name.Name{Type: name.NetBIOSNameType, Name: "SERVER", Domain: "PLAYED"}, &name.Name{Type: name.DNSNameType, Name: "server.played.test", Domain: "played.test"}))
}

// login exchanges the three messages. change may alter the server's answer.
func login(t *testing.T, client, server context.Context, change func([]byte)) (first, last []byte, err error) {
	t.Helper()
	a, err := gssapi.InitSecurityContext(client, &gssapi.Token{}, gssapi.WithRequest(private))
	if err != nil {
		t.Fatal(err)
	}
	first = slices.Clone(a.Payload)
	b, err := gssapi.AcceptSecurityContext(server, &gssapi.Token{Payload: a.Payload}, gssapi.WithRequest(private))
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(b.Payload)
	}
	if a, err = gssapi.InitSecurityContext(client, &gssapi.Token{Payload: b.Payload}, gssapi.WithRequest(private)); err != nil {
		return first, nil, err
	}
	last = slices.Clone(a.Payload)
	if _, err = gssapi.AcceptSecurityContext(server, &gssapi.Token{Payload: a.Payload}, gssapi.WithRequest(private)); err != nil {
		t.Fatalf("the server refuses a right login: %v", err)
	}
	return first, last, nil
}

var cred = credential.NewFromPassword(`PLAYED\somebody`, "not-a-secret", credential.Workstation("POLLER"))

// at reads the field of a message whose length and place stand at p.
func at(b []byte, p int) []byte {
	n, from := binary.LittleEndian.Uint16(b[p:]), binary.LittleEndian.Uint32(b[p+4:])
	return b[from:][:n]
}

func TestTheFirstMessageHasNoNamesAndNoVersion(t *testing.T) {
	client, server := sides(cred, NewConfig())
	first, _, err := login(t, client, server, nil)
	if err != nil {
		t.Fatal(err)
	}
	// MS-NLMP 2.2.1.1: signature, type 1, flags, two empty names, a version of zeros.
	want := append([]byte("NTLMSSP\x00\x01\x00\x00\x00"), 0xb5, 0x82, 0x08, 0xe0)
	want = append(want, make([]byte, 24)...)
	if !bytes.Equal(first, want) {
		t.Errorf("% x\nand not % x", first, want)
	}
}

func TestTheLastMessageNamesThePollerAndNoVersion(t *testing.T) {
	client, server := sides(cred, NewConfig())
	// A server sets the mark for the version whether it was asked or not.
	_, last, err := login(t, client, server, nil)
	if err != nil {
		t.Fatal(err)
	}
	if flags := Flag(binary.LittleEndian.Uint32(last[60:])); flags.IsSet(NegotiateVersion) || !flags.IsSet(NegotiateSign) || !flags.IsSet(NegotiateKeyExchange) {
		t.Errorf("the flags are 0x%08X", uint32(flags))
	}
	if v := last[64:72]; !bytes.Equal(v, make([]byte, 8)) {
		t.Errorf("the version is % x", v)
	}
	for p, want := range map[int]string{28: "PLAYED", 36: "somebody", 44: "POLLER"} {
		if got, _ := utf16le.Decode(at(last, p)); got != want {
			t.Errorf("the field at %d is %q and not %q", p, got, want)
		}
	}
	if len(at(last, 20)) <= 24 {
		t.Error("the answer is one of NTLM version 1")
	}
}

func TestTheVersionMarkOfTheServerIsNotTakenOver(t *testing.T) {
	a := &Authentifier{Config: NewConfig()}
	a.Config.Credential, a.Config.Integrity = cred, true
	ctx := context.Background()
	if _, err := a.Negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := a.Authenticate(ctx, challenge(t, 0xe28982b5))
	if err != nil {
		t.Fatal(err)
	}
	if flags := binary.LittleEndian.Uint32(b[60:]); flags != 0xe08982b5 {
		t.Errorf("the flags are 0x%08X", flags)
	}
	if !bytes.Equal(b[64:72], make([]byte, 8)) {
		t.Errorf("the version is % x", b[64:72])
	}
}

// challenge is an answer of a server with these flags.
func challenge(t *testing.T, flags uint32) []byte {
	m := &ChallengeMessage{Negotiate: Flag(flags), ServerChallenge: []byte{1, 2, 3, 4, 5, 6, 7, 8}, TargetName: "PLAYED",
		TargetInfo: AttrValues{AttrNetBIOSComputerName: {NetBIOSComputerName: "SERVER"}, AttrNetBIOSDomainName: {NetBIOSDomainName: "PLAYED"}, AttrTimestamp: {Timestamp: 1 << 56}}}
	b, err := m.Marshal(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAServerThatDoesNotSign(t *testing.T) {
	for what, c := range map[string]struct {
		flag Flag
		want error
	}{
		"no signing":                     {NegotiateSign, ErrIntegrityNotAvailable},
		"no key for signing":             {NegotiateExtendedSessionSecurity, ErrExtendedSessionSecurityNotAvailable},
		"no encryption":                  {NegotiateSeal, ErrConfidentialityNotAvailable},
		"no encryption with a whole key": {Negotiate128, Err128BitEncryptionNotSupported},
	} {
		client, server := sides(cred, NewConfig())
		_, last, err := login(t, client, server, func(b []byte) {
			binary.LittleEndian.PutUint32(b[20:], binary.LittleEndian.Uint32(b[20:])&^uint32(c.flag))
		})
		if !errors.Is(err, c.want) || last != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestVersion1IsNotThere(t *testing.T) {
	c := NewConfig()
	c.NTLMVersion = 1
	if _, ok := c.NewNTLMVersion(context.Background(), c, &SecurityParameters{}).(*V2); !ok {
		t.Error("a setting brings version 1 back")
	}
	v := &LocalVerifier{Config: c, Database: credential.NewLocalDatabase()}
	if _, err := v.VerifyChallenge(context.Background(), &SecurityParameters{}, cred, make([]byte, 8), &AuthenticateMessage{NTChallengeResponse: make([]byte, 24)}); err == nil {
		t.Error("an answer of version 1 is taken")
	}
}

// The example of MS-NLMP 4.2.4.4: "Plaintext" sealed with the key of 16 times 0x55.
func TestSealingOfTheSpecification(t *testing.T) {
	ctx := context.Background()
	a := &Authentifier{Config: NewConfig()}
	a.Config.Integrity, a.Config.Confidentiality = true, true
	a.session = &SecurityParameters{ExtendedSessionSecurity: true, KeyExchange: true, KeySize: 128}
	if err := a.makeSecurityService(ctx, bytes.Repeat([]byte{0x55}, 16)); err != nil {
		t.Fatal(err)
	}
	if k := hex.EncodeToString(a.state.ClientSignKey); k != "4788dc861b4782f35d43fd98fe1a2d39" {
		t.Errorf("the signing key is %s", k)
	}
	if k := hex.EncodeToString(a.state.ClientSealKey); k != "59f600973cc4960a25480a7c196e4c58" {
		t.Errorf("the sealing key is %s", k)
	}
	text, _ := utf16le.Encode("Plaintext")
	w, err := (&Mechanism{a}).WrapEx(gssapi.NewSecurityContext(ctx), &gssapi.MessageTokenEx{Payloads: []*gssapi.PayloadEx{{Payload: text, Capabilities: private}}})
	if err != nil {
		t.Fatal(err)
	}
	if b := hex.EncodeToString(w.Payloads[0].Payload); b != "54e50165bf1936dc996020c1811b0f06fb5f" {
		t.Errorf("the text is %s", b)
	}
	if b := hex.EncodeToString(w.Signature); b != "010000007fb38ec5c55d497600000000" {
		t.Errorf("the signature is %s", b)
	}
}

// packet is an answer of RPC with packet privacy: only the middle part is encrypted, all three are signed.
func packet(head, stub, trailer, signature []byte) *gssapi.MessageTokenEx {
	return &gssapi.MessageTokenEx{Signature: signature, Payloads: []*gssapi.PayloadEx{{Payload: head, Capabilities: gssapi.Integrity}, {Payload: stub, Capabilities: private}, {Payload: trailer, Capabilities: gssapi.Integrity}}}
}

func TestTheSignatureOfAnEncryptedAnswerIsCompared(t *testing.T) {
	for _, part := range []string{"nothing", "head", "text", "trailer", "signature", "whole signature"} {
		client, server := sides(cred, NewConfig())
		if _, _, err := login(t, client, server, nil); err != nil {
			t.Fatal(err)
		}
		head, stub, trailer := []byte("the head"), []byte("what the server says"), []byte("the end.")
		w, err := gssapi.WrapEx(server, packet(head, stub, trailer, nil))
		if err != nil {
			t.Fatal(err)
		}
		switch part {
		case "head":
			head[3] ^= 1
		case "text":
			stub[3] ^= 1
		case "trailer":
			trailer[3] ^= 1
		case "signature":
			w.Signature[5] ^= 1
		case "whole signature":
			w.Signature = nil
		}
		_, err = gssapi.UnwrapEx(client, packet(head, stub, trailer, w.Signature))
		if part == "nothing" {
			if err != nil || string(stub) != "what the server says" {
				t.Errorf("a right answer: %q, %v", stub, err)
			}
		} else if !errors.Is(err, gssapi.ErrBadMIC) {
			t.Errorf("%s was changed: %v", part, err)
		}
	}
}
