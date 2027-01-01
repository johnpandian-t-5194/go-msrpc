// Added by ZOHO Corporation, see README.md in third_party.

package krb5

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/oiweiwei/gokrb5.fork/v9/asn1tools"
	"github.com/oiweiwei/gokrb5.fork/v9/config"
	"github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/keyusage"
	"github.com/oiweiwei/gokrb5.fork/v9/keytab"
	"github.com/oiweiwei/gokrb5.fork/v9/messages"
	"github.com/oiweiwei/gokrb5.fork/v9/types"

	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	krb5crypto "github.com/oiweiwei/go-msrpc/ssp/krb5/crypto"
)

const (
	realm   = "PLAYED.TEST"
	service = "host/server.played.test"
	word    = "not-a-secret"
	private = gssapi.Confidentiality | gssapi.Integrity | gssapi.ReplayDetection | gssapi.Sequencing
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// controller plays a domain controller that gives a ticket for every service.
type controller struct {
	keys *keytab.Keytab
	as   []messages.ASReq
	ts   []messages.TGSReq
}

func newController() *controller {
	c := &controller{keys: keytab.New()}
	for _, n := range []string{"krbtgt/" + realm, service} {
		if err := c.keys.AddEntry(n, realm, "the key of the service", time.Unix(0, 0), 1, 18); err != nil {
			panic(err)
		}
	}
	return c
}

func (c *controller) Dial(string, string) (net.Conn, error) {
	ours, theirs := net.Pipe()
	go func() {
		defer theirs.Close()
		head := make([]byte, 4)
		if _, err := io.ReadFull(theirs, head); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint32(head))
		if _, err := io.ReadFull(theirs, b); err != nil {
			return
		}
		a := c.answer(b)
		theirs.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(a))), a...))
	}()
	return ours, nil
}

// between is the key of every ticket for the domain itself.
var between = types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{7}, 32)}

func (c *controller) answer(b []byte) []byte {
	now := time.Now().UTC().Truncate(time.Second)
	part := messages.EncKDCRepPart{LastReqs: []messages.LastReq{{LRValue: now}}, Flags: types.NewKrbFlags(), AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(time.Hour), SRealm: realm}
	fields := func(kind int, who, name types.PrincipalName, key types.EncryptionKey, usage uint32) messages.KDCRepFields {
		t, session, err := messages.NewTicket(who, realm, name, realm, types.NewKrbFlags(), c.keys, 18, 1, now, now, part.EndTime, part.RenewTill)
		if part.Key = session; kind == 11 {
			part.Key = between
		}
		part.SName = name
		return messages.KDCRepFields{PVNO: 5, MsgType: kind, CRealm: realm, CName: who, Ticket: must(t, err), EncPart: must(crypto.GetEncryptedData(must(part.Marshal()), key, usage, 1))}
	}
	var as messages.ASReq
	if as.Unmarshal(b) == nil {
		c.as = append(c.as, as)
		part.Nonce = as.ReqBody.Nonce
		key, _, err := crypto.GetKeyFromPassword(word, as.ReqBody.CName, realm, 18, nil)
		r := messages.ASRep{KDCRepFields: fields(11, as.ReqBody.CName, as.ReqBody.SName, must(key, err), keyusage.AS_REP_ENCPART)}
		return must(r.Marshal())
	}
	var ts messages.TGSReq
	if err := ts.Unmarshal(b); err != nil {
		panic(err)
	}
	c.ts = append(c.ts, ts)
	part.Nonce = ts.ReqBody.Nonce
	r := messages.TGSRep{KDCRepFields: fields(13, c.as[len(c.as)-1].ReqBody.CName, ts.ReqBody.SName, between, keyusage.TGS_REP_ENCPART_SESSION_KEY)}
	return must(r.Marshal())
}

// settings allow weak encryption and name it in all three lists.
func (c *controller) settings(dce bool) *Config {
	k := must(config.NewFromString(`[libdefaults]
 default_realm = PLAYED.TEST
 udp_preference_limit = 1
 allow_weak_crypto = true
 default_tkt_enctypes = rc4-hmac des-cbc-md5 aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
 default_tgs_enctypes = rc4-hmac des-cbc-md5 aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
 permitted_enctypes = rc4-hmac des-cbc-md5 aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
[realms]
 PLAYED.TEST = {
  kdc = played:88
 }
`))
	return &Config{KRB5Config: ParsedLibDefaults(k), DCEStyle: dce, DisablePAFXFAST: true, KDCDialer: c}
}

// kept is the mechanism that notes what it has made.
type kept struct {
	Mechanism
	made *Mechanism
}

func (k *kept) New(ctx context.Context) (gssapi.Mechanism, error) {
	m, err := k.Mechanism.New(ctx)
	if err == nil {
		k.made = m.(*Mechanism)
	}
	return m, err
}

// login makes the whole login and gives back both sides, and the message with the ticket as the server reads it.
func login(t *testing.T, c *controller, cred credential.Credential, conf *Config) (client, server context.Context, ours, theirs *Authentifier) {
	t.Helper()
	us, them := &kept{}, &kept{}
	client = gssapi.NewSecurityContext(context.Background(), gssapi.WithCredential(cred), gssapi.WithTargetName(service), gssapi.WithMechanismFactory(us, conf))
	server = gssapi.NewSecurityContext(context.Background(), gssapi.WithCredential(credential.NewFromKeytab("server", c.keys)), gssapi.WithMechanismFactory(them, &Config{DCEStyle: conf.DCEStyle, KRB5Config: config.New()}))
	a, err := gssapi.InitSecurityContext(client, &gssapi.Token{}, gssapi.WithRequest(private))
	if err != nil {
		t.Fatal(err)
	}
	b, err := gssapi.AcceptSecurityContext(server, &gssapi.Token{Payload: slices.Clone(a.Payload)}, gssapi.WithRequest(private))
	if err != nil {
		t.Fatal(err)
	}
	if conf.DCEStyle {
		if a, err = gssapi.InitSecurityContext(client, &gssapi.Token{Payload: b.Payload}, gssapi.WithRequest(private)); err != nil {
			t.Fatal(err)
		}
		if _, err = gssapi.AcceptSecurityContext(server, &gssapi.Token{Payload: a.Payload}, gssapi.WithRequest(private)); err != nil {
			t.Fatal(err)
		}
	}
	return client, server, us.made.Authentifier, them.made.Authentifier
}

var cred = credential.NewFromPassword(`PLAYED.TEST\somebody`, word)

func TestOnlyAESIsAskedForWhateverTheSettingsSay(t *testing.T) {
	c := newController()
	login(t, c, cred, c.settings(true))
	if len(c.as) != 1 || len(c.ts) != 1 {
		t.Fatalf("%d logins, %d questions for a ticket", len(c.as), len(c.ts))
	}
	for what, got := range map[string][]int32{"login": c.as[0].ReqBody.EType, "ticket": c.ts[0].ReqBody.EType} {
		if !slices.Equal(got, []int32{18, 17}) {
			t.Errorf("%s: %v", what, got)
		}
	}
	if IsValidCredential(credential.NewFromNTHashBytes("somebody", make([]byte, 16))) {
		t.Error("the hash of a password, which gives an RC4 key alone, counts as a credential")
	}
}

func TestATicketCarriesTheHashOfTheChannel(t *testing.T) {
	bindings := append(make([]byte, 16), 4, 0, 0, 0, 't', 'e', 's', 't')
	sum := md5.Sum(bindings)
	for _, dce := range []bool{true, false} {
		for name, want := range map[string][]byte{"bound": sum[:], "not bound": make([]byte, 16)} {
			c := newController()
			conf := c.settings(dce)
			if name == "bound" {
				conf.ChannelBindings = bindings
			}
			_, _, _, got := login(t, c, cred, conf)
			if b := got.APReq.Authenticator.Cksum.Checksum; len(b) != 24 || b[0] != 16 || !bytes.Equal(b[4:20], want) {
				t.Errorf("%s, for RPC %v: % x", name, dce, b)
			}
		}
	}
}

func TestAMailAddressAsLoginName(t *testing.T) {
	c := newController()
	_, _, _, got := login(t, c, credential.NewFromPassword("first.last@mail.example", word, credential.WholeName(), credential.Domain(realm)), c.settings(true))
	for what, n := range map[string]types.PrincipalName{"login": c.as[0].ReqBody.CName, "server": got.APReq.Authenticator.CName} {
		if n.NameType != 10 || !slices.Equal(n.NameString, []string{"first.last@mail.example"}) {
			t.Errorf("%s: %+v", what, n)
		}
	}
	if r := c.as[0].ReqBody.Realm; r != realm {
		t.Errorf("the domain is %s", r)
	}
	c = newController()
	login(t, c, cred, c.settings(true))
	if n := c.as[0].ReqBody.CName; n.NameType != 1 || !slices.Equal(n.NameString, []string{"somebody"}) {
		t.Errorf("a plain name: %+v", n)
	}
}

func TestNothingOfTheMachineIsRead(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(bad, []byte("[libdefaults]\n default_realm = OF.THE.MACHINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5_CONFIG", bad)
	t.Setenv("KRB5_CCACHE", bad)
	if r := NewConfig().GetKRB5Config().LibDefaults.DefaultRealm; r != "" {
		t.Errorf("the domain %s stands in the settings", r)
	}
	if _, err := LoadKRB5Conf(""); err == nil {
		t.Error("settings without a path were found")
	}
	c := newController()
	login(t, c, cred, c.settings(true))
	if len(c.as) != 1 {
		t.Error("no login was made")
	}
}

func TestAClientKeepsNoPassword(t *testing.T) {
	c := newController()
	_, _, ours, _ := login(t, c, cred, c.settings(true))
	k := ours.client
	if k.Credentials.HasPassword() || k.Credentials.UserName() != "" {
		t.Error("the password stays in the client")
	}
	if _, _, ok := k.GetCachedTicket(service); ok {
		t.Error("the ticket stays in the client")
	}
}

func TestTheSignatureOfAnEncryptedAnswerIsCompared(t *testing.T) {
	packet := func(head, stub, trailer, signature []byte) *gssapi.MessageTokenEx {
		return &gssapi.MessageTokenEx{Signature: signature, Payloads: []*gssapi.PayloadEx{{Payload: head, Capabilities: gssapi.Integrity}, {Payload: stub, Capabilities: gssapi.Confidentiality | gssapi.Integrity}, {Payload: trailer, Capabilities: gssapi.Integrity}}}
	}
	for _, part := range []string{"nothing", "head", "text", "trailer", "signature"} {
		c := newController()
		client, server, _, _ := login(t, c, cred, c.settings(true))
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
			w.Signature[20] ^= 1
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

func TestAnErrorHasNoPassword(t *testing.T) {
	c := newController()
	ctx := gssapi.NewSecurityContext(context.Background(), gssapi.WithCredential(credential.NewFromPassword(`PLAYED.TEST\somebody`, "another-word")), gssapi.WithTargetName(service), gssapi.WithMechanismFactory(Mechanism{}, c.settings(true)))
	if _, err := gssapi.InitSecurityContext(ctx, &gssapi.Token{}, gssapi.WithRequest(private)); err == nil || strings.Contains(err.Error(), "another-word") {
		t.Errorf("%v", err)
	}
}

// answered plays the answer of a server to a message that was sent at a time and gives what the client makes of it.
func answered(t *testing.T, dce bool, change func(*messages.EncAPRepPart)) (*Authentifier, error) {
	t.Helper()
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{3}, 32)}
	sent := must(types.NewAuthenticator(realm, types.PrincipalName{NameType: 1, NameString: []string{"somebody"}}))
	part := messages.EncAPRepPart{CTime: sent.CTime, Cusec: sent.Cusec, Subkey: between, SequenceNumber: 77}
	change(&part)
	reply := must(messages.NewAPRep(key, part))
	b := must(reply.Marshal())
	if !dce {
		oid := must(asn1.Marshal(asn1.ObjectIdentifier(MechanismType)))
		b = asn1tools.AddASNAppTag(append(append(oid, 2, 0), b...), 0)
	}
	conf := &Config{DCEStyle: dce}
	if dce {
		conf.Flags = []int{int(gssapi.ReplayDetection), int(gssapi.Sequencing)}
	}
	a := &Authentifier{Config: conf, APReq: &messages.APReq{Authenticator: sent}, SessionKey: key}
	_, err := a.APReply(context.Background(), b)
	return a, err
}

func TestTheServerAnswersOurMessageAndNoOther(t *testing.T) {
	for _, dce := range []bool{true, false} {
		if _, err := answered(t, dce, func(*messages.EncAPRepPart) {}); err != nil {
			t.Errorf("for RPC %v: a right answer: %v", dce, err)
		}
		for what, change := range map[string]func(*messages.EncAPRepPart){
			"a second later":      func(p *messages.EncAPRepPart) { p.CTime = p.CTime.Add(time.Second) },
			"a second earlier":    func(p *messages.EncAPRepPart) { p.CTime = p.CTime.Add(-time.Second) },
			"another microsecond": func(p *messages.EncAPRepPart) { p.Cusec ^= 1 },
		} {
			if a, err := answered(t, dce, change); !errors.Is(err, ErrNotForUs) || a.state != nil {
				t.Errorf("for RPC %v, %s: %v", dce, what, err)
			}
		}
	}
}

func TestTheNumbersOfAServerBeginWhereItSays(t *testing.T) {
	for said, want := range map[int64]uint64{77: 77, 0: 0, 0xfffffffe: 0xfffffffe, -2: 0xfffffffe} {
		a, err := answered(t, true, func(p *messages.EncAPRepPart) { p.SequenceNumber = said })
		if err != nil || a.state.InboundSequenceNumber != want {
			t.Errorf("%d: %+v, %v", said, a.state, err)
		}
	}
}

func TestAnAnswerIsTakenOnceAndInItsPlace(t *testing.T) {
	texts := []string{"the first", "the second"}
	for _, seal := range []bool{true, false} {
		// In each order all but the last answer are right ones, and the last one is as good says.
		for _, x := range []struct {
			order []int
			good  bool
		}{{[]int{0, 1}, true}, {[]int{1}, false}, {[]int{0, 0}, false}, {[]int{0, 1, 0}, false}, {[]int{0, 1, 1}, false}} {
			c := newController()
			client, server, _, _ := login(t, c, cred, c.settings(true))
			var sent []*gssapi.MessageTokenEx
			for _, text := range texts {
				m := &gssapi.MessageTokenEx{Payloads: []*gssapi.PayloadEx{{Payload: []byte("the head"), Capabilities: gssapi.Integrity}, {Payload: []byte(text), Capabilities: gssapi.Integrity}}}
				if seal {
					m.Payloads[1].Capabilities |= gssapi.Confidentiality
					sent = append(sent, must(gssapi.WrapEx(server, m)))
				} else {
					sent = append(sent, must(gssapi.MakeSignatureEx(server, m)))
				}
			}
			for i, n := range x.order {
				m := &gssapi.MessageTokenEx{Signature: slices.Clone(sent[n].Signature)}
				for _, p := range sent[n].Payloads {
					m.Payloads = append(m.Payloads, &gssapi.PayloadEx{Payload: slices.Clone(p.Payload), Capabilities: p.Capabilities})
				}
				var err error
				if seal {
					_, err = gssapi.UnwrapEx(client, m)
				} else {
					err = gssapi.VerifySignatureEx(client, m)
				}
				if good := i < len(x.order)-1 || x.good; (err == nil) != good || good && string(m.Payloads[1].Payload) != texts[n] {
					t.Errorf("encrypted %v, order %v, at %d: %q, %v", seal, x.order, i, m.Payloads[1].Payload, err)
				}
			}
		}
	}
}

// Windows counts its messages when the login asked for it, as over RPC, and else writes 0 into each.
func TestAMessageWithoutANumber(t *testing.T) {
	for _, asked := range []bool{true, false} {
		a, err := answered(t, asked, func(*messages.EncAPRepPart) {})
		if err != nil {
			t.Fatal(err)
		}
		server := must(krb5crypto.NewCipher(context.Background(), krb5crypto.CipherSetting{Key: between, Type: must(crypto.GetEtype(18)), IsSubKey: true}))
		for number, good := range map[uint64]bool{0: !asked, 5: false, 77: true} {
			text := []byte("the text")
			token := must(server.Wrap(context.Background(), number, text, true))
			a.state.InboundSequenceNumber = 77
			if _, ok, err := a.UnwrapInboundPayload(context.Background(), text, token); ok != good {
				t.Errorf("asked %v, number %d: %v, %v", asked, number, ok, err)
			}
		}
	}
}
