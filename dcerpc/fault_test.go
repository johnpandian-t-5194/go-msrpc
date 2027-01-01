// Added by ZOHO Corporation, see README.md in third_party.

//go:build go1.25

package dcerpc

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"

	"github.com/oiweiwei/go-msrpc/ndr"
)

type empty struct{ Operation }

func (empty) OpNum() int                                             { return 7 }
func (empty) OpName() string                                         { return "played" }
func (empty) MarshalNDRRequest(context.Context, ndr.Writer) error    { return nil }
func (empty) UnmarshalNDRResponse(context.Context, ndr.Reader) error { return nil }

// calling is a client without a login whose server gives one packet to each call; nil ends the connection.
func calling(t *testing.T, packets ...[]byte) *clientConn {
	ours, theirs := net.Pipe()
	go func() {
		defer theirs.Close()
		for _, p := range packets {
			head := make([]byte, HeaderSize)
			if _, err := io.ReadFull(theirs, head); err != nil {
				return
			}
			if _, err := io.ReadFull(theirs, make([]byte, binary.LittleEndian.Uint16(head[8:])-HeaderSize)); err != nil || p == nil {
				return
			}
			copy(p[12:16], head[12:])
			if _, err := theirs.Write(p); err != nil {
				return
			}
		}
		io.Copy(io.Discard, theirs)
	}()
	tr := bound(t, ours)
	return &clientConn{transport: tr, security: &Security{Level: AuthLevelNone, established: true}, buffer: make([]byte, tr.settings.FragmentSize()), presentation: &Presentation{TransferSyntax: TransferNDRSyntaxV2_0}, verify: &VerificationTrailer{}}
}

// faultPacket is a fault as Windows sends it: 32 bytes without a signature.
func faultPacket(number uint32) []byte {
	b := answer(PacketTypeFault, make([]byte, 8))
	binary.LittleEndian.PutUint32(b[24:], number)
	return b
}

func TestAFaultEndsItsCallAlone(t *testing.T) {
	good := func() []byte { return answer(PacketTypeResponse, nil) }
	change := func(b []byte, f func([]byte)) []byte { f(b); return b }
	for name, c := range map[string]struct {
		packet []byte
		status uint32
		open   bool
	}{
		"a number":                       {faultPacket(5), 5, true},
		"the server ends the connection": {faultPacket(0x1C01000B), 0x1C01000B, false},
		"not the last packet":            {change(faultPacket(5), func(b []byte) { b[3] = 1 }), 5, false},
		"with a signature":               {change(faultPacket(5), func(b []byte) { b[10] = 4 }), 5, false},
		"without a number":               {faultPacket(0), 0, false},
		"cut":                            {change(faultPacket(5), func(b []byte) { b[8] = 27 })[:27], 0, false},
		"no packet for a client":         {answer(PacketTypeBindAck, make([]byte, 8)), 0, false},
		"the end of the server":          {answer(PacketTypeShutdown, nil), 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cc := calling(t, good(), c.packet, good())
				ctx := context.Background()
				if err := cc.invoke(ctx, empty{}); err != nil {
					t.Fatal(err)
				}
				err := cc.invoke(ctx, empty{})
				var f *FaultError
				if errors.As(err, &f) != (c.status != 0) || f != nil && (f.Status != c.status || f.Open != c.open || f.Unwrap() == nil) || err == nil {
					t.Fatalf("%#v, %v", f, err)
				}
				if err := cc.invoke(ctx, empty{}); (err == nil) != c.open {
					t.Errorf("the next call: %v", err)
				}
			})
		})
	}
}

// Whatever stands in the head of a packet, reading it ends with an error of its own and not with a panic.
func TestNoLengthInAPacketFaults(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	s := NewTransport()
	for i := range 40_000 {
		b := make([]byte, s.MaxRecvFrag)
		n := HeaderSize + r.IntN(120)
		for i := range n {
			b[i] = byte(r.Uint32())
		}
		b[2], b[4], b[5] = byte(r.IntN(20)), 0x10, 0
		if i%3 > 0 {
			binary.LittleEndian.PutUint16(b[8:], uint16(r.IntN(2*n)))
		}
		if i%3 > 1 {
			binary.LittleEndian.PutUint16(b[10:], uint16(r.IntN(n)))
		}
		body := NewBody(context.Background(), short{}, &Presentation{TransferSyntax: TransferNDRSyntaxV2_0}, false)
		pkt := &Packet{Body: body}
		if i%2 == 0 {
			pkt.SecurityTrailer.AuthLevel = AuthLevelPktPrivacy
		}
		_, err := (&transport{settings: &s}).DecodePacket(context.Background(), pkt, b)
		body.Close()
		var p *Panic
		if errors.As(err, &p) {
			t.Fatalf("% x: %v\n%s", b[:n], err, p.Stack)
		}
	}
}

// answering is a connection to a server that gives one packet to the first one.
type answering struct {
	silent
	packet []byte
}

func (a *answering) Read(b []byte) (int, error) {
	if len(a.packet) == 0 {
		return a.silent.Read(b)
	}
	n := copy(b, a.packet)
	a.packet = a.packet[n:]
	return n, nil
}

func (a *answering) DialContext(context.Context, string, string) (net.Conn, error) { return a, nil }

func TestASizeOfPacketsThatIsTooSmall(t *testing.T) {
	for _, c := range []struct {
		send, receive uint16
		good          bool
	}{{4096, 4096, true}, {5840, 5840, true}, {65535, 65535, true}, {1432, 1432, true}, {1431, 5840, false}, {5840, 1431, false}, {0, 0, false}, {5840, 1, false}} {
		synctest.Test(t, func(t *testing.T) {
			b := answer(PacketTypeBindAck, nil)
			b = binary.LittleEndian.AppendUint32(b[:16], uint32(c.send)|uint32(c.receive)<<16)
			b = append(b, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)
			b = append(b, make([]byte, 20)...)
			binary.LittleEndian.PutUint16(b[8:], uint16(len(b)))
			a := &answering{silent: silent{closed: make(chan struct{})}, packet: b}
			cc, err := Dial(context.Background(), "ncacn_ip_tcp:127.0.0.1[135]", WithDialer(a))
			if err != nil {
				t.Fatal(err)
			}
			_, err = cc.Bind(context.Background(), WithInsecure(), WithAbstractSyntax(&SyntaxID{}))
			if (err == nil) != c.good || err != nil && !errors.Is(err, ErrLength) {
				t.Errorf("%d and %d: %v", c.send, c.receive, err)
			}
			cc.Close(context.Background())
		})
	}
}
