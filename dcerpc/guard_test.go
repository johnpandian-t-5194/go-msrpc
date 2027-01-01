// Added by ZOHO Corporation, see README.md in third_party.

//go:build go1.25

package dcerpc

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/oiweiwei/go-msrpc/ndr"
)

// bound is a transport with running loops, without a server.
func bound(t *testing.T, c net.Conn) *transport {
	ctx, end := context.WithCancel(context.Background())
	s := NewTransport()
	s.Timeout = time.Second
	tr := &transport{cc: NewBufferedConn(c, s.MaxRecvFrag), settings: &s, tx: make([]byte, s.MaxXmitFrag), rx: make([]byte, s.MaxRecvFrag), txQ: make(chan *call), rxQ: make(chan *call, 64),
		conn: &conn{transports: map[string][]*transport{}}, close: end, closeWait: new(sync.WaitGroup), binded: true}
	tr.loops(ctx)
	t.Cleanup(func() { tr.Close(context.Background()) })
	return tr
}

// faulted waits until every goroutine rests; then the transport has to have ended with the fault.
func faulted(t *testing.T, tr *transport) {
	synctest.Wait()
	var p *Panic
	if err := tr.HasErr(); !errors.As(err, &p) {
		t.Fatalf("the transport ended with %v, not with the fault", err)
	}
	if _, err := tr.MakeCall(context.Background()); err == nil {
		t.Fatal("a transport with a fault takes a call")
	}
}

func TestFaultInReceiver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := net.Pipe()
		tr := bound(t, a)
		tr.rxQ <- nil
		faulted(t, tr)
	})
}

func TestFaultInSender(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := net.Pipe()
		tr := bound(t, a)
		tr.txQ <- nil
		faulted(t, tr)
	})
}

func TestFaultInReadOrWrite(t *testing.T) {
	err := doWithTimeout(context.Background(), time.Second, func() error { panic("made by the test") })
	var p *Panic
	if !errors.As(err, &p) {
		t.Fatalf("%v is not the fault", err)
	}
}

func TestFaultInEndOfTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := net.Pipe()
		tr := bound(t, a)
		end := tr.close
		defer end()
		tr.conn = nil // closing now faults
		tr.asyncClose(context.Background(), errors.New("an error"))
		synctest.Wait()
		if tr.HasErr() == nil {
			t.Fatal("the fault was not kept")
		}
	})
}

type faulty struct{ Operation }

func (faulty) UnmarshalNDRResponse(context.Context, ndr.Reader) error { panic("made by the test") }
func (faulty) MarshalNDRRequest(context.Context, ndr.Writer) error    { panic("made by the test") }

// A goroutine that stays would keep the bubble from ending.
func TestFaultInBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, marshal := range []bool{false, true} {
			b := NewBody(context.Background(), faulty{}, &Presentation{TransferSyntax: TransferNDRSyntaxV2_0}, marshal)
			var err error
			if marshal {
				_, err = b.EncodeTo(make([]byte, 100), ndr.DefaultDataRepresentation, 0)
			} else {
				_, err = b.DecodeFrom(make([]byte, 100), ndr.DefaultDataRepresentation, 0)
			}
			if err == nil || !strings.Contains(err.Error(), "made by the test") {
				t.Errorf("marshal %v: %v is not the fault", marshal, err)
			}
			b.Close()
		}
	})
}

func TestTimerAfterItsValueWasTaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tm := time.NewTimer(time.Second)
		<-tm.C
		clearTimer(&tm) // a goroutine that waits for ever here ends the bubble with a fault
	})
}

type short struct{ Operation }

func (short) UnmarshalNDRResponse(_ context.Context, r ndr.Reader) error {
	var a, b uint32
	r.ReadData(&a)
	return r.ReadData(&b)
}

// answer is one whole packet of a server without a signature.
func answer(kind PacketType, stub []byte) []byte {
	b := []byte{5, 0, byte(kind), byte(PacketFlagFirstFrag | PacketFlagLastFrag), 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, uint32(len(stub)))
	b = append(append(b, 0, 0, 0, 0), stub...)
	binary.LittleEndian.PutUint16(b[8:], uint16(len(b)))
	return b
}

func decode(t *testing.T, raw []byte, op Operation) error {
	s := NewTransport()
	tr := &transport{settings: &s}
	body := NewBody(context.Background(), op, &Presentation{TransferSyntax: TransferNDRSyntaxV2_0}, false)
	defer body.Close()
	_, err := tr.DecodePacket(context.Background(), &Packet{Body: body}, append(append([]byte(nil), raw...), make([]byte, s.MaxRecvFrag)...))
	if err == nil && !body.IsDone() {
		return io.ErrUnexpectedEOF
	}
	return err
}

func TestAnAnswerIsWholeOrAnError(t *testing.T) {
	if err := decode(t, answer(PacketTypeResponse, []byte{1, 0, 0, 0, 2, 0, 0, 0}), short{}); err != nil {
		t.Errorf("a whole answer: %v", err)
	}
	if err := decode(t, answer(PacketTypeResponse, []byte{1, 0, 0, 0}), short{}); err == nil {
		t.Error("half an answer is taken")
	}
}

func TestLengthsInAPacketThatAreNotTrue(t *testing.T) {
	for at := 8; at < 12; at++ {
		b := answer(PacketTypeResponse, []byte{1, 0, 0, 0, 2, 0, 0, 0})
		b[at] = 0xff
		if err := decode(t, b, short{}); err == nil {
			t.Errorf("byte %d of the packet is 255, and it is taken", at)
		}
	}
}

func TestOtherFloatingPointNumbersThanIEEE(t *testing.T) {
	b := answer(PacketTypeResponse, []byte{1, 0, 0, 0, 2, 0, 0, 0})
	b[5] = 1
	if err := decode(t, b, short{}); err == nil || !strings.Contains(err.Error(), "floating point") {
		t.Errorf("%v", err)
	}
}

// silent is a connection to a server that takes everything and says nothing.
type silent struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (s *silent) Write(b []byte) (int, error)                                   { return len(b), nil }
func (s *silent) Read([]byte) (int, error)                                      { <-s.closed; return 0, net.ErrClosed }
func (s *silent) Close() error                                                  { s.once.Do(func() { close(s.closed) }); return nil }
func (s *silent) SetDeadline(time.Time) error                                   { return nil }
func (s *silent) RemoteAddr() net.Addr                                          { return &net.TCPAddr{} }
func (s *silent) LocalAddr() net.Addr                                           { return &net.TCPAddr{} }
func (s *silent) DialContext(context.Context, string, string) (net.Conn, error) { return s, nil }

func TestAConnectionWhoseFirstBindFailsIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &silent{closed: make(chan struct{})}
		cc, err := Dial(context.Background(), "ncacn_ip_tcp:127.0.0.1[135]", WithTimeout(time.Second), WithDialer(s))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cc.Bind(context.Background(), WithInsecure(), WithAbstractSyntax(&SyntaxID{})); err == nil {
			t.Fatal("a silent server took a bind")
		}
		cc.Close(context.Background())
		synctest.Wait()
		select {
		case <-s.closed:
		default:
			t.Error("the connection stays")
			s.Close()
		}
	})
}
