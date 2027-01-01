// Added by ZOHO Corporation, see README.md in third_party.

package dcerpc

import (
	"context"
	"fmt"

	"github.com/oiweiwei/go-msrpc/dcerpc/errors"
)

// FaultError is a fault that the server sent in place of an answer. It ends one call.
type FaultError struct {
	Status uint32
	// Open says that the connection takes further calls.
	Open bool
	err  error
}

func (f *FaultError) Error() string { return f.err.Error() }

func (f *FaultError) Unwrap() error { return f.err }

// faultSize is the size of a fault up to its number.
const faultSize = HeaderSize + 12

// closing are the numbers behind which a server ends the connection.
const (
	protocolError   = 0x1C01000B // nca_s_proto_error
	protocolError32 = 0x000006C0 // RPC_S_PROTOCOL_ERROR
)

// fault reads the fault in the buffer. A whole one without a signature leaves the numbers of the signatures as they are.
func (c *clientConn) fault(ctx context.Context, hdr Header) error {
	if hdr.FragLength < faultSize {
		return fmt.Errorf("a fault of %d bytes: %w", hdr.FragLength, ErrLength)
	}
	pdu := new(Fault)
	r := c.transport.Codec(c.buffer[HeaderSize:max(int(hdr.FragLength), faultSize+len(pdu.Pad))], c.transport.settings.DataRepresentation)
	if err := pdu.ReadFrom(ctx, r); err != nil {
		return fmt.Errorf("read fault: %w", err)
	}
	if pdu.Status == 0 {
		return fmt.Errorf("a fault without a number: %w", ErrLength)
	}
	whole := hdr.PacketFlags.IsSet(PacketFlagFirstFrag) && hdr.PacketFlags.IsSet(PacketFlagLastFrag)
	return &FaultError{
		Status: pdu.Status,
		Open:   whole && hdr.AuthLength == 0 && pdu.Status != protocolError && pdu.Status != protocolError32,
		err:    errors.New(ctx, pdu.Status),
	}
}
