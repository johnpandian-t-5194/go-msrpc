// Added by ZOHO Corporation, see README.md in third_party.

package dcerpc

import (
	"fmt"

	"github.com/oiweiwei/go-msrpc/ndr"
)

// MostContent is how much content the packets of one answer may have together: the longest array that is decoded, and what stands around it.
const MostContent = ndr.MostBytes + 64<<10

// TooLargeError is an answer with more content than MostContent. The connection is closed behind it.
type TooLargeError struct{ Limit int }

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("the answer is longer than %d bytes", e.Limit)
}
