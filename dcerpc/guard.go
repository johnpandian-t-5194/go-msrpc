// Added by ZOHO Corporation, see README.md in third_party.

package dcerpc

import (
	"fmt"
	"runtime/debug"
)

// Panic is a panic that was caught in a goroutine of this package. It ends the call and the transport, not the process.
type Panic struct {
	Where string
	Value any
	Stack []byte
}

func (f *Panic) Error() string { return fmt.Sprintf("fault in %s: %v", f.Where, f.Value) }

// guard is deferred first in every goroutine this package starts.
func guard(where string, caught func(error)) {
	if v := recover(); v != nil {
		caught(&Panic{Where: where, Value: v, Stack: debug.Stack()})
	}
}
