// Added by ZOHO Corporation, see README.md in third_party.

package ndr

import "testing"

func TestTheLengthThatAServerAnnouncesIsOnlyAHint(t *testing.T) {
	for hint, want := range map[int]int{0: MostBytes, 100: 100, MostBytes + 1: MostBytes, 1<<32 - 1: MostBytes} {
		c := NewWaitChunk()
		go c.Wait(make([]byte, 8), DefaultDataRepresentation, hint)
		n := c.Len()
		c.Done()
		if n != want {
			t.Errorf("announced %d, an array may have %d bytes", hint, n)
		}
	}
}
