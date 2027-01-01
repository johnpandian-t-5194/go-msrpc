// Added by ZOHO Corporation, see README.md in third_party.

package ndr

import "math"

// FloatFormat turns floating point numbers into bits and back.
type FloatFormat interface {
	Float32bits(float32) uint32
	Float32frombits(uint32) float32
	Float64bits(float64) uint64
	Float64frombits(uint64) float64
}

// ieee is the only format that is read; a packet in another one is refused.
type ieee struct{}

func (ieee) Float32bits(f float32) uint32     { return math.Float32bits(f) }
func (ieee) Float32frombits(b uint32) float32 { return math.Float32frombits(b) }
func (ieee) Float64bits(f float64) uint64     { return math.Float64bits(f) }
func (ieee) Float64frombits(b uint64) float64 { return math.Float64frombits(b) }
