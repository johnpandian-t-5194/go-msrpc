// Added by ZOHO Corporation, see README.md in third_party.

package wmio

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
)

var class = Class{Name: "Played_Class", Properties: []*Property{
	{Name: "Name", Order: 0, Offset: 0, Nullable: true, Value: Value{Type: String}},
	{Name: "Labels", Order: 1, Offset: 4, Nullable: true, Value: Value{Type: StringArray}},
	{Name: "Size", Order: 2, Offset: 8, Nullable: true, Value: Value{Type: Uint32}},
}}

// row is an instance as a server sends it, with its class.
func row(t *testing.T, values Values) []byte {
	t.Helper()
	o, err := (&Object{Class: &ObjectClass{CurrentClass: class}}).New(values)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestARowIsReadAsItWasWritten(t *testing.T) {
	want := Values{"Name": "one", "Labels": []string{"two", "drei\u20ac"}, "Size": uint32(4)}
	o, err := Unmarshal(row(t, want))
	if err != nil {
		t.Fatal(err)
	}
	if got := o.Values(); !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

// Windows leaves out the upper byte of UTF-16 when it is zero in every letter of a text.
func TestATextWithOneByteALetter(t *testing.T) {
	b := row(t, Values{"Name": "Bxro-Gerxt"})
	i := bytes.Index(b, []byte("\x00Bxro-Gerxt\x00"))
	if i < 0 {
		t.Fatal("the text is not in the row")
	}
	copy(b[i+1:], "B\xfcro-Ger\xe4t")
	o, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := o.Values()["Name"]; got != "B\u00fcro-Ger\u00e4t" {
		t.Errorf("%q", got)
	}
	for c := 1; c < 256; c++ {
		var s string
		if err := NewCodec([]byte{0, byte(c), 0}).ReadData(&s); err != nil || s != string(rune(c)) {
			t.Errorf("byte 0x%02x: %q, %v", c, s, err)
		}
	}
}

func TestAClassHasNoValues(t *testing.T) {
	b, err := Marshal(&Object{Class: &ObjectClass{CurrentClass: class}})
	if err != nil {
		t.Fatal(err)
	}
	o, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if v := o.Values(); len(v) != 0 {
		t.Errorf("%v", v)
	}
	if p := o.Properties(); p["Size"] != "uint32" {
		t.Errorf("%v", p)
	}
	if o, err = Unmarshal(row(t, nil)); err != nil || len(o.Properties()) != 0 {
		t.Errorf("a row has %v, %v", o.Properties(), err)
	}
}

func TestSizesThatAreOnlyClaimed(t *testing.T) {
	size := func(n uint32, more ...byte) []byte { return append(binary.LittleEndian.AppendUint32(nil, n), more...) }
	c := NewCodec(size(0xffffffff, 1, 2, 3))
	c.refs.Push()
	if err := c.ReadHeap(); err == nil {
		t.Error("a heap of 2 GB")
	}
	for _, typ := range []CIMType{Uint8Array, StringArray, CIMObjectArray} {
		c := NewCodec(size(0))
		c.refs.Push()
		c.refs.SetHeap(size(0x7fffffff, 1, 2, 3))
		v := Value{Type: typ}
		if err := c.ReadData(&v); err != nil {
			t.Fatal(err)
		}
		if err := c.DecodeHeap(); err == nil && c.Err() == nil {
			t.Errorf("a list of 2 GB of type %s", typ)
		}
	}
}

func TestAListWithABrokenEntryEnds(t *testing.T) {
	b := append(binary.LittleEndian.AppendUint32(nil, 4+20), bytes.Repeat([]byte{0x7f}, 20)...)
	c := NewCodec(b)
	c.refs.Push()
	var q []*Qualifier
	if err := c.ReadData(&q); err == nil {
		t.Errorf("%d qualifiers", len(q))
	}
}

func TestReferencesInACircle(t *testing.T) {
	c := NewCodec([]byte{0, 0, 0, 0})
	c.refs.Push()
	c.refs.SetHeap([]byte{0, 0, 0, 0})
	var again func(*Codec) error
	again = func(c *Codec) error { return c.ReadRef(again) }
	c.ReadRef(again)
	if c.DecodeHeap(); c.Err() == nil || !strings.Contains(c.Err().Error(), "references") {
		t.Errorf("%v", c.Err())
	}
}

func TestManyReferencesToOneLongText(t *testing.T) {
	heap := append([]byte{0}, bytes.Repeat([]byte{'x'}, 1<<16)...)
	c := NewCodec(make([]byte, 4*10000))
	c.refs.Push()
	c.refs.SetHeap(append(heap, 0))
	texts := make([]string, 10000)
	for i := range texts {
		c.ReadRef(&texts[i])
	}
	if c.DecodeHeap(); c.Err() == nil {
		t.Error("10,000 texts of 64 KB came out of one")
	}
}

func TestObjectsInObjectsWithoutEnd(t *testing.T) {
	var deeper func(*Codec) error
	n := 0
	deeper = func(c *Codec) error { n++; return c.DecodeWithBytes(nil, deeper) }
	if err := deeper(NewCodec(nil)); err == nil || n > 1000 {
		t.Errorf("%d parts in each other, %v", n, err)
	}
}

// Every byte of a row is changed once; each time there is an error or a row.
func TestDamagedRows(t *testing.T) {
	whole := row(t, Values{"Name": "one", "Labels": []string{"two", "three"}, "Size": uint32(4)})
	for i := range whole {
		for _, v := range []byte{0, 1, 0x7f, 0x80, 0xff} {
			b := bytes.Clone(whole)
			b[i] = v
			o, err := Unmarshal(b)
			if err == nil && o.Instance != nil && len(o.Instance.Properties) > len(whole) {
				t.Errorf("byte %d is 0x%02x: %d properties", i, v, len(o.Instance.Properties))
			}
		}
		if _, err := Unmarshal(whole[:i]); err == nil && i > 0 {
			t.Errorf("the first %d of %d bytes count as a row", i, len(whole))
		}
	}
}
