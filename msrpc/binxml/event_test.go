// Added by ZOHO Corporation, see README.md in third_party.

package binxml

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oiweiwei/go-msrpc/text/encoding/utf16le"
)

var le = binary.LittleEndian

func u16(n int) []byte                    { return le.AppendUint16(nil, uint16(n)) }
func u32(n int) []byte                    { return le.AppendUint32(nil, uint32(n)) }
func join(parts ...[]byte) []byte         { return slices.Concat(parts...) }
func sized(b []byte) []byte               { return join(u32(len(b)), b) }
func text(s string) []byte                { b, _ := utf16le.Encode(s); return b }
func named(s string) []byte               { return join(u16(int(NameHash(s))), u16(len(s)), text(s), u16(0)) }
func value(s string) []byte               { return join([]byte{5, 1}, u16(len(s)), text(s)) }
func field(id, kind int) []byte           { return join([]byte{0x0d}, u16(id), []byte{byte(kind)}) }
func maybe(id, kind int) []byte           { return join([]byte{0x0e}, u16(id), []byte{byte(kind)}) }
func attribute(n string, v []byte) []byte { return join([]byte{6}, named(n), v) }

// element is one with content; list is the number of the value that repeats it, or -1.
func element(name string, list int, attributes []byte, content ...[]byte) []byte {
	tag, in := byte(1), named(name)
	if attributes != nil {
		tag, in = 0x41, join(in, sized(attributes))
	}
	return join([]byte{tag}, u16(list), sized(join(in, []byte{2}, join(content...), []byte{4})))
}

type item struct {
	kind byte
	b    []byte
}

// document has a template with its values (MS-EVEN6 2.2.12).
func document(root []byte, items ...item) []byte {
	head, data := u32(len(items)), []byte(nil)
	for _, i := range items {
		head, data = join(head, u16(len(i.b)), []byte{i.kind, 0}), join(data, i.b)
	}
	fragment := []byte{0x0f, 1, 1, 0}
	return join(fragment, []byte{0x0c, 0}, make([]byte, 16), sized(join(fragment, root, []byte{0})), head, data, []byte{0})
}

// result is an event as QueryNext gives it (MS-EVEN6 2.2.17).
func result(doc []byte) []byte {
	mark := sized2(join(u32(0x18), u32(1), u32(0), u32(0), u32(0x18), make([]byte, 8)))
	b := join(u32(0x10), u32(0x10), u32(0x10+4+len(doc)), sized(doc), u32(0), mark)
	return join(u32(len(b)+4), b)
}

func sized2(b []byte) []byte { return join(u32(len(b)+4), b) }

func event() []byte {
	return result(document(
		element("Event", -1, attribute("xmlns", value("urn:played")),
			element("EventRecordID", -1, nil, field(0, Uint64)),
			element("Level", -1, nil, maybe(1, Uint8)),
			element("Pointer", -1, nil, field(2, SizeT)),
			element("Data", 3, nil, field(3, String|0x80))),
		item{Uint64, join(u32(4711), u32(0))}, item{Uint8, []byte{2}}, item{SizeT, join(u32(0x1234), u32(1))}, item{String | 0x80, join(text("B\u00fcro"), u16(0), text("two"), u16(0))}))
}

func TestAnEvent(t *testing.T) {
	got, err := RenderXML(event())
	want := "<Event xmlns='urn:played'><EventRecordID>4711</EventRecordID><Level>2</Level><Pointer>0x100001234</Pointer><Data>B\u00fcro</Data><Data>two</Data></Event>"
	if err != nil || got != want {
		t.Errorf("%s\nand not %s\n%v", got, want, err)
	}
}

// took is the memory that reading takes, whether it stays or not.
func took(read func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	read()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func refused(t *testing.T, what string, b []byte) {
	t.Helper()
	var err error
	if n := took(func() { _, err = RenderXML(b) }); n > 64<<20 {
		t.Errorf("%s: %d MB taken", what, n>>20)
	}
	if err == nil {
		t.Errorf("%s: no error", what)
	}
}

func TestSizesThatAreOnlyClaimed(t *testing.T) {
	huge := u32(0x7fffffff)
	fragment := []byte{0x0f, 1, 1, 0}
	head := join(u32(0), u32(0x10), u32(0x10), u32(0))
	root := element("Event", -1, nil)
	refused(t, "the document", join(head, huge, []byte{1, 2, 3}))
	refused(t, "the subqueries", join(head, sized(document(root)), huge, []byte{1, 2, 3}))
	refused(t, "the bookmark", join(head, sized(document(root)), u32(0), huge, []byte{1, 2, 3}))
	refused(t, "the records of the bookmark", join(head, sized(document(root)), u32(0), sized2(join(u32(0x18), huge, make([]byte, 12)))))
	refused(t, "the template", result(join(fragment, []byte{0x0c, 0}, make([]byte, 16), huge, []byte{1, 2, 3})))
	refused(t, "the values", result(join(fragment, []byte{0x0c, 0}, make([]byte, 16), sized(join(fragment, root, []byte{0})), huge, []byte{1, 2, 3})))
	refused(t, "values that do not come", result(join(fragment, []byte{0x0c, 0}, make([]byte, 16), sized(join(fragment, root, []byte{0})), u32(100000), bytes.Repeat([]byte{0xff, 0xff, Binary, 0}, 100000))))
}

func TestAnElementWithoutItsEnd(t *testing.T) {
	broken := join([]byte{1}, u16(-1), sized(join(named("Event"), []byte{2, 0x7f})))
	refused(t, "an unknown mark", result(document(broken)))
	refused(t, "no mark", result(document(broken[:len(broken)-1])))
}

func TestElementsInElementsWithoutEnd(t *testing.T) {
	// Each level is a mark, its number, its size, its name and the mark of its content, 16 bytes, and one byte behind the content.
	const levels = 5000
	head := join([]byte{1}, u16(-1), u32(0), named("a"), []byte{2})
	b := join(bytes.Repeat(head, levels), bytes.Repeat([]byte{4}, levels))
	for i := range levels {
		le.PutUint32(b[i*len(head)+3:], uint32(len(b)-i-i*len(head)-7))
	}
	if got, err := RenderXML(result(document(element("b", -1, nil, element("a", -1, nil))))); err != nil || got != "<b><a></a></b>" {
		t.Fatalf("%s, %v", got, err)
	}
	refused(t, "a deep event", result(document(b)))
}

func TestListsInListsWithoutEnd(t *testing.T) {
	root, items := field(0, Uint8|0x80), []item(nil)
	for i := range 6 {
		root = element("a", i, nil, root)
		items = append(items, item{Uint8 | 0x80, make([]byte, 1000)})
	}
	refused(t, "1000 to the power of 6 elements", result(document(root, items...)))
}

func TestValuesOfAWrongWidth(t *testing.T) {
	for kind, width := range widths {
		for n := 1; n < width; n++ {
			if err := (&Value{Type: kind}).DecodeValue(make([]byte, n)); err == nil {
				t.Errorf("type 0x%02x: %d bytes are taken", kind, n)
			}
		}
		if err := (&Value{Type: kind}).DecodeValue(make([]byte, width)); err != nil {
			t.Errorf("type 0x%02x: %v", kind, err)
		}
	}
	for what, v := range map[string]struct {
		v Value
		b []byte
	}{
		"half a letter":        {Value{Type: String, IsArray: true}, []byte{0x61, 0, 0}},
		"a pointer of 5 bytes": {Value{Type: SizeT}, make([]byte, 5)},
		"a list of pointers":   {Value{Type: SizeT, IsArray: true}, make([]byte, 8)},
		"a SID that is cut":    {Value{Type: SID}, []byte{1, 5, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}},
	} {
		if err := v.v.DecodeValue(v.b); err == nil {
			t.Errorf("%s is taken", what)
		}
	}
}

// Each time there is a text or an error; a fault would only come out of a field that names a value which is not there.
func TestDamagedEvents(t *testing.T) {
	whole, r := event(), rand.New(rand.NewPCG(1, 2))
	for range 10000 {
		b := bytes.Clone(whole)
		for range 1 + r.IntN(3) {
			b[r.IntN(len(b))] = byte(r.Uint32())
		}
		if r.IntN(4) == 0 {
			b = b[:r.IntN(len(b))]
		}
		if n := took(func() {
			defer func() {
				if v := recover(); v != nil && !strings.Contains(v.(error).Error(), "index out of range") {
					t.Fatalf("%v\n% x", v, b)
				}
			}()
			RenderXML(b)
		}); n > 16<<20 {
			t.Fatalf("%d MB taken\n% x", n>>20, b)
		}
	}
}

func TestTimesKeepTheirFraction(t *testing.T) {
	const want = "2026-12-28T04:05:06.1234567Z"
	at, err := time.Parse(time.RFC3339Nano, want)
	if err != nil {
		t.Fatal(err)
	}
	ticks := uint64(at.UnixNano()/100 + 116444736000000000)
	system := join(u16(2026), u16(12), u16(1), u16(28), u16(4), u16(5), u16(6), u16(123))
	got, err := RenderXML(result(document(element("a", -1, nil, field(0, FileTime), value(" "), field(1, SysTime)),
		item{FileTime, le.AppendUint64(nil, ticks)}, item{SysTime, system})))
	if err != nil || got != "<a>"+want+" 2026-12-28T04:05:06.123Z</a>" {
		t.Errorf("%s, %v", got, err)
	}
}
