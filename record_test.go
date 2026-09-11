package mytlv_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

func TestRecordConstructAndQuery(t *testing.T) {
	child1 := mytlv.NewRecord(0x84, []byte("2PAY.SYS.DDF01"))
	child2 := mytlv.NewRecord(0x87, []byte{0x01})
	child3 := mytlv.NewRecord(0x87, []byte{0x02})

	parent := mytlv.NewConstructedRecord(0x6F, child1, child2, child3)

	t.Run("IsConstructed", func(t *testing.T) {
		if !parent.IsConstructed() {
			t.Errorf("parent should be constructed")
		}
		if child1.IsConstructed() {
			t.Errorf("child1 should not be constructed")
		}
	})

	t.Run("Get and GetAll", func(t *testing.T) {
		got := parent.Get(0x84)
		if got == nil || got.ValueString() != "2PAY.SYS.DDF01" {
			t.Errorf("Get(0x84) failed: %v", got)
		}

		missing := parent.Get(0x99)
		if missing != nil {
			t.Errorf("expected nil for missing tag, got %v", missing)
		}

		all87 := parent.GetAll(0x87)
		if len(all87) != 2 {
			t.Fatalf("GetAll(0x87) len = %d, want 2", len(all87))
		}
	})

	t.Run("Find path traversal", func(t *testing.T) {
		inner := mytlv.NewRecord(0x50, []byte("Visa Card"))
		wrapper := mytlv.NewConstructedRecord(0xA5, inner)
		root := mytlv.NewConstructedRecord(0x6F, wrapper)

		found := root.Find(0xA5, 0x50)
		if found == nil || found.ValueString() != "Visa Card" {
			t.Fatalf("Find failed: %v", found)
		}

		notFound := root.Find(0xA5, 0x99)
		if notFound != nil {
			t.Fatalf("expected nil for not found path, got %v", notFound)
		}
	})

	t.Run("AddChild", func(t *testing.T) {
		rec := mytlv.NewConstructedRecord(0x70)
		rec.AddChild(mytlv.NewRecord(0x5A, []byte{0x41, 0x11}))
		if len(rec.Children) != 1 {
			t.Fatalf("expected 1 child, got %d", len(rec.Children))
		}
		if rec.Get(0x5A) == nil {
			t.Fatalf("expected child 0x5A")
		}
	})
}

func TestRecordValueConversions(t *testing.T) {
	t.Run("ValueString and ValueHex", func(t *testing.T) {
		rec := mytlv.NewRecord(0x01, []byte{0x48, 0x65, 0x6C, 0x6C, 0x6F})
		if rec.ValueString() != "Hello" {
			t.Errorf("ValueString = %q, want Hello", rec.ValueString())
		}
		if rec.ValueHex() != "48656C6C6F" {
			t.Errorf("ValueHex = %q, want 48656C6C6F", rec.ValueHex())
		}
	})

	t.Run("ValueUint and ValueInt", func(t *testing.T) {
		rec := mytlv.NewRecord(0x02, []byte{0x01, 0x00})
		u, err := rec.ValueUint()
		if err != nil || u != 256 {
			t.Errorf("ValueUint = %d, err = %v, want 256", u, err)
		}
		i, err := rec.ValueInt()
		if err != nil || i != 256 {
			t.Errorf("ValueInt = %d, err = %v, want 256", i, err)
		}

		// Negative integer
		recNeg := mytlv.NewRecord(0x02, []byte{0xFF, 0xFE}) // -2
		iNeg, err := recNeg.ValueInt()
		if err != nil || iNeg != -2 {
			t.Errorf("ValueInt = %d, err = %v, want -2", iNeg, err)
		}
	})

	t.Run("ValueBool", func(t *testing.T) {
		recFalse := mytlv.NewRecord(0x01, []byte{0x00})
		recTrue := mytlv.NewRecord(0x01, []byte{0x01})
		recEmpty := mytlv.NewRecord(0x01, nil)

		if recFalse.ValueBool() {
			t.Errorf("expected false")
		}
		if !recTrue.ValueBool() {
			t.Errorf("expected true")
		}
		if recEmpty.ValueBool() {
			t.Errorf("expected false for empty")
		}
	})

	t.Run("Bytes serialization", func(t *testing.T) {
		rec := mytlv.NewRecord(0x4F, []byte{0x01, 0x02})
		expected := []byte{0x4F, 0x02, 0x01, 0x02}
		if !bytes.Equal(rec.Bytes(), expected) {
			t.Errorf("Bytes() = %X, want %X", rec.Bytes(), expected)
		}
	})

	t.Run("String tree representation", func(t *testing.T) {
		child := mytlv.NewRecord(0x84, []byte("TEST"))
		root := mytlv.NewConstructedRecord(0x6F, child)
		str := root.String()
		if !strings.Contains(str, "Tag: 0x6F") || !strings.Contains(str, "Tag: 0x84") {
			t.Errorf("unexpected String() output: %s", str)
		}
	})
}

