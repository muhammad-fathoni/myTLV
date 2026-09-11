package mytlv_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

func TestEncoder(t *testing.T) {
	t.Run("Primitive record", func(t *testing.T) {
		rec := mytlv.NewRecord(0x84, []byte("HELLO"))
		b, err := mytlv.Encode(rec)
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}

		decoded, err := mytlv.Decode(b)
		if err != nil {
			t.Fatalf("Decode failed: %v", err)
		}
		if decoded.Tag != 0x84 || decoded.ValueString() != "HELLO" {
			t.Errorf("roundtrip mismatch: tag=0x%X val=%q", decoded.Tag, decoded.ValueString())
		}
	})

	t.Run("Constructed nested records", func(t *testing.T) {
		leaf1 := mytlv.NewRecord(0x50, []byte("Mastercard"))
		leaf2 := mytlv.NewRecord(0x87, []byte{0x02})
		intermediate := mytlv.NewConstructedRecord(0xA5, leaf1, leaf2)
		root := mytlv.NewConstructedRecord(0x6F, intermediate)

		b, err := mytlv.Encode(root)
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}

		decoded, err := mytlv.Decode(b)
		if err != nil {
			t.Fatalf("Decode failed: %v", err)
		}

		found := decoded.Find(0xA5, 0x50)
		if found == nil || found.ValueString() != "Mastercard" {
			t.Fatalf("Find(0xA5, 0x50) failed: %v", found)
		}
		found2 := decoded.Find(0xA5, 0x87)
		if found2 == nil || found2.ValueHex() != "02" {
			t.Fatalf("Find(0xA5, 0x87) failed: %v", found2)
		}
	})

	t.Run("Fixed format encoder", func(t *testing.T) {
		fmt, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
			TagSize:    1,
			LengthSize: 1,
			ByteOrder:  binary.BigEndian,
		})
		if err != nil {
			t.Fatal(err)
		}

		var buf bytes.Buffer
		enc := mytlv.NewEncoder(&buf, mytlv.WithFormat(fmt))
		rec := mytlv.NewRecord(0x05, []byte{0xDE, 0xAD})
		if err := enc.Encode(rec); err != nil {
			t.Fatalf("Encode failed: %v", err)
		}

		expected := []byte{0x05, 0x02, 0xDE, 0xAD}
		if !bytes.Equal(buf.Bytes(), expected) {
			t.Errorf("got %X, want %X", buf.Bytes(), expected)
		}
	})
}

