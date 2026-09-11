package mytlv_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

// EMV Select Response (FCI Template 6F)
// 6F 1A
//   84 07 A0000000041010 (DF Name)
//   A5 0F (FCI Proprietary Template)
//     50 09 566973612043617264 (Application Label: "Visa Card" -> 9 bytes)
//     87 01 01 (Application Priority Indicator)
var emvFCIHex = "6F198407A0000000041010A50E5009566973612043617264870101"

func TestDecodeEMV(t *testing.T) {
	data, err := hex.DecodeString(emvFCIHex)
	if err != nil {
		t.Fatalf("failed to decode test hex: %v", err)
	}

	rec, err := mytlv.Decode(data)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}

	if rec.Tag != 0x6F {
		t.Errorf("Tag = 0x%X, want 0x6F", rec.Tag)
	}
	if !rec.IsConstructed() {
		t.Errorf("expected 0x6F to be constructed")
	}

	dfName := rec.Get(0x84)
	if dfName == nil {
		t.Fatalf("missing child 0x84")
	}
	if dfName.ValueHex() != "A0000000041010" {
		t.Errorf("DF Name = %s, want A0000000041010", dfName.ValueHex())
	}

	appLabel := rec.Find(0xA5, 0x50)
	if appLabel == nil {
		t.Fatalf("missing path 0xA5 -> 0x50")
	}
	if appLabel.ValueString() != "Visa Card" {
		t.Errorf("App Label = %q, want 'Visa Card'", appLabel.ValueString())
	}

	priority := rec.Find(0xA5, 0x87)
	if priority == nil {
		t.Fatalf("missing path 0xA5 -> 0x87")
	}
	priVal, err := priority.ValueUint()
	if err != nil || priVal != 1 {
		t.Errorf("Priority = %d, err = %v, want 1", priVal, err)
	}
}

func TestDecodeStreaming(t *testing.T) {
	rec1 := mytlv.NewRecord(0x01, []byte("first"))
	rec2 := mytlv.NewRecord(0x02, []byte("second"))
	rec3 := mytlv.NewRecord(0x03, []byte("third"))

	allBytes, err := mytlv.Encode(rec1, rec2, rec3)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	t.Run("Decoder Next", func(t *testing.T) {
		r := bytes.NewReader(allBytes)
		d := mytlv.NewDecoder(r)

		var decoded []*mytlv.Record
		for {
			rec, err := d.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("Next() unexpected error: %v", err)
			}
			decoded = append(decoded, rec)
		}

		if len(decoded) != 3 {
			t.Fatalf("expected 3 records, got %d", len(decoded))
		}
		if decoded[0].ValueString() != "first" || decoded[1].ValueString() != "second" || decoded[2].ValueString() != "third" {
			t.Errorf("unexpected record values: %v", decoded)
		}
	})

	t.Run("DecodeStream helper", func(t *testing.T) {
		var collected []string
		err := mytlv.DecodeStream(bytes.NewReader(allBytes), func(r *mytlv.Record) error {
			collected = append(collected, r.ValueString())
			return nil
		})
		if err != nil {
			t.Fatalf("DecodeStream failed: %v", err)
		}
		if len(collected) != 3 || collected[0] != "first" {
			t.Fatalf("collected unexpected: %v", collected)
		}
	})

	t.Run("DecodeAll", func(t *testing.T) {
		recs, err := mytlv.DecodeAll(allBytes)
		if err != nil {
			t.Fatalf("DecodeAll failed: %v", err)
		}
		if len(recs) != 3 {
			t.Fatalf("expected 3 records, got %d", len(recs))
		}
	})
}

func TestDecoderSecurityLimits(t *testing.T) {
	t.Run("Max Depth Exceeded", func(t *testing.T) {
		// Deep nesting: 0xE1 -> 0xE2 -> 0xE3 -> 0x04
		data, err := hex.DecodeString("E106E204E3020400")
		if err != nil {
			t.Fatal(err)
		}

		// Depth limit = 2 should fail
		_, err = mytlv.Decode(data, mytlv.WithMaxDepth(2))
		if !errors.Is(err, mytlv.ErrMaxDepthExceeded) {
			t.Fatalf("expected ErrMaxDepthExceeded, got %v", err)
		}

		// Depth limit = 5 should succeed
		rec, err := mytlv.Decode(data, mytlv.WithMaxDepth(5))
		if err != nil {
			t.Fatalf("expected success with depth 5, got %v", err)
		}
		if rec.Tag != 0xE1 {
			t.Errorf("Tag = 0x%X, want 0xE1", rec.Tag)
		}
	})

	t.Run("Max Value Length Exceeded", func(t *testing.T) {
		// Header claiming 200 bytes length
		data := []byte{0x01, 0x81, 200}
		data = append(data, make([]byte, 200)...)

		_, err := mytlv.Decode(data, mytlv.WithMaxValueLength(100))
		if !errors.Is(err, mytlv.ErrValueTooLarge) {
			t.Fatalf("expected ErrValueTooLarge, got %v", err)
		}
	})

	t.Run("Truncated Value EOF", func(t *testing.T) {
		// Header claims 10 bytes, only 3 provided
		data := []byte{0x01, 0x0A, 0x01, 0x02, 0x03}
		_, err := mytlv.Decode(data)
		if !errors.Is(err, mytlv.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
		}
	})

	t.Run("Trailing bytes rejection and allow", func(t *testing.T) {
		data := []byte{0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xEE} // trailing 0xFF 0xEE

		// Default: error on trailing bytes
		_, err := mytlv.Decode(data)
		if err == nil {
			t.Fatalf("expected error on trailing bytes")
		}

		// With trailing allowed:
		rec, err := mytlv.Decode(data, mytlv.WithAllowTrailingBytes(true))
		if err != nil {
			t.Fatalf("unexpected error with trailing allowed: %v", err)
		}
		if !bytes.Equal(rec.Value, []byte{0xAA, 0xBB}) {
			t.Errorf("unexpected value: %X", rec.Value)
		}
	})

	t.Run("ZeroCopy option", func(t *testing.T) {
		data := []byte{0x01, 0x03, 0x11, 0x22, 0x33}
		rec, err := mytlv.Decode(data, mytlv.WithZeroCopy(true))
		if err != nil {
			t.Fatalf("Decode failed: %v", err)
		}
		// Mutating original slice should mutate zero-copy record value
		data[2] = 0x99
		if rec.Value[0] != 0x99 {
			t.Errorf("zero copy not referencing underlying memory")
		}
	})
}

func TestFixedFormatDecoding(t *testing.T) {
	fmt, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
		TagSize:    2,
		LengthSize: 2,
		ByteOrder:  binary.BigEndian,
		IsConstructedTag: func(tag mytlv.Tag) bool {
			return tag == 0x2000
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 0x2000 has length 6 containing child 0x1000 with length 2
	data := []byte{
		0x20, 0x00, 0x00, 0x06, // Parent tag 0x2000, len 6
		0x10, 0x00, 0x00, 0x02, 0xCA, 0xFE, // Child tag 0x1000, len 2, val 0xCAFE
	}

	rec, err := mytlv.Decode(data, mytlv.WithFormat(fmt))
	if err != nil {
		t.Fatalf("Decode with FixedFormat failed: %v", err)
	}

	if rec.Tag != 0x2000 {
		t.Errorf("Tag = 0x%X, want 0x2000", rec.Tag)
	}
	if len(rec.Children) != 1 {
		t.Fatalf("expected 1 child, got %d", len(rec.Children))
	}
	child := rec.Children[0]
	if child.Tag != 0x1000 || child.ValueHex() != "CAFE" {
		t.Errorf("Child mismatch: tag=0x%X, val=%s", child.Tag, child.ValueHex())
	}
}

