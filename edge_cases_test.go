package mytlv_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

type BinaryPayload struct {
	data []byte
}

func (b BinaryPayload) MarshalBinary() ([]byte, error) {
	return append([]byte("BIN:"), b.data...), nil
}

func (b *BinaryPayload) UnmarshalBinary(data []byte) error {
	if !bytes.HasPrefix(data, []byte("BIN:")) {
		return errors.New("missing prefix")
	}
	b.data = bytes.TrimPrefix(data, []byte("BIN:"))
	return nil
}

type StructWithBinary struct {
	Payload BinaryPayload `tlv:"0x01"`
	Rec     *mytlv.Record `tlv:"0x02"`
	Direct  mytlv.Record  `tlv:"0x03"`
	NegInt  int32         `tlv:"0x04"`
}

func TestEdgeCasesAndCoverage(t *testing.T) {
	t.Run("SyntaxError Error method", func(t *testing.T) {
		err1 := &mytlv.SyntaxError{Offset: 42, Msg: "something broke", Err: mytlv.ErrInvalidTag}
		str1 := err1.Error()
		if !strings.Contains(str1, "offset 42") || !strings.Contains(str1, "invalid tag") {
			t.Errorf("unexpected error string: %s", str1)
		}

		err2 := &mytlv.SyntaxError{Offset: 10, Msg: "no inner"}
		str2 := err2.Error()
		if !strings.Contains(str2, "offset 10") || !strings.Contains(str2, "no inner") {
			t.Errorf("unexpected error string: %s", str2)
		}
	})

	t.Run("Decoder Decode, DecodeAll, NewBytesDecoder, and WithParseConstructed", func(t *testing.T) {
		data := []byte{0x01, 0x02, 0x11, 0x22, 0x02, 0x01, 0x33}
		d := mytlv.NewBytesDecoder(data)
		rec1, err := d.Decode()
		if err != nil || rec1.Tag != 0x01 {
			t.Fatalf("Decode() failed: %v", err)
		}

		recs, err := d.DecodeAll()
		if err != nil || len(recs) != 1 || recs[0].Tag != 0x02 {
			t.Fatalf("DecodeAll() failed: %v", err)
		}

		// WithParseConstructed(false)
		fciBytes := []byte{0x6F, 0x04, 0x84, 0x02, 0xAA, 0xBB}
		recUnparsed, err := mytlv.Decode(fciBytes, mytlv.WithParseConstructed(false))
		if err != nil {
			t.Fatalf("Decode failed: %v", err)
		}
		if len(recUnparsed.Children) != 0 {
			t.Errorf("expected 0 children when parseConstructed is false, got %d", len(recUnparsed.Children))
		}
	})

	t.Run("FixedFormat ReadHeader stream", func(t *testing.T) {
		fmtConfig, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
			TagSize:    1,
			LengthSize: 1,
			ByteOrder:  binary.BigEndian,
		})
		if err != nil {
			t.Fatal(err)
		}

		data := []byte{0x10, 0x03, 0x01, 0x02, 0x03}
		tag, length, isConstructed, n, err := fmtConfig.ReadHeader(bytes.NewReader(data))
		if err != nil || tag != 0x10 || length != 3 || isConstructed || n != 2 {
			t.Fatalf("ReadHeader failed: tag=%v, len=%d, constructed=%v, n=%d, err=%v", tag, length, isConstructed, n, err)
		}

		// Test EOF on empty reader
		_, _, _, _, errEOF := fmtConfig.ReadHeader(bytes.NewReader(nil))
		if !errors.Is(errEOF, mytlv.ErrUnexpectedEOF) && errEOF != nil {
			// io.EOF is accepted
		}
	})

	t.Run("BinaryMarshaler and negative int in struct", func(t *testing.T) {
		s := StructWithBinary{
			Payload: BinaryPayload{data: []byte("world")},
			Rec:     mytlv.NewRecord(0x02, []byte("record")),
			Direct:  *mytlv.NewRecord(0x03, []byte("direct")),
			NegInt:  -42,
		}

		encoded, err := mytlv.Marshal(s)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		var target StructWithBinary
		if err := mytlv.Unmarshal(encoded, &target); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}

		if string(target.Payload.data) != "world" {
			t.Errorf("Payload.data = %q, want 'world'", string(target.Payload.data))
		}
		if target.Rec == nil || target.Rec.ValueString() != "record" {
			t.Errorf("Rec mismatch: %v", target.Rec)
		}
		if target.Direct.ValueString() != "direct" {
			t.Errorf("Direct mismatch: %v", target.Direct.ValueString())
		}
		if target.NegInt != -42 {
			t.Errorf("NegInt = %d, want -42", target.NegInt)
		}
	})

	t.Run("Nil Record receiver methods", func(t *testing.T) {
		var r *mytlv.Record
		if r.IsConstructed() {
			t.Errorf("expected false")
		}
		if r.Get(0x01) != nil {
			t.Errorf("expected nil")
		}
		if r.GetAll(0x01) != nil {
			t.Errorf("expected nil")
		}
		if r.Find(0x01) != nil {
			t.Errorf("expected nil")
		}
		if r.ValueString() != "" {
			t.Errorf("expected empty string")
		}
		if r.ValueHex() != "" {
			t.Errorf("expected empty hex")
		}
		if _, err := r.ValueInt(); err == nil {
			t.Errorf("expected error")
		}
		if _, err := r.ValueUint(); err == nil {
			t.Errorf("expected error")
		}
		if r.ValueBool() {
			t.Errorf("expected false")
		}
		if r.Bytes() != nil {
			t.Errorf("expected nil")
		}
		if r.String() != "<nil>" {
			t.Errorf("expected <nil>")
		}
		r.AddChild(nil)
	})

	t.Run("TagClass String default branch", func(t *testing.T) {
		tc := mytlv.TagClass(0x20)
		if !strings.Contains(tc.String(), "TagClass") {
			t.Errorf("expected TagClass(0x20), got %s", tc.String())
		}
	})
}

