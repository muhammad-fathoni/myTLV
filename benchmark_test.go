package mytlv_test

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

func BenchmarkDecodeBER(b *testing.B) {
	data, err := hex.DecodeString(emvFCIHex)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := mytlv.Decode(data)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeBERZeroCopy(b *testing.B) {
	data, err := hex.DecodeString(emvFCIHex)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := mytlv.Decode(data, mytlv.WithZeroCopy(true))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeFixed(b *testing.B) {
	fmt, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
		TagSize:    2,
		LengthSize: 2,
		ByteOrder:  binary.BigEndian,
	})
	if err != nil {
		b.Fatal(err)
	}

	data := []byte{0x01, 0x00, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	opt := mytlv.WithFormat(fmt)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := mytlv.Decode(data, opt)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncode(b *testing.B) {
	rec1 := mytlv.NewRecord(0x84, []byte("A0000000041010"))
	rec2 := mytlv.NewRecord(0x87, []byte{0x01})
	root := mytlv.NewConstructedRecord(0x6F, rec1, rec2)

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := mytlv.Encode(root)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshal(b *testing.B) {
	fci := PaymentCardFCI{
		DFName: "A0000000041010",
	}
	fci.Proprietary.AppLabel = "Visa Card"
	fci.Proprietary.Priority = 1

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_, err := mytlv.Marshal(fci)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnmarshal(b *testing.B) {
	data, err := hex.DecodeString(emvFCIHex)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		var fci PaymentCardFCI
		if err := mytlv.Unmarshal(data, &fci); err != nil {
			b.Fatal(err)
		}
	}
}

