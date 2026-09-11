package mytlv_test

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/muhammad-fathoni/myTLV"
)

func ExampleDecode() {
	// EMV FCI template containing DF Name (84) and Proprietary template (A5)
	rawHex := "6F198407A0000000041010A50E5009566973612043617264870101"
	data, _ := hex.DecodeString(rawHex)

	record, err := mytlv.Decode(data)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Root Tag: %s\n", record.Tag)
	fmt.Printf("DF Name: %s\n", record.Get(0x84).ValueHex())
	fmt.Printf("App Label: %s\n", record.Find(0xA5, 0x50).ValueString())

	// Output:
	// Root Tag: 0x6F
	// DF Name: A0000000041010
	// App Label: Visa Card
}

func ExampleMarshal() {
	type PaymentCard struct {
		DFName      string `tlv:"0x84,hex"`
		Proprietary struct {
			AppLabel string `tlv:"0x50"`
			Priority uint8  `tlv:"0x87"`
		} `tlv:"0xA5"`
	}

	card := PaymentCard{
		DFName: "A0000000041010",
	}
	card.Proprietary.AppLabel = "Visa Card"
	card.Proprietary.Priority = 1

	data, err := mytlv.Marshal(card)
	if err != nil {
		panic(err)
	}

	fmt.Println(hex.EncodeToString(data)[:8])

	var decoded PaymentCard
	if err := mytlv.Unmarshal(data, &decoded); err != nil {
		panic(err)
	}
	fmt.Println(decoded.Proprietary.AppLabel)

	// Output:
	// 8407a000
	// Visa Card
}

func ExampleNewFixedFormat() {
	// 2-byte tag, 2-byte length, BigEndian
	fmtConfig, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
		TagSize:    2,
		LengthSize: 2,
		ByteOrder:  binary.BigEndian,
	})
	if err != nil {
		panic(err)
	}

	rec := mytlv.NewRecord(0x1000, []byte("Payload"))
	encoded, err := mytlv.EncodeWithOptions([]mytlv.Option{mytlv.WithFormat(fmtConfig)}, rec)
	if err != nil {
		panic(err)
	}

	decoded, err := mytlv.Decode(encoded, mytlv.WithFormat(fmtConfig))
	if err != nil {
		panic(err)
	}

	fmt.Printf("Tag: %s, Value: %s\n", decoded.Tag, decoded.ValueString())

	// Output:
	// Tag: 0x1000, Value: Payload
}

