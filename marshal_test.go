package mytlv_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

type CustomField struct {
	Text string
}

func (c CustomField) MarshalTLV() ([]byte, error) {
	return []byte("CUSTOM:" + c.Text), nil
}

func (c *CustomField) UnmarshalTLV(data []byte) error {
	s := string(data)
	if !bytes.HasPrefix(data, []byte("CUSTOM:")) {
		return fmt.Errorf("invalid prefix")
	}
	c.Text = s[7:]
	return nil
}

type PaymentCardFCI struct {
	DFName      string `tlv:"0x84,hex"`
	Proprietary struct {
		AppLabel string `tlv:"0x50"`
		Priority uint8  `tlv:"0x87"`
	} `tlv:"0xA5"`
}

type ComplexPayload struct {
	ID        uint32      `tlv:"0x01"`
	Name      string      `tlv:"0x02"`
	CardPAN   string      `tlv:"0x5A,bcd"`
	OmitMe    string      `tlv:"0x03,omitempty"`
	KeepMe    string      `tlv:"0x04,omitempty"`
	Flag      bool        `tlv:"0x05"`
	RawData   []byte      `tlv:"0x06"`
	Custom    CustomField `tlv:"0x07"`
	PtrField  *string     `tlv:"0x08"`
	TagsList  []string    `tlv:"0x09"`
	Ignored   string      `tlv:"-"`
}

func TestMarshalUnmarshalStruct(t *testing.T) {
	t.Run("Payment FCI roundtrip", func(t *testing.T) {
		var fci PaymentCardFCI
		fci.DFName = "A0000000041010"
		fci.Proprietary.AppLabel = "Visa Card"
		fci.Proprietary.Priority = 1

		data, err := mytlv.Marshal(fci)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		var decoded PaymentCardFCI
		if err := mytlv.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}

		if decoded.DFName != "A0000000041010" {
			t.Errorf("DFName = %s, want A0000000041010", decoded.DFName)
		}
		if decoded.Proprietary.AppLabel != "Visa Card" {
			t.Errorf("AppLabel = %s, want 'Visa Card'", decoded.Proprietary.AppLabel)
		}
		if decoded.Proprietary.Priority != 1 {
			t.Errorf("Priority = %d, want 1", decoded.Proprietary.Priority)
		}
	})

	t.Run("Complex struct with BCD, omitempty, custom marshaler, and slices", func(t *testing.T) {
		ptrVal := "pointer value"
		payload := ComplexPayload{
			ID:       1001,
			Name:     "Antigravity",
			CardPAN:  "4111222233334444",
			OmitMe:   "", // Should be omitted
			KeepMe:   "Present",
			Flag:     true,
			RawData:  []byte{0xDE, 0xAD, 0xBE, 0xEF},
			Custom:   CustomField{Text: "magic"},
			PtrField: &ptrVal,
			TagsList: []string{"tag1", "tag2", "tag3"},
			Ignored:  "do not serialize",
		}

		data, err := mytlv.Marshal(payload)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		records, err := mytlv.DecodeAll(data)
		if err != nil {
			t.Fatalf("DecodeAll failed: %v", err)
		}

		// Verify OmitMe (0x03) is not present
		for _, r := range records {
			if r.Tag == 0x03 {
				t.Fatalf("tag 0x03 should have been omitted")
			}
		}

		// Verify CardPAN is BCD encoded
		panRec := mytlv.NewConstructedRecord(0xFF, records...).Get(0x5A)
		if panRec == nil {
			t.Fatalf("missing tag 0x5A")
		}
		expectedHex := "4111222233334444"
		if hex.EncodeToString(panRec.Value) != expectedHex {
			t.Errorf("BCD PAN = %s, want %s", hex.EncodeToString(panRec.Value), expectedHex)
		}

		// Unmarshal back
		var decoded ComplexPayload
		if err := mytlv.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}

		if decoded.ID != 1001 {
			t.Errorf("ID = %d, want 1001", decoded.ID)
		}
		if decoded.Name != "Antigravity" {
			t.Errorf("Name = %s, want Antigravity", decoded.Name)
		}
		if decoded.CardPAN != "4111222233334444" {
			t.Errorf("CardPAN = %s, want 4111222233334444", decoded.CardPAN)
		}
		if decoded.KeepMe != "Present" {
			t.Errorf("KeepMe = %s, want Present", decoded.KeepMe)
		}
		if !decoded.Flag {
			t.Errorf("Flag = false, want true")
		}
		if !bytes.Equal(decoded.RawData, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
			t.Errorf("RawData mismatch: %X", decoded.RawData)
		}
		if decoded.Custom.Text != "magic" {
			t.Errorf("Custom.Text = %s, want magic", decoded.Custom.Text)
		}
		if decoded.PtrField == nil || *decoded.PtrField != "pointer value" {
			t.Errorf("PtrField mismatch: %v", decoded.PtrField)
		}
		if len(decoded.TagsList) != 3 || decoded.TagsList[1] != "tag2" {
			t.Errorf("TagsList mismatch: %v", decoded.TagsList)
		}
		if decoded.Ignored != "" {
			t.Errorf("Ignored field should not be populated, got %s", decoded.Ignored)
		}
	})

	t.Run("Unmarshal invalid destination errors", func(t *testing.T) {
		var notPtr int
		if err := mytlv.Unmarshal([]byte{0x01, 0x01, 0x00}, notPtr); err == nil {
			t.Errorf("expected error for non-pointer target")
		}

		var intPtr *int
		if err := mytlv.Unmarshal([]byte{0x01, 0x01, 0x00}, intPtr); err == nil {
			t.Errorf("expected error for nil pointer target")
		}
	})
}

