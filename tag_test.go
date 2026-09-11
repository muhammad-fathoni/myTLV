package mytlv_test

import (
	"bytes"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

func TestTagParsing(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expectedTag mytlv.Tag
		wantErr     bool
	}{
		{"hex with 0x", "0x9F02", 0x9F02, false},
		{"hex with 0X", "0X4F", 0x4F, false},
		{"raw hex uppercase", "9F02", 0x9F02, false},
		{"raw hex lowercase", "9f02", 0x9F02, false},
		{"single byte hex", "05", 0x05, false},
		{"odd length hex with 0x", "0x5", 0x05, false},
		{"decimal string", "42", 0x42, false}, // "42" is valid hex 0x42 (2-char hex takes precedence)
		{"multi-byte tag", "0xDF8101", 0xDF8101, false},
		{"empty string", "", 0, true},
		{"invalid prefix only", "0x", 0, true},
		{"invalid hex characters", "0xZZ", 0, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tag, err := mytlv.ParseTag(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseTag(%q) error = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && tag != tc.expectedTag {
				t.Errorf("ParseTag(%q) = 0x%X, want 0x%X", tc.input, tag, tc.expectedTag)
			}
		})
	}
}

func TestMustParseTag(t *testing.T) {
	tag := mytlv.MustParseTag("0x9F02")
	if tag != 0x9F02 {
		t.Errorf("MustParseTag = 0x%X, want 0x9F02", tag)
	}

	defer func() {
		if r := recover(); r == nil {
			t.Errorf("expected MustParseTag to panic on invalid input")
		}
	}()
	mytlv.MustParseTag("invalid!")
}

func TestTagMethods(t *testing.T) {
	t.Run("Tag Bytes", func(t *testing.T) {
		tag := mytlv.Tag(0x9F02)
		b := tag.Bytes()
		if !bytes.Equal(b, []byte{0x9F, 0x02}) {
			t.Errorf("Tag.Bytes() = %X, want 9F02", b)
		}

		tagZero := mytlv.Tag(0)
		if !bytes.Equal(tagZero.Bytes(), []byte{0x00}) {
			t.Errorf("Tag(0).Bytes() = %X, want 00", tagZero.Bytes())
		}
	})

	t.Run("Tag Hex and String", func(t *testing.T) {
		tag := mytlv.Tag(0x4F)
		if tag.Hex() != "4F" {
			t.Errorf("Tag.Hex() = %s, want 4F", tag.Hex())
		}
		if tag.String() != "0x4F" {
			t.Errorf("Tag.String() = %s, want 0x4F", tag.String())
		}
		if tag.Uint64() != 0x4F {
			t.Errorf("Tag.Uint64() = %d, want %d", tag.Uint64(), 0x4F)
		}
	})

	t.Run("Constructed vs Primitive", func(t *testing.T) {
		// 0x6F: bit 6 is set (0110 1111) -> constructed
		if !mytlv.Tag(0x6F).IsConstructed() {
			t.Errorf("Tag(0x6F) should be constructed")
		}
		// 0x84: bit 6 is 0 (1000 0100) -> primitive
		if mytlv.Tag(0x84).IsConstructed() {
			t.Errorf("Tag(0x84) should be primitive")
		}
	})

	t.Run("Tag Class", func(t *testing.T) {
		// 0x01: Universal (00)
		if mytlv.Tag(0x01).Class() != mytlv.ClassUniversal {
			t.Errorf("Tag(0x01) class = %v, want Universal", mytlv.Tag(0x01).Class())
		}
		// 0x4F: Application (01)
		if mytlv.Tag(0x4F).Class() != mytlv.ClassApplication {
			t.Errorf("Tag(0x4F) class = %v, want Application", mytlv.Tag(0x4F).Class())
		}
		// 0x84: Context-specific (10)
		if mytlv.Tag(0x84).Class() != mytlv.ClassContextSpecific {
			t.Errorf("Tag(0x84) class = %v, want ContextSpecific", mytlv.Tag(0x84).Class())
		}
		// 0xDF: Private (11)
		if mytlv.Tag(0xDF8101).Class() != mytlv.ClassPrivate {
			t.Errorf("Tag(0xDF8101) class = %v, want Private", mytlv.Tag(0xDF8101).Class())
		}
		if mytlv.ClassUniversal.String() != "Universal" {
			t.Errorf("ClassUniversal string = %s", mytlv.ClassUniversal.String())
		}
	})

	t.Run("TagFromBytes", func(t *testing.T) {
		tag := mytlv.TagFromBytes([]byte{0x9F, 0x36})
		if tag != 0x9F36 {
			t.Errorf("TagFromBytes = 0x%X, want 0x9F36", tag)
		}
	})
}

