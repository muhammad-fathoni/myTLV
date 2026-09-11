package mytlv

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// TagClass represents the ASN.1 / BER tag class.
type TagClass uint8

const (
	ClassUniversal       TagClass = 0x00 // 00xxxxxx
	ClassApplication     TagClass = 0x40 // 01xxxxxx
	ClassContextSpecific TagClass = 0x80 // 10xxxxxx
	ClassPrivate         TagClass = 0xC0 // 11xxxxxx
)

func (c TagClass) String() string {
	switch c {
	case ClassUniversal:
		return "Universal"
	case ClassApplication:
		return "Application"
	case ClassContextSpecific:
		return "ContextSpecific"
	case ClassPrivate:
		return "Private"
	default:
		return fmt.Sprintf("TagClass(0x%02X)", uint8(c))
	}
}

// Tag represents a TLV tag identifier as a 64-bit unsigned integer.
// In BER-TLV, tags like 0x9F02, 0x4F, and 0xDF8101 are stored in big-endian order.
type Tag uint64

// Uint64 returns the numeric value of the tag.
func (t Tag) Uint64() uint64 {
	return uint64(t)
}

// Bytes returns the minimal big-endian byte representation of the tag.
// For example, Tag(0x9F02) returns []byte{0x9F, 0x02}.
// Tag(0) returns []byte{0x00}.
func (t Tag) Bytes() []byte {
	if t == 0 {
		return []byte{0x00}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(t))
	// Find first non-zero byte
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	res := make([]byte, 8-i)
	copy(res, buf[i:])
	return res
}

// Hex returns the uppercase hexadecimal string representation of the tag.
// For example, Tag(0x9F02) returns "9F02", Tag(0x05) returns "05".
func (t Tag) Hex() string {
	b := t.Bytes()
	return strings.ToUpper(hex.EncodeToString(b))
}

// String returns the formatted tag representation.
func (t Tag) String() string {
	return "0x" + t.Hex()
}

// IsConstructed returns true if the tag indicates a constructed TLV under BER-TLV rules (bit 6 of the first byte is set).
func (t Tag) IsConstructed() bool {
	b := t.Bytes()
	if len(b) == 0 {
		return false
	}
	return (b[0] & 0x20) != 0
}

// Class returns the BER TagClass according to bits 8 and 7 of the first byte.
func (t Tag) Class() TagClass {
	b := t.Bytes()
	if len(b) == 0 {
		return ClassUniversal
	}
	return TagClass(b[0] & 0xC0)
}

// TagFromBytes constructs a Tag from a byte slice in big-endian order.
func TagFromBytes(b []byte) Tag {
	var val uint64
	for _, byteVal := range b {
		val = (val << 8) | uint64(byteVal)
	}
	return Tag(val)
}

// ParseTag parses a string representation into a Tag.
// Supported formats:
// - Hex string with or without prefix: "0x9F02", "0X9F02", "9F02", "9f02"
// - Decimal integer string: "42" (if not valid hex or explicitly decimal)
func ParseTag(s string) (Tag, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, ErrInvalidTag
	}

	// Check for explicit hex prefix
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		clean := s[2:]
		if clean == "" {
			return 0, ErrInvalidTag
		}
		// If odd length, pad with leading zero
		if len(clean)%2 != 0 {
			clean = "0" + clean
		}
		b, err := hex.DecodeString(clean)
		if err != nil {
			return 0, fmt.Errorf("%w: invalid hex string %q", ErrInvalidTag, s)
		}
		return TagFromBytes(b), nil
	}

	// Check if it's a valid hex string of even length (e.g. "9F02" or "4F")
	if len(s)%2 == 0 {
		if b, err := hex.DecodeString(s); err == nil {
			return TagFromBytes(b), nil
		}
	}

	// Try parsing as decimal integer
	val, err := strconv.ParseUint(s, 10, 64)
	if err == nil {
		return Tag(val), nil
	}

	// Try parsing as hex without prefix even if odd length
	valHex, err := strconv.ParseUint(s, 16, 64)
	if err == nil {
		return Tag(valHex), nil
	}

	return 0, fmt.Errorf("%w: cannot parse %q", ErrInvalidTag, s)
}

// MustParseTag parses a tag string or panics if invalid.
func MustParseTag(s string) Tag {
	t, err := ParseTag(s)
	if err != nil {
		panic(err)
	}
	return t
}

