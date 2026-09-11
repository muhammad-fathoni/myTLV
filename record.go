package mytlv

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Record represents a single TLV (Type-Length-Value) record.
// For constructed records, Children holds nested records and Value holds the concatenated raw bytes.
type Record struct {
	Tag      Tag
	Length   int
	Value    []byte
	Children []*Record
	format   Format
}

// NewRecord creates a primitive TLV record with the given tag and value.
func NewRecord(tag Tag, value []byte) *Record {
	v := make([]byte, len(value))
	copy(v, value)
	return &Record{
		Tag:    tag,
		Length: len(v),
		Value:  v,
	}
}

// NewConstructedRecord creates a constructed TLV record containing the given child records.
// The raw Value and Length are automatically computed from the children.
func NewConstructedRecord(tag Tag, children ...*Record) *Record {
	rec := &Record{
		Tag:      tag,
		Children: children,
	}
	rec.recomputeValueAndLength()
	return rec
}

// IsConstructed returns true if the record contains child records or if the tag indicates a constructed record.
func (r *Record) IsConstructed() bool {
	if r == nil {
		return false
	}
	return len(r.Children) > 0 || r.Tag.IsConstructed()
}

// Get returns the first immediate child record matching the specified tag, or nil if not found.
func (r *Record) Get(tag Tag) *Record {
	if r == nil {
		return nil
	}
	for _, child := range r.Children {
		if child.Tag == tag {
			return child
		}
	}
	return nil
}

// GetAll returns all immediate child records matching the specified tag.
func (r *Record) GetAll(tag Tag) []*Record {
	if r == nil {
		return nil
	}
	var matches []*Record
	for _, child := range r.Children {
		if child.Tag == tag {
			matches = append(matches, child)
		}
	}
	return matches
}

// Find traverses the record hierarchy following the specified tag path.
// For example: rec.Find(0x6F, 0xA5, 0x50) traverses through tag 0x6F, then 0xA5, returning 0x50.
func (r *Record) Find(path ...Tag) *Record {
	if r == nil || len(path) == 0 {
		return nil
	}
	curr := r
	for _, targetTag := range path {
		curr = curr.Get(targetTag)
		if curr == nil {
			return nil
		}
	}
	return curr
}

// AddChild appends a child record to this constructed record and recomputes the Value and Length.
func (r *Record) AddChild(child *Record) {
	if r == nil || child == nil {
		return
	}
	r.Children = append(r.Children, child)
	r.recomputeValueAndLength()
}

// ValueString returns the record's value interpreted as a string.
func (r *Record) ValueString() string {
	if r == nil {
		return ""
	}
	return string(r.Value)
}

// ValueHex returns the record's value as an uppercase hexadecimal string.
func (r *Record) ValueHex() string {
	if r == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(r.Value))
}

// ValueInt parses the record's value as a big-endian signed integer (up to 8 bytes).
func (r *Record) ValueInt() (int64, error) {
	if r == nil || len(r.Value) == 0 {
		return 0, ErrBufferTooSmall
	}
	if len(r.Value) > 8 {
		return 0, fmt.Errorf("%w: value length %d exceeds 8 bytes for int64", ErrInvalidLength, len(r.Value))
	}
	uVal, err := r.ValueUint()
	if err != nil {
		return 0, err
	}
	// Sign-extension if top bit of leading byte is 1
	numBits := uint(len(r.Value) * 8)
	if (r.Value[0] & 0x80) != 0 {
		// Negative number
		uVal |= ^uint64(0) << numBits
	}
	return int64(uVal), nil
}

// ValueUint parses the record's value as a big-endian unsigned integer (up to 8 bytes).
func (r *Record) ValueUint() (uint64, error) {
	if r == nil || len(r.Value) == 0 {
		return 0, ErrBufferTooSmall
	}
	if len(r.Value) > 8 {
		return 0, fmt.Errorf("%w: value length %d exceeds 8 bytes for uint64", ErrInvalidLength, len(r.Value))
	}
	var val uint64
	for _, b := range r.Value {
		val = (val << 8) | uint64(b)
	}
	return val, nil
}

// ValueBool parses the record's value as a boolean (true if any non-zero byte is present).
func (r *Record) ValueBool() bool {
	if r == nil || len(r.Value) == 0 {
		return false
	}
	for _, b := range r.Value {
		if b != 0 {
			return true
		}
	}
	return false
}

// Bytes serializes the record (including all children) using BER format or the record's format.
func (r *Record) Bytes() []byte {
	if r == nil {
		return nil
	}
	fmt := r.format
	if fmt == nil {
		fmt = BER
	}

	val := r.Value
	if len(r.Children) > 0 {
		var childBytes []byte
		for _, child := range r.Children {
			childBytes = append(childBytes, child.Bytes()...)
		}
		val = childBytes
	}

	hdr := fmt.AppendHeader(nil, r.Tag, len(val), r.IsConstructed())
	res := make([]byte, 0, len(hdr)+len(val))
	res = append(res, hdr...)
	res = append(res, val...)
	return res
}

func (r *Record) recomputeValueAndLength() {
	if len(r.Children) == 0 {
		r.Length = len(r.Value)
		return
	}
	var buf []byte
	for _, child := range r.Children {
		buf = append(buf, child.Bytes()...)
	}
	r.Value = buf
	r.Length = len(buf)
}

// String returns a tree representation of the record.
func (r *Record) String() string {
	return r.formatTree(0)
}

func (r *Record) formatTree(depth int) string {
	if r == nil {
		return "<nil>"
	}
	indent := strings.Repeat("  ", depth)
	var sb strings.Builder
	if r.IsConstructed() && len(r.Children) > 0 {
		sb.WriteString(fmt.Sprintf("%sTag: %s (Constructed, Len: %d)\n", indent, r.Tag, r.Length))
		for _, child := range r.Children {
			sb.WriteString(child.formatTree(depth + 1))
		}
	} else {
		valStr := r.ValueHex()
		if len(valStr) > 64 {
			valStr = valStr[:64] + "..."
		}
		sb.WriteString(fmt.Sprintf("%sTag: %s, Len: %d, Val: %s\n", indent, r.Tag, r.Length, valStr))
	}
	return sb.String()
}
