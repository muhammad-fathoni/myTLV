package mytlv

import (
	"bytes"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
)

// Marshaler is the interface implemented by types that can marshal themselves into TLV value bytes.
type Marshaler interface {
	MarshalTLV() ([]byte, error)
}

// Unmarshaler is the interface implemented by types that can unmarshal TLV value bytes into themselves.
type Unmarshaler interface {
	UnmarshalTLV(data []byte) error
}

type fieldTag struct {
	tag       Tag
	omitEmpty bool
	hex       bool
	bcd       bool
	ignored   bool
}

func parseFieldTag(f reflect.StructField) *fieldTag {
	tagStr, ok := f.Tag.Lookup("tlv")
	if !ok {
		return nil
	}
	parts := strings.Split(tagStr, ",")
	name := strings.TrimSpace(parts[0])
	if name == "-" {
		return &fieldTag{ignored: true}
	}

	parsedTag, err := ParseTag(name)
	if err != nil {
		return &fieldTag{ignored: true}
	}

	ft := &fieldTag{tag: parsedTag}
	for _, opt := range parts[1:] {
		opt = strings.TrimSpace(opt)
		switch opt {
		case "omitempty":
			ft.omitEmpty = true
		case "hex":
			ft.hex = true
		case "bcd":
			ft.bcd = true
		}
	}
	return ft
}

// Marshal serializes a Go struct or value into TLV bytes using BER format.
func Marshal(v any, opts ...Option) ([]byte, error) {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}

	records, err := marshalValue(reflect.ValueOf(v), cfg, 0)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	enc := NewEncoder(&buf, opts...)
	if err := enc.EncodeAll(records...); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalValue(val reflect.Value, cfg *options, depth int) ([]*Record, error) {
	if depth > cfg.maxDepth {
		return nil, ErrMaxDepthExceeded
	}

	for val.IsValid() && (val.Kind() == reflect.Pointer || val.Kind() == reflect.Interface) {
		if val.IsNil() {
			return nil, nil
		}
		val = val.Elem()
	}

	if !val.IsValid() {
		return nil, nil
	}

	if val.Kind() != reflect.Struct {
		return nil, fmt.Errorf("%w: top-level value must be a struct, got %v", ErrUnsupportedType, val.Kind())
	}

	var records []*Record
	t := val.Type()

	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}

		ft := parseFieldTag(sf)
		if ft == nil || ft.ignored {
			continue
		}

		fv := val.Field(i)
		fieldRecords, err := marshalField(fv, ft, cfg, depth)
		if err != nil {
			return nil, fmt.Errorf("field %s: %w", sf.Name, err)
		}
		records = append(records, fieldRecords...)
	}

	return records, nil
}

func marshalField(fv reflect.Value, ft *fieldTag, cfg *options, depth int) ([]*Record, error) {
	// Dereference pointer if present
	for fv.IsValid() && (fv.Kind() == reflect.Pointer || fv.Kind() == reflect.Interface) {
		if fv.IsNil() {
			return nil, nil
		}
		fv = fv.Elem()
	}

	if !fv.IsValid() {
		return nil, nil
	}

	if ft.omitEmpty && isZero(fv) {
		return nil, nil
	}

	// Direct *Record or Record
	if fv.Type() == reflect.TypeOf(Record{}) {
		rec := fv.Interface().(Record)
		rec.Tag = ft.tag
		return []*Record{&rec}, nil
	}
	if fv.Type() == reflect.TypeOf(&Record{}) {
		rec := fv.Interface().(*Record)
		if rec == nil {
			return nil, nil
		}
		cloned := *rec
		cloned.Tag = ft.tag
		return []*Record{&cloned}, nil
	}

	// Check if slice of structs or slice of primitives for repeated tags
	if fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() != reflect.Uint8 {
		var sliceRecords []*Record
		for j := 0; j < fv.Len(); j++ {
			elem := fv.Index(j)
			recs, err := marshalSingleValue(elem, ft, cfg, depth)
			if err != nil {
				return nil, err
			}
			sliceRecords = append(sliceRecords, recs...)
		}
		return sliceRecords, nil
	}

	return marshalSingleValue(fv, ft, cfg, depth)
}

func marshalSingleValue(fv reflect.Value, ft *fieldTag, cfg *options, depth int) ([]*Record, error) {
	// Custom Marshaler
	if fv.CanInterface() {
		if m, ok := fv.Interface().(Marshaler); ok {
			b, err := m.MarshalTLV()
			if err != nil {
				return nil, err
			}
			return []*Record{NewRecord(ft.tag, b)}, nil
		}
		if bm, ok := fv.Interface().(encoding.BinaryMarshaler); ok {
			b, err := bm.MarshalBinary()
			if err != nil {
				return nil, err
			}
			return []*Record{NewRecord(ft.tag, b)}, nil
		}
	}

	// Struct is treated as a constructed record
	if fv.Kind() == reflect.Struct {
		children, err := marshalValue(fv, cfg, depth+1)
		if err != nil {
			return nil, err
		}
		return []*Record{NewConstructedRecord(ft.tag, children...)}, nil
	}

	valBytes, err := encodePrimitiveValue(fv, ft)
	if err != nil {
		return nil, err
	}

	return []*Record{NewRecord(ft.tag, valBytes)}, nil
}

func encodePrimitiveValue(fv reflect.Value, ft *fieldTag) ([]byte, error) {
	switch fv.Kind() {
	case reflect.String:
		s := fv.String()
		if ft.hex {
			clean := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
			if len(clean)%2 != 0 {
				clean = "0" + clean
			}
			return hex.DecodeString(clean)
		}
		if ft.bcd {
			return encodeBCD(s)
		}
		return []byte(s), nil

	case reflect.Slice:
		if fv.Type().Elem().Kind() == reflect.Uint8 {
			return fv.Bytes(), nil
		}
		return nil, fmt.Errorf("%w: unsupported slice type %v", ErrUnsupportedType, fv.Type())

	case reflect.Bool:
		if fv.Bool() {
			return []byte{0x01}, nil
		}
		return []byte{0x00}, nil

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		iVal := fv.Int()
		return encodeInt(iVal), nil

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		uVal := fv.Uint()
		return encodeUint(uVal), nil

	default:
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedType, fv.Kind())
	}
}

func encodeUint(v uint64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	res := make([]byte, 8-i)
	copy(res, buf[i:])
	return res
}

func encodeInt(v int64) []byte {
	if v >= 0 {
		return encodeUint(uint64(v))
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	i := 0
	for i < 7 && buf[i] == 0xFF && (buf[i+1]&0x80) != 0 {
		i++
	}
	res := make([]byte, 8-i)
	copy(res, buf[i:])
	return res
}

func encodeBCD(s string) ([]byte, error) {
	digits := strings.ReplaceAll(s, " ", "")
	if len(digits)%2 != 0 {
		digits = "0" + digits
	}
	b := make([]byte, len(digits)/2)
	for i := 0; i < len(digits); i += 2 {
		d1 := digits[i] - '0'
		d2 := digits[i+1] - '0'
		if d1 > 9 || d2 > 9 {
			return nil, fmt.Errorf("%w: invalid character in BCD string: %s", ErrInvalidLength, s)
		}
		b[i/2] = (d1 << 4) | d2
	}
	return b, nil
}

func isZero(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint() == 0
	case reflect.String:
		return v.Len() == 0
	case reflect.Slice, reflect.Map:
		return v.Len() == 0
	case reflect.Pointer, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}

