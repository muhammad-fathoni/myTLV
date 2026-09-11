package mytlv

import (
	"encoding"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
)

// Unmarshal decodes TLV data into a Go struct pointer.
func Unmarshal(data []byte, v any, opts ...Option) error {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}

	records, err := DecodeAll(data, opts...)
	if err != nil {
		return err
	}

	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("%w: target must be a non-nil pointer to a struct", ErrUnsupportedType)
	}

	val := rv.Elem()
	if val.Kind() != reflect.Struct {
		return fmt.Errorf("%w: target must be a pointer to a struct, got pointer to %v", ErrUnsupportedType, val.Kind())
	}

	return unmarshalStruct(records, val, cfg, 0)
}

func unmarshalStruct(records []*Record, structVal reflect.Value, cfg *options, depth int) error {
	if depth > cfg.maxDepth {
		return ErrMaxDepthExceeded
	}

	st := structVal.Type()
	for i := 0; i < st.NumField(); i++ {
		sf := st.Field(i)
		if !sf.IsExported() {
			continue
		}

		ft := parseFieldTag(sf)
		if ft == nil || ft.ignored {
			continue
		}

		fv := structVal.Field(i)
		if err := unmarshalField(records, fv, ft, cfg, depth); err != nil {
			return fmt.Errorf("field %s: %w", sf.Name, err)
		}
	}

	return nil
}

func unmarshalField(records []*Record, fv reflect.Value, ft *fieldTag, cfg *options, depth int) error {
	// If the field is a slice of non-uint8 (repeated tags)
	if fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() != reflect.Uint8 {
		var matching []*Record
		for _, rec := range records {
			if rec.Tag == ft.tag {
				matching = append(matching, rec)
			}
		}
		if len(matching) == 0 {
			return nil
		}

		sliceVal := reflect.MakeSlice(fv.Type(), len(matching), len(matching))
		for idx, rec := range matching {
			elem := sliceVal.Index(idx)
			if err := unmarshalSingleValue(rec, elem, ft, cfg, depth); err != nil {
				return err
			}
		}
		fv.Set(sliceVal)
		return nil
	}

	// Single record match
	var rec *Record
	for _, r := range records {
		if r.Tag == ft.tag {
			rec = r
			break
		}
	}
	if rec == nil {
		// Tag not present in payload
		return nil
	}

	return unmarshalSingleValue(rec, fv, ft, cfg, depth)
}

func unmarshalSingleValue(rec *Record, fv reflect.Value, ft *fieldTag, cfg *options, depth int) error {
	// Allocate pointer if field is a pointer
	if fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			fv.Set(reflect.New(fv.Type().Elem()))
		}
		fv = fv.Elem()
	}

	// Custom Unmarshaler
	if fv.CanAddr() {
		if u, ok := fv.Addr().Interface().(Unmarshaler); ok {
			return u.UnmarshalTLV(rec.Value)
		}
		if bu, ok := fv.Addr().Interface().(encoding.BinaryUnmarshaler); ok {
			return bu.UnmarshalBinary(rec.Value)
		}
	}

	// Direct *Record or Record assignment
	if fv.Type() == reflect.TypeOf(Record{}) {
		fv.Set(reflect.ValueOf(*rec))
		return nil
	}
	if fv.Type() == reflect.TypeOf(&Record{}) {
		fv.Set(reflect.ValueOf(rec))
		return nil
	}

	// Nested struct unmarshaling
	if fv.Kind() == reflect.Struct {
		var childRecords []*Record
		if len(rec.Children) > 0 {
			childRecords = rec.Children
		} else if len(rec.Value) > 0 {
			var err error
			childRecords, err = decodeSlice(rec.Value, cfg, depth+1, 0)
			if err != nil {
				return err
			}
		}
		return unmarshalStruct(childRecords, fv, cfg, depth+1)
	}

	return decodePrimitiveValue(rec.Value, fv, ft)
}

func decodePrimitiveValue(val []byte, fv reflect.Value, ft *fieldTag) error {
	switch fv.Kind() {
	case reflect.String:
		if ft.hex {
			fv.SetString(strings.ToUpper(hex.EncodeToString(val)))
			return nil
		}
		if ft.bcd {
			s, err := decodeBCD(val)
			if err != nil {
				return err
			}
			fv.SetString(s)
			return nil
		}
		fv.SetString(string(val))
		return nil

	case reflect.Slice:
		if fv.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, len(val))
			copy(b, val)
			fv.SetBytes(b)
			return nil
		}
		return fmt.Errorf("%w: cannot decode bytes to %v", ErrUnsupportedType, fv.Type())

	case reflect.Bool:
		rec := &Record{Value: val}
		fv.SetBool(rec.ValueBool())
		return nil

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		rec := &Record{Value: val}
		iVal, err := rec.ValueInt()
		if err != nil {
			return err
		}
		fv.SetInt(iVal)
		return nil

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		rec := &Record{Value: val}
		uVal, err := rec.ValueUint()
		if err != nil {
			return err
		}
		fv.SetUint(uVal)
		return nil

	default:
		return fmt.Errorf("%w: %v", ErrUnsupportedType, fv.Kind())
	}
}

func decodeBCD(val []byte) (string, error) {
	var sb strings.Builder
	for _, b := range val {
		d1 := (b >> 4) & 0x0F
		d2 := b & 0x0F
		if d1 > 9 || d2 > 9 {
			return "", fmt.Errorf("%w: invalid BCD nibble in byte 0x%02X", ErrInvalidLength, b)
		}
		sb.WriteByte('0' + d1)
		sb.WriteByte('0' + d2)
	}
	return sb.String(), nil
}

