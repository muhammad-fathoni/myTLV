package mytlv

import (
	"bytes"
	"fmt"
	"io"
)

// Encoder writes TLV records to an output stream.
type Encoder struct {
	w    io.Writer
	opts *options
}

// NewEncoder creates a new Encoder writing to w.
func NewEncoder(w io.Writer, opts ...Option) *Encoder {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}
	return &Encoder{
		w:    w,
		opts: cfg,
	}
}

// Encode writes a single TLV record (and all its children if constructed) to the output stream.
func (e *Encoder) Encode(rec *Record) error {
	if rec == nil {
		return nil
	}
	return encodeRecord(e.w, rec, e.opts.format, 0, e.opts.maxDepth)
}

// EncodeAll writes multiple TLV records to the output stream.
func (e *Encoder) EncodeAll(records ...*Record) error {
	for _, rec := range records {
		if err := e.Encode(rec); err != nil {
			return err
		}
	}
	return nil
}

// Encode serializes one or more TLV records into a byte slice using the default format (BER).
func Encode(records ...*Record) ([]byte, error) {
	var buf bytes.Buffer
	enc := NewEncoder(&buf)
	if err := enc.EncodeAll(records...); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeWithOptions serializes one or more TLV records into a byte slice with custom options.
func EncodeWithOptions(opts []Option, records ...*Record) ([]byte, error) {
	var buf bytes.Buffer
	enc := NewEncoder(&buf, opts...)
	if err := enc.EncodeAll(records...); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeRecord(w io.Writer, rec *Record, f Format, depth int, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: cannot encode record at depth %d", ErrMaxDepthExceeded, depth)
	}

	format := f
	if rec.format != nil {
		format = rec.format
	}

	isConstructed := rec.IsConstructed()
	var val []byte

	if len(rec.Children) > 0 {
		var childBuf bytes.Buffer
		for _, child := range rec.Children {
			if err := encodeRecord(&childBuf, child, format, depth+1, maxDepth); err != nil {
				return err
			}
		}
		val = childBuf.Bytes()
	} else {
		val = rec.Value
	}

	if _, err := format.WriteHeader(w, rec.Tag, len(val), isConstructed); err != nil {
		return err
	}

	if len(val) > 0 {
		if _, err := w.Write(val); err != nil {
			return err
		}
	}

	return nil
}

