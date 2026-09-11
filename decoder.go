package mytlv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Decoder reads and decodes TLV records from an input stream.
type Decoder struct {
	r      io.Reader
	opts   *options
	offset int64
}

// NewDecoder creates a new Decoder reading from r with optional configuration.
func NewDecoder(r io.Reader, opts ...Option) *Decoder {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}
	return &Decoder{
		r:    r,
		opts: cfg,
	}
}

// Next decodes and returns the next top-level TLV record from the stream.
// Returns io.EOF when the input stream has ended cleanly.
func (d *Decoder) Next() (*Record, error) {
	tag, length, isConstructed, hdrBytes, err := d.opts.format.ReadHeader(d.r)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, &SyntaxError{
			Offset: d.offset,
			Err:    err,
			Msg:    "failed to read header",
		}
	}

	if length > d.opts.maxValueLength {
		return nil, &SyntaxError{
			Offset: d.offset,
			Err:    ErrValueTooLarge,
			Msg:    fmt.Sprintf("record length %d exceeds maximum allowed %d", length, d.opts.maxValueLength),
		}
	}

	val := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(d.r, val); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, &SyntaxError{
					Offset: d.offset + int64(hdrBytes),
					Err:    ErrUnexpectedEOF,
					Msg:    "unexpected EOF while reading record value",
				}
			}
			return nil, err
		}
	}

	record := &Record{
		Tag:    tag,
		Length: length,
		Value:  val,
		format: d.opts.format,
	}

	if isConstructed && d.opts.parseConstructed {
		children, err := decodeSlice(val, d.opts, 1, d.offset+int64(hdrBytes))
		if err != nil {
			return nil, err
		}
		record.Children = children
	}

	d.offset += int64(hdrBytes + length)
	return record, nil
}

// Decode reads the next TLV record from the stream.
func (d *Decoder) Decode() (*Record, error) {
	return d.Next()
}

// DecodeAll decodes all remaining TLV records from the stream until EOF.
func (d *Decoder) DecodeAll() ([]*Record, error) {
	var records []*Record
	for {
		rec, err := d.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		records = append(records, rec)
	}
	return records, nil
}

// Decode parses a single TLV record from the provided byte slice.
// If allowTrailingBytes is false (default), returns an error if trailing data exists.
func Decode(data []byte, opts ...Option) (*Record, error) {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}

	tag, length, isConstructed, hdrBytes, err := cfg.format.ParseHeader(data)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, ErrUnexpectedEOF
		}
		return nil, &SyntaxError{Offset: 0, Err: err, Msg: "failed to parse header"}
	}

	if length > cfg.maxValueLength {
		return nil, &SyntaxError{
			Offset: 0,
			Err:    ErrValueTooLarge,
			Msg:    fmt.Sprintf("length %d exceeds maximum %d", length, cfg.maxValueLength),
		}
	}

	valStart := hdrBytes
	valEnd := valStart + length
	if valEnd > len(data) {
		return nil, &SyntaxError{
			Offset: int64(valStart),
			Err:    ErrUnexpectedEOF,
			Msg:    "unexpected EOF reading value",
		}
	}

	if !cfg.allowTrailingBytes && valEnd < len(data) {
		return nil, &SyntaxError{
			Offset: int64(valEnd),
			Msg:    fmt.Sprintf("unexpected trailing %d bytes", len(data)-valEnd),
		}
	}

	var val []byte
	if cfg.zeroCopy {
		val = data[valStart:valEnd]
	} else {
		val = make([]byte, length)
		copy(val, data[valStart:valEnd])
	}

	rec := &Record{
		Tag:    tag,
		Length: length,
		Value:  val,
		format: cfg.format,
	}

	if isConstructed && cfg.parseConstructed {
		children, err := decodeSlice(data[valStart:valEnd], cfg, 1, int64(valStart))
		if err != nil {
			return nil, err
		}
		rec.Children = children
	}

	return rec, nil
}

// DecodeAll parses all top-level TLV records from the provided byte slice.
func DecodeAll(data []byte, opts ...Option) ([]*Record, error) {
	cfg := defaultOptions()
	for _, opt := range opts {
		opt(cfg)
	}
	return decodeSlice(data, cfg, 0, 0)
}

func decodeSlice(data []byte, cfg *options, depth int, baseOffset int64) ([]*Record, error) {
	if depth > cfg.maxDepth {
		return nil, &SyntaxError{
			Offset: baseOffset,
			Err:    ErrMaxDepthExceeded,
			Msg:    fmt.Sprintf("nesting depth %d exceeds maximum %d", depth, cfg.maxDepth),
		}
	}

	var records []*Record
	offset := 0

	for offset < len(data) {
		tag, length, isConstructed, hdrBytes, err := cfg.format.ParseHeader(data[offset:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &SyntaxError{
				Offset: baseOffset + int64(offset),
				Err:    err,
				Msg:    "failed to parse header",
			}
		}

		if length > cfg.maxValueLength {
			return nil, &SyntaxError{
				Offset: baseOffset + int64(offset),
				Err:    ErrValueTooLarge,
				Msg:    fmt.Sprintf("length %d exceeds maximum %d", length, cfg.maxValueLength),
			}
		}

		valStart := offset + hdrBytes
		valEnd := valStart + length
		if valEnd > len(data) {
			return nil, &SyntaxError{
				Offset: baseOffset + int64(valStart),
				Err:    ErrUnexpectedEOF,
				Msg:    "unexpected EOF reading value",
			}
		}

		var val []byte
		if cfg.zeroCopy {
			val = data[valStart:valEnd]
		} else {
			val = make([]byte, length)
			copy(val, data[valStart:valEnd])
		}

		rec := &Record{
			Tag:    tag,
			Length: length,
			Value:  val,
			format: cfg.format,
		}

		if isConstructed && cfg.parseConstructed {
			children, err := decodeSlice(data[valStart:valEnd], cfg, depth+1, baseOffset+int64(valStart))
			if err != nil {
				return nil, err
			}
			rec.Children = children
		}

		records = append(records, rec)
		offset = valEnd
	}

	return records, nil
}

// DecodeStream decodes records by streaming from an io.Reader, invoking a callback for each record.
func DecodeStream(r io.Reader, fn func(*Record) error, opts ...Option) error {
	d := NewDecoder(r, opts...)
	for {
		rec, err := d.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
}

// NewReaderBuffer returns a Decoder reading from in-memory byte slice.
func NewBytesDecoder(b []byte, opts ...Option) *Decoder {
	return NewDecoder(bytes.NewReader(b), opts...)
}
