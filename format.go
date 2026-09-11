package mytlv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Format defines how TLV headers (Tag and Length) are decoded and encoded.
type Format interface {
	// ReadHeader reads tag, length, and constructed flag from an io.Reader.
	// Returns the number of header bytes consumed and any error.
	ReadHeader(r io.Reader) (tag Tag, length int, isConstructed bool, n int, err error)

	// WriteHeader writes tag and length header to an io.Writer.
	// Returns the number of header bytes written and any error.
	WriteHeader(w io.Writer, tag Tag, length int, isConstructed bool) (n int, err error)

	// ParseHeader parses tag, length, and constructed flag from an in-memory byte slice.
	// Returns the number of header bytes consumed and any error.
	ParseHeader(data []byte) (tag Tag, length int, isConstructed bool, n int, err error)

	// AppendHeader encodes the tag and length header, appending it to dst.
	AppendHeader(dst []byte, tag Tag, length int, isConstructed bool) []byte
}

// -------------------------------------------------------------------------
// BER-TLV Format (ISO/IEC 8825, EMV Book 3)
// -------------------------------------------------------------------------

type berFormat struct{}

// BER returns the standard ASN.1 / BER-TLV format implementation.
var BER Format = &berFormat{}

func (f *berFormat) ParseHeader(data []byte) (Tag, int, bool, int, error) {
	if len(data) == 0 {
		return 0, 0, false, 0, io.EOF
	}

	read := 0
	b0 := data[read]
	read++

	isConstructed := (b0 & 0x20) != 0
	var tagVal uint64 = uint64(b0)

	// Multi-byte tag handling
	if (b0 & 0x1F) == 0x1F {
		tagBytesCount := 1
		for {
			if read >= len(data) {
				return 0, 0, false, read, ErrUnexpectedEOF
			}
			b := data[read]
			read++
			tagBytesCount++

			if tagBytesCount > 8 {
				return 0, 0, false, read, fmt.Errorf("%w: tag exceeds 8 bytes", ErrInvalidTag)
			}

			tagVal = (tagVal << 8) | uint64(b)
			if (b & 0x80) == 0 {
				// Last byte of tag
				break
			}
		}
	}

	// Length decoding
	if read >= len(data) {
		return 0, 0, false, read, ErrUnexpectedEOF
	}

	l0 := data[read]
	read++

	var length int
	if (l0 & 0x80) == 0 {
		// Short form: 0..127
		length = int(l0)
	} else {
		// Long form
		numBytes := int(l0 & 0x7F)
		if numBytes == 0 {
			// Indefinite length is unsupported in definite-length TLV
			return 0, 0, false, read, fmt.Errorf("%w: indefinite length unsupported", ErrInvalidLength)
		}
		if numBytes > 4 {
			return 0, 0, false, read, fmt.Errorf("%w: length header exceeds 4 bytes", ErrInvalidLength)
		}
		if read+numBytes > len(data) {
			return 0, 0, false, read, ErrUnexpectedEOF
		}

		var lVal uint64
		for i := 0; i < numBytes; i++ {
			lVal = (lVal << 8) | uint64(data[read])
			read++
		}
		if lVal > 0x7FFFFFFF {
			return 0, 0, false, read, fmt.Errorf("%w: length %d exceeds max int32", ErrInvalidLength, lVal)
		}
		length = int(lVal)
	}

	return Tag(tagVal), length, isConstructed, read, nil
}

func (f *berFormat) ReadHeader(r io.Reader) (Tag, int, bool, int, error) {
	var buf [1]byte
	n, err := r.Read(buf[:])
	if err != nil {
		return 0, 0, false, n, err
	}
	if n == 0 {
		return 0, 0, false, 0, io.EOF
	}

	b0 := buf[0]
	read := 1
	isConstructed := (b0 & 0x20) != 0
	var tagVal uint64 = uint64(b0)

	if (b0 & 0x1F) == 0x1F {
		tagBytesCount := 1
		for {
			rn, err := r.Read(buf[:])
			if err != nil {
				if errors.Is(err, io.EOF) {
					return 0, 0, false, read, ErrUnexpectedEOF
				}
				return 0, 0, false, read, err
			}
			if rn == 0 {
				return 0, 0, false, read, ErrUnexpectedEOF
			}
			read++
			tagBytesCount++

			if tagBytesCount > 8 {
				return 0, 0, false, read, fmt.Errorf("%w: tag exceeds 8 bytes", ErrInvalidTag)
			}

			b := buf[0]
			tagVal = (tagVal << 8) | uint64(b)
			if (b & 0x80) == 0 {
				break
			}
		}
	}

	// Read length byte 0
	rn, err := r.Read(buf[:])
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, 0, false, read, ErrUnexpectedEOF
		}
		return 0, 0, false, read, err
	}
	if rn == 0 {
		return 0, 0, false, read, ErrUnexpectedEOF
	}
	read++

	l0 := buf[0]
	var length int
	if (l0 & 0x80) == 0 {
		length = int(l0)
	} else {
		numBytes := int(l0 & 0x7F)
		if numBytes == 0 {
			return 0, 0, false, read, fmt.Errorf("%w: indefinite length unsupported", ErrInvalidLength)
		}
		if numBytes > 4 {
			return 0, 0, false, read, fmt.Errorf("%w: length header exceeds 4 bytes", ErrInvalidLength)
		}

		lenBuf := make([]byte, numBytes)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, 0, false, read, ErrUnexpectedEOF
			}
			return 0, 0, false, read, err
		}
		read += numBytes

		var lVal uint64
		for _, b := range lenBuf {
			lVal = (lVal << 8) | uint64(b)
		}
		if lVal > 0x7FFFFFFF {
			return 0, 0, false, read, fmt.Errorf("%w: length %d exceeds max int32", ErrInvalidLength, lVal)
		}
		length = int(lVal)
	}

	return Tag(tagVal), length, isConstructed, read, nil
}

func (f *berFormat) AppendHeader(dst []byte, tag Tag, length int, isConstructed bool) []byte {
	tagBytes := tag.Bytes()
	// Ensure constructed bit in tag first byte matches isConstructed if explicitly constructed
	if len(tagBytes) > 0 {
		if isConstructed {
			tagBytes[0] |= 0x20
		}
		dst = append(dst, tagBytes...)
	}

	if length < 0 {
		// Panic or clamp? In AppendHeader, length must be non-negative
		length = 0
	}

	if length <= 0x7F {
		return append(dst, byte(length))
	} else if length <= 0xFF {
		return append(dst, 0x81, byte(length))
	} else if length <= 0xFFFF {
		return append(dst, 0x82, byte(length>>8), byte(length))
	} else if length <= 0xFFFFFF {
		return append(dst, 0x83, byte(length>>16), byte(length>>8), byte(length))
	}
	return append(dst, 0x84, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
}

func (f *berFormat) WriteHeader(w io.Writer, tag Tag, length int, isConstructed bool) (int, error) {
	if length < 0 {
		return 0, fmt.Errorf("%w: negative length %d", ErrInvalidLength, length)
	}
	var buf [16]byte
	hdr := f.AppendHeader(buf[:0], tag, length, isConstructed)
	return w.Write(hdr)
}

// -------------------------------------------------------------------------
// Fixed-width Binary TLV Format
// -------------------------------------------------------------------------

// FixedFormatConfig defines options for fixed-width TLV parsing/encoding.
type FixedFormatConfig struct {
	TagSize          int                  // 1, 2, 4, or 8 bytes
	LengthSize       int                  // 1, 2, 4, or 8 bytes
	ByteOrder        binary.ByteOrder     // binary.BigEndian (default) or binary.LittleEndian
	IsConstructedTag func(tag Tag) bool  // Optional callback to identify constructed tags
}

type fixedFormat struct {
	cfg FixedFormatConfig
}

// NewFixedFormat creates a Format for fixed-width tag and length headers.
func NewFixedFormat(cfg FixedFormatConfig) (Format, error) {
	if cfg.TagSize != 1 && cfg.TagSize != 2 && cfg.TagSize != 4 && cfg.TagSize != 8 {
		return nil, fmt.Errorf("%w: invalid TagSize %d (must be 1, 2, 4, or 8)", ErrInvalidTag, cfg.TagSize)
	}
	if cfg.LengthSize != 1 && cfg.LengthSize != 2 && cfg.LengthSize != 4 && cfg.LengthSize != 8 {
		return nil, fmt.Errorf("%w: invalid LengthSize %d (must be 1, 2, 4, or 8)", ErrInvalidLength, cfg.LengthSize)
	}
	if cfg.ByteOrder == nil {
		cfg.ByteOrder = binary.BigEndian
	}
	return &fixedFormat{cfg: cfg}, nil
}

func (f *fixedFormat) ParseHeader(data []byte) (Tag, int, bool, int, error) {
	totalHdr := f.cfg.TagSize + f.cfg.LengthSize
	if len(data) < totalHdr {
		if len(data) == 0 {
			return 0, 0, false, 0, io.EOF
		}
		return 0, 0, false, 0, ErrUnexpectedEOF
	}

	var tagVal uint64
	switch f.cfg.TagSize {
	case 1:
		tagVal = uint64(data[0])
	case 2:
		tagVal = uint64(f.cfg.ByteOrder.Uint16(data[0:2]))
	case 4:
		tagVal = uint64(f.cfg.ByteOrder.Uint32(data[0:4]))
	case 8:
		tagVal = f.cfg.ByteOrder.Uint64(data[0:8])
	}

	lenData := data[f.cfg.TagSize : f.cfg.TagSize+f.cfg.LengthSize]
	var lenVal uint64
	switch f.cfg.LengthSize {
	case 1:
		lenVal = uint64(lenData[0])
	case 2:
		lenVal = uint64(f.cfg.ByteOrder.Uint16(lenData))
	case 4:
		lenVal = uint64(f.cfg.ByteOrder.Uint32(lenData))
	case 8:
		lenVal = f.cfg.ByteOrder.Uint64(lenData)
	}

	if lenVal > 0x7FFFFFFF {
		return 0, 0, false, totalHdr, fmt.Errorf("%w: length %d exceeds max int", ErrInvalidLength, lenVal)
	}

	tag := Tag(tagVal)
	isConstructed := false
	if f.cfg.IsConstructedTag != nil {
		isConstructed = f.cfg.IsConstructedTag(tag)
	}

	return tag, int(lenVal), isConstructed, totalHdr, nil
}

func (f *fixedFormat) ReadHeader(r io.Reader) (Tag, int, bool, int, error) {
	totalHdr := f.cfg.TagSize + f.cfg.LengthSize
	buf := make([]byte, totalHdr)
	n, err := io.ReadFull(r, buf)
	if err != nil {
		if errors.Is(err, io.EOF) && n == 0 {
			return 0, 0, false, 0, io.EOF
		}
		return 0, 0, false, n, ErrUnexpectedEOF
	}
	return f.ParseHeader(buf)
}

func (f *fixedFormat) AppendHeader(dst []byte, tag Tag, length int, isConstructed bool) []byte {
	var tagBuf [8]byte
	switch f.cfg.TagSize {
	case 1:
		tagBuf[0] = byte(tag)
	case 2:
		f.cfg.ByteOrder.PutUint16(tagBuf[:2], uint16(tag))
	case 4:
		f.cfg.ByteOrder.PutUint32(tagBuf[:4], uint32(tag))
	case 8:
		f.cfg.ByteOrder.PutUint64(tagBuf[:8], uint64(tag))
	}
	dst = append(dst, tagBuf[:f.cfg.TagSize]...)

	var lenBuf [8]byte
	switch f.cfg.LengthSize {
	case 1:
		lenBuf[0] = byte(length)
	case 2:
		f.cfg.ByteOrder.PutUint16(lenBuf[:2], uint16(length))
	case 4:
		f.cfg.ByteOrder.PutUint32(lenBuf[:4], uint32(length))
	case 8:
		f.cfg.ByteOrder.PutUint64(lenBuf[:8], uint64(length))
	}
	return append(dst, lenBuf[:f.cfg.LengthSize]...)
}

func (f *fixedFormat) WriteHeader(w io.Writer, tag Tag, length int, isConstructed bool) (int, error) {
	if length < 0 {
		return 0, fmt.Errorf("%w: negative length %d", ErrInvalidLength, length)
	}
	var buf [16]byte
	hdr := f.AppendHeader(buf[:0], tag, length, isConstructed)
	return w.Write(hdr)
}

