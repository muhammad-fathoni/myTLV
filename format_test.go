package mytlv_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/muhammad-fathoni/myTLV"
)

func TestBERFormat(t *testing.T) {
	fmt := mytlv.BER

	t.Run("Single byte tag short length", func(t *testing.T) {
		data := []byte{0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10}
		tag, length, isConstructed, n, err := fmt.ParseHeader(data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tag != 0x4F || length != 7 || isConstructed || n != 2 {
			t.Fatalf("got tag=0x%X len=%d constructed=%v n=%d", tag, length, isConstructed, n)
		}

		// Test streaming ReadHeader
		rTag, rLen, rConst, rN, rErr := fmt.ReadHeader(bytes.NewReader(data))
		if rErr != nil || rTag != tag || rLen != length || rConst != isConstructed || rN != n {
			t.Fatalf("ReadHeader mismatch: %v, %v, %v, %v, %v", rTag, rLen, rConst, rN, rErr)
		}
	})

	t.Run("Multi-byte tag", func(t *testing.T) {
		data := []byte{0x9F, 0x02, 0x06}
		tag, length, isConstructed, n, err := fmt.ParseHeader(data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tag != 0x9F02 || length != 6 || isConstructed || n != 3 {
			t.Fatalf("got tag=0x%X len=%d constructed=%v n=%d", tag, length, isConstructed, n)
		}
	})

	t.Run("Constructed tag with long-form length", func(t *testing.T) {
		// Tag 0xE1 (constructed: bit 6 is 1, single byte tag)
		// Length 256: 0x82 0x01 0x00
		data := []byte{0xE1, 0x82, 0x01, 0x00}
		tag, length, isConstructed, n, err := fmt.ParseHeader(data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tag != 0xE1 || length != 256 || !isConstructed || n != 4 {
			t.Fatalf("got tag=0x%X len=%d constructed=%v n=%d", tag, length, isConstructed, n)
		}

		// Append header
		hdr := fmt.AppendHeader(nil, tag, length, isConstructed)
		if !bytes.Equal(hdr, data) {
			t.Fatalf("AppendHeader = %X, want %X", hdr, data)
		}
	})

	t.Run("Indefinite length error", func(t *testing.T) {
		data := []byte{0x6F, 0x80}
		_, _, _, _, err := fmt.ParseHeader(data)
		if !errors.Is(err, mytlv.ErrInvalidLength) {
			t.Fatalf("expected ErrInvalidLength, got %v", err)
		}

		_, _, _, _, rErr := fmt.ReadHeader(bytes.NewReader(data))
		if !errors.Is(rErr, mytlv.ErrInvalidLength) {
			t.Fatalf("expected ErrInvalidLength in ReadHeader, got %v", rErr)
		}
	})

	t.Run("Empty data EOF", func(t *testing.T) {
		_, _, _, _, err := fmt.ParseHeader(nil)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}

		_, _, _, _, rErr := fmt.ReadHeader(bytes.NewReader(nil))
		if !errors.Is(rErr, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", rErr)
		}
	})

	t.Run("Truncated tag or length", func(t *testing.T) {
		// Incomplete multi-byte tag
		_, _, _, _, err := fmt.ParseHeader([]byte{0x9F})
		if !errors.Is(err, mytlv.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
		}
		// Incomplete long form length
		_, _, _, _, err2 := fmt.ParseHeader([]byte{0x4F, 0x82, 0x01})
		if !errors.Is(err2, mytlv.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err2)
		}
	})

	t.Run("WriteHeader negative length", func(t *testing.T) {
		var buf bytes.Buffer
		_, err := fmt.WriteHeader(&buf, 0x01, -1, false)
		if !errors.Is(err, mytlv.ErrInvalidLength) {
			t.Fatalf("expected ErrInvalidLength, got %v", err)
		}
	})
}

func TestFixedFormat(t *testing.T) {
	t.Run("Validation of sizes", func(t *testing.T) {
		_, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{TagSize: 3, LengthSize: 2})
		if !errors.Is(err, mytlv.ErrInvalidTag) {
			t.Fatalf("expected ErrInvalidTag for TagSize 3, got %v", err)
		}

		_, err = mytlv.NewFixedFormat(mytlv.FixedFormatConfig{TagSize: 2, LengthSize: 5})
		if !errors.Is(err, mytlv.ErrInvalidLength) {
			t.Fatalf("expected ErrInvalidLength for LengthSize 5, got %v", err)
		}
	})

	t.Run("Roundtrip 2-byte tag, 2-byte length, BigEndian", func(t *testing.T) {
		f, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
			TagSize:    2,
			LengthSize: 2,
			ByteOrder:  binary.BigEndian,
			IsConstructedTag: func(tag mytlv.Tag) bool {
				return tag == 0x1000
			},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		data := []byte{0x10, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
		tag, length, isConstructed, n, err := f.ParseHeader(data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tag != 0x1000 || length != 4 || !isConstructed || n != 4 {
			t.Fatalf("got tag=0x%X len=%d constructed=%v n=%d", tag, length, isConstructed, n)
		}

		hdr := f.AppendHeader(nil, tag, length, isConstructed)
		if !bytes.Equal(hdr, data[:4]) {
			t.Fatalf("AppendHeader = %X, want %X", hdr, data[:4])
		}
	})

	t.Run("LittleEndian fixed format", func(t *testing.T) {
		f, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
			TagSize:    4,
			LengthSize: 4,
			ByteOrder:  binary.LittleEndian,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var buf bytes.Buffer
		n, err := f.WriteHeader(&buf, 0x01020304, 8, false)
		if err != nil || n != 8 {
			t.Fatalf("WriteHeader error: %v, n=%d", err, n)
		}

		expectedHdr := []byte{0x04, 0x03, 0x02, 0x01, 0x08, 0x00, 0x00, 0x00}
		if !bytes.Equal(buf.Bytes(), expectedHdr) {
			t.Fatalf("got %X, want %X", buf.Bytes(), expectedHdr)
		}

		tag, length, _, parsedN, err := f.ParseHeader(buf.Bytes())
		if err != nil || tag != 0x01020304 || length != 8 || parsedN != 8 {
			t.Fatalf("ParseHeader got tag=0x%X len=%d n=%d err=%v", tag, length, parsedN, err)
		}
	})
}

