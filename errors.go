package mytlv

import (
	"errors"
	"fmt"
)

var (
	// ErrUnexpectedEOF is returned when data ends before a complete TLV record is read.
	ErrUnexpectedEOF = errors.New("mytlv: unexpected EOF")

	// ErrInvalidTag is returned when a tag header is malformed.
	ErrInvalidTag = errors.New("mytlv: invalid tag")

	// ErrInvalidLength is returned when a length header is malformed or invalid.
	ErrInvalidLength = errors.New("mytlv: invalid length")

	// ErrValueTooLarge is returned when a record length exceeds the configured MaxValueLength.
	ErrValueTooLarge = errors.New("mytlv: value length exceeds limit")

	// ErrMaxDepthExceeded is returned when nested TLV recursion exceeds the configured MaxDepth.
	ErrMaxDepthExceeded = errors.New("mytlv: max recursion depth exceeded")

	// ErrBufferTooSmall is returned when a destination buffer is too small.
	ErrBufferTooSmall = errors.New("mytlv: buffer too small")

	// ErrUnsupportedType is returned when marshaling/unmarshaling an unsupported Go type.
	ErrUnsupportedType = errors.New("mytlv: unsupported type")

	// ErrTagNotFound is returned when searching for a required tag that is not present.
	ErrTagNotFound = errors.New("mytlv: tag not found")
)

// SyntaxError records a syntax or parsing error and the byte offset where it occurred.
type SyntaxError struct {
	Offset int64
	Msg    string
	Err    error
}

func (e *SyntaxError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("mytlv: syntax error at offset %d: %s: %v", e.Offset, e.Msg, e.Err)
	}
	return fmt.Sprintf("mytlv: syntax error at offset %d: %s", e.Offset, e.Msg)
}

func (e *SyntaxError) Unwrap() error {
	return e.Err
}

