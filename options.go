package mytlv

const (
	// DefaultMaxDepth is the default maximum nesting depth for constructed TLVs.
	DefaultMaxDepth = 32

	// DefaultMaxValueLength is the default maximum value length (16 MB).
	DefaultMaxValueLength = 16 * 1024 * 1024
)

// options holds configuration options for decoders, encoders, and marshaling.
type options struct {
	format             Format
	maxDepth           int
	maxValueLength     int
	zeroCopy           bool
	parseConstructed   bool
	allowTrailingBytes bool
}

func defaultOptions() *options {
	return &options{
		format:             BER,
		maxDepth:           DefaultMaxDepth,
		maxValueLength:     DefaultMaxValueLength,
		zeroCopy:           false,
		parseConstructed:   true,
		allowTrailingBytes: false,
	}
}

// Option applies a configuration setting.
type Option func(*options)

// WithFormat sets the TLV format (e.g. BER or a FixedFormat).
func WithFormat(f Format) Option {
	return func(o *options) {
		if f != nil {
			o.format = f
		}
	}
}

// WithMaxDepth sets the maximum recursion depth for constructed TLVs.
// This prevents stack overflow when parsing adversarial or malformed inputs.
func WithMaxDepth(depth int) Option {
	return func(o *options) {
		if depth > 0 {
			o.maxDepth = depth
		}
	}
}

// WithMaxValueLength sets the maximum allowed length for a single TLV value.
// This protects against denial-of-service / memory exhaustion attacks.
func WithMaxValueLength(limit int) Option {
	return func(o *options) {
		if limit > 0 {
			o.maxValueLength = limit
		}
	}
}

// WithZeroCopy enables zero-copy parsing where decoded record values reference the original byte slice.
// If enabled, caller must not modify the input byte slice while records are in use.
func WithZeroCopy(enabled bool) Option {
	return func(o *options) {
		o.zeroCopy = enabled
	}
}

// WithParseConstructed configures whether constructed TLVs should have their children parsed recursively.
// Defaults to true.
func WithParseConstructed(enabled bool) Option {
	return func(o *options) {
		o.parseConstructed = enabled
	}
}

// WithAllowTrailingBytes configures whether unparsed trailing bytes after complete TLVs are allowed.
func WithAllowTrailingBytes(enabled bool) Option {
	return func(o *options) {
		o.allowTrailingBytes = enabled
	}
}

