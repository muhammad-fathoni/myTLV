# myTLV
TLV Library created in Go

A production-grade, high-performance, zero-dependency TLV (Type-Length-Value) parser and serializer library for Go.

[![Go Reference](https://pkg.go.dev/badge/github.com/muhammad-fathoni/myTLV.svg)](https://pkg.go.dev/github.com/muhammad-fathoni/myTLV)
[![Go Report Card](https://goreportcard.com/badge/github.com/muhammad-fathoni/myTLV)](https://goreportcard.com/report/github.com/muhammad-fathoni/myTLV)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

`myTLV` provides robust decoding and encoding for both **BER-TLV** (ISO/IEC 8825, EMV Book 3, Smartcards, GSM/SIM, HSMs) and **Fixed-Width Binary TLVs** (IoT, network protocols, fintech). It includes reflection-based struct marshaling/unmarshaling, zero-copy options, streaming I/O, and defenses against memory exhaustion and deep recursion.

---

## Features

- **Standard Compliance**:
  - Full support for **BER-TLV** (ISO/IEC 8825 & EMV Book 3), including single & multi-byte tags, short & long-form lengths, and automatic recognition of constructed TLVs.
  - Full support for **Fixed-Width Binary TLVs** with customizable tag size (1/2/4/8 bytes), length size (1/2/4/8 bytes), and byte order (`BigEndian` or `LittleEndian`).
- **High Performance & Zero-Copy**:
  - Minimal allocations on critical paths.
  - Zero-copy in-memory parsing option (`WithZeroCopy(true)`).
- **Struct Marshaling & Unmarshaling**:
  - Seamlessly map Go structs to/from TLVs using struct tags: `tlv:"0x9F02,omitempty,hex,bcd"`.
  - Nested structs automatically map to constructed TLVs.
  - Slices map to repeated tags.
  - Custom interface support (`tlv.Marshaler`, `tlv.Unmarshaler`, `encoding.BinaryMarshaler`, `encoding.BinaryUnmarshaler`).
- **Production-Grade Security**:
  - **Memory Exhaustion Guard**: Configurable `MaxValueLength` prevents denial-of-service from corrupted or adversarial length headers.
  - **Stack Overflow Guard**: Configurable `MaxDepth` prevents recursion depth exhaustion.
  - Comprehensive fuzz testing and bounds checking.
- **Developer Experience**:
  - Rich inspection and path traversal (`rec.Find(0x6F, 0xA5, 0x50)`).
  - Detailed `SyntaxError` with byte offset reporting.
  - Zero external dependencies — pure Go standard library.

---

## Installation

```bash
go get github.com/muhammad-fathoni/myTLV
```

---

## Quick Start

### 1. Decoding BER-TLV (EMV / Smartcard Example)

```go
package main

import (
	"encoding/hex"
	"fmt"

	"github.com/muhammad-fathoni/myTLV"
)

func main() {
	// EMV FCI response (FCI Template 6F)
	rawHex := "6F198407A0000000041010A50E5009566973612043617264870101"
	data, _ := hex.DecodeString(rawHex)

	// Decode single root TLV (or use mytlv.DecodeAll)
	record, err := mytlv.Decode(data)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Root Tag: %s\n", record.Tag) // 0x6F
	fmt.Printf("DF Name: %s\n", record.Get(0x84).ValueHex()) // A0000000041010

	// Path traversal through nested constructed records
	appLabel := record.Find(0xA5, 0x50)
	fmt.Printf("App Label: %s\n", appLabel.ValueString()) // Visa Card
}
```

### 2. Struct Marshaling & Unmarshaling

Annotate struct fields with `tlv:"<tag>[,options]"` tags:

```go
package main

import (
	"fmt"

	"github.com/muhammad-fathoni/myTLV"
)

type PaymentFCI struct {
	DFName      string `tlv:"0x84,hex"`
	Proprietary struct {
		AppLabel string `tlv:"0x50"`
		Priority uint8  `tlv:"0x87"`
	} `tlv:"0xA5"`
}

func main() {
	card := PaymentFCI{
		DFName: "A0000000041010",
	}
	card.Proprietary.AppLabel = "Visa Card"
	card.Proprietary.Priority = 1

	// Marshal struct to BER-TLV bytes
	tlvBytes, err := mytlv.Marshal(card)
	if err != nil {
		panic(err)
	}

	// Unmarshal BER-TLV bytes back into a struct
	var decoded PaymentFCI
	if err := mytlv.Unmarshal(tlvBytes, &decoded); err != nil {
		panic(err)
	}

	fmt.Printf("Decoded Label: %s\n", decoded.Proprietary.AppLabel)
}
```

#### Supported Tag Options:
- `omitempty`: Omit the field if it contains its zero value.
- `hex`: Encode string to/from raw bytes via hexadecimal (e.g. AID `A0000000041010`).
- `bcd`: Encode numeric string to/from Binary Coded Decimal (e.g. Card PAN `4111222233334444`).
- `-`: Ignore this struct field.

---

### 3. Fixed-Width Binary TLV

For network protocols or IoT formats using fixed tag and length fields:

```go
package main

import (
	"encoding/binary"
	"fmt"

	"github.com/muhammad-fathoni/myTLV"
)

func main() {
	// Configure fixed format: 2-byte tag, 2-byte length, Little-Endian
	format, err := mytlv.NewFixedFormat(mytlv.FixedFormatConfig{
		TagSize:    2,
		LengthSize: 2,
		ByteOrder:  binary.LittleEndian,
	})
	if err != nil {
		panic(err)
	}

	rec := mytlv.NewRecord(0x1000, []byte("Payload data"))

	// Encode with fixed format
	encoded, err := mytlv.EncodeWithOptions([]mytlv.Option{mytlv.WithFormat(format)}, rec)
	if err != nil {
		panic(err)
	}

	// Decode with fixed format
	decoded, err := mytlv.Decode(encoded, mytlv.WithFormat(format))
	if err != nil {
		panic(err)
	}

	fmt.Printf("Tag: %s, Value: %s\n", decoded.Tag, decoded.ValueString())
}
```

---

### 4. Streaming Decoding (`io.Reader`)

Process large streams without loading entire payloads into memory:

```go
decoder := mytlv.NewDecoder(networkConn)

for {
    record, err := decoder.Next()
    if err == io.EOF {
        break
    }
    if err != nil {
        log.Fatalf("Parse error: %v", err)
    }
    handleRecord(record)
}
```

Or using the functional stream processor:

```go
err := mytlv.DecodeStream(reader, func(rec *mytlv.Record) error {
    fmt.Printf("Received record: %s\n", rec.Tag)
    return nil
})
```

---

## Security & Resilience

- **Max Nesting Depth**: Set `WithMaxDepth(depth)` (default: 32) to prevent call-stack exhaustion attacks.
- **Max Value Length**: Set `WithMaxValueLength(limit)` (default: 16 MB) to prevent out-of-memory errors from crafted length headers.
- **Offset-Accurate Errors**: `*mytlv.SyntaxError` provides exact byte offsets where parsing fails.

---

## Benchmarks

Benchmarked on Apple Silicon (M-series, Darwin/arm64):

```
BenchmarkDecodeBER-8           2,646,936   444.7 ns/op   565 B/op   15 allocs/op
BenchmarkDecodeBERZeroCopy-8   3,518,316   346.9 ns/op   496 B/op   10 allocs/op
BenchmarkDecodeFixed-8        11,678,859   100.1 ns/op   136 B/op    3 allocs/op
BenchmarkEncode-8              3,377,767   354.7 ns/op   344 B/op    9 allocs/op
BenchmarkMarshal-8               576,770  2028.0 ns/op  1112 B/op   47 allocs/op
BenchmarkUnmarshal-8           1,348,477   889.0 ns/op   752 B/op   24 allocs/op
```

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
