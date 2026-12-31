// Package dynqpack implements QPACK (RFC 9204) with the dynamic table, encoding
// the way Chromium does.
package dynqpack

import (
	"errors"
	"io"

	"github.com/quic-go/qpack"
	"golang.org/x/net/http2/hpack"
)

type field = qpack.HeaderField

type pair struct{ name, value string }

var (
	staticPairs = make(map[pair]uint64, len(staticTableEntries))
	staticNames = make(map[string]uint64, len(staticTableEntries))
)

func init() {
	for i, f := range staticTableEntries {
		if _, ok := staticNames[f.Name]; !ok {
			staticNames[f.Name] = uint64(i)
		}
		staticPairs[pair{f.Name, f.Value}] = uint64(i)
	}
}

func size(name, value string) uint64 { return uint64(len(name) + len(value) + 32) }

// table is the dynamic table. Entries have absolute indices from dropped to inserted.
type table struct {
	entries  []field
	dropped  uint64
	used     uint64
	capacity uint64
}

func (t *table) inserted() uint64 { return t.dropped + uint64(len(t.entries)) }

func (t *table) get(index uint64) (field, bool) {
	if index < t.dropped || index >= t.inserted() {
		return field{}, false
	}
	return t.entries[index-t.dropped], true
}

func (t *table) evict(limit uint64) {
	n := 0
	for t.used > limit {
		t.used -= size(t.entries[n].Name, t.entries[n].Value)
		n++
	}
	clear(t.entries[:n])
	t.entries = t.entries[n:]
	t.dropped += uint64(n)
}

func (t *table) setCapacity(capacity uint64) {
	t.capacity = capacity
	t.evict(capacity)
}

// insert reports false for entries larger than the table.
func (t *table) insert(name, value string) bool {
	n := size(name, value)
	if n > t.capacity {
		return false
	}
	t.evict(t.capacity - n)
	t.entries = append(t.entries, field{Name: name, Value: value})
	t.used += n
	return true
}

var errInteger = errors.New("integer overflow")

// appendInteger appends v with an n-bit prefix, below the flags in first.
func appendInteger(b []byte, first byte, n int, v uint64) []byte {
	limit := uint64(1)<<n - 1
	if v < limit {
		return append(b, first|byte(v))
	}
	b = append(b, first|byte(limit))
	for v -= limit; v >= 128; v >>= 7 {
		b = append(b, byte(v)|128)
	}
	return append(b, byte(v))
}

func readInteger(r io.ByteReader, first byte, n int) (uint64, error) {
	limit := uint64(1)<<n - 1
	v := uint64(first) & limit
	if v < limit {
		return v, nil
	}
	for shift := 0; shift < 62; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, unexpected(err)
		}
		v += uint64(b&127) << shift
		if b < 128 {
			return v, nil
		}
	}
	return 0, errInteger
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// appendString appends s with an n-bit length prefix, Huffman coded if shorter.
// The Huffman flag is the bit above the prefix.
func appendString(b []byte, first byte, n int, s string) []byte {
	if h := hpack.HuffmanEncodeLength(s); h < uint64(len(s)) {
		return hpack.AppendHuffmanString(appendInteger(b, first|1<<n, n, h), s)
	}
	return append(appendInteger(b, first, n, uint64(len(s))), s...)
}

type reader interface {
	io.Reader
	io.ByteReader
}

func readString(r reader, first byte, n int, limit uint64) (string, error) {
	length, err := readInteger(r, first, n)
	if err != nil {
		return "", err
	}
	if length > limit {
		return "", errors.New("string too long")
	}
	b := make([]byte, length)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", unexpected(err)
	}
	if first&(1<<n) != 0 {
		return hpack.HuffmanDecodeToString(b)
	}
	return string(b), nil
}
