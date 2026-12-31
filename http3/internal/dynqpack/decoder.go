package dynqpack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Decoder decodes field sections that may refer to the dynamic table.
type Decoder struct {
	maxCapacity uint64
	maxSection  uint64
	send        func([]byte) // writes to the decoder stream

	mu      sync.Mutex
	table   table
	known   uint64        // what the peer knows to have been inserted
	changed chan struct{} // closed when an entry is inserted
}

// NewDecoder returns a decoder that lets the peer use a table of maxCapacity.
// Strings are limited to maxSection bytes, before Huffman decoding, and Decode stops
// after the field with which a section exceeds that size. Instructions for the peer go
// to send, which must not block.
func NewDecoder(maxCapacity, maxSection uint64, send func([]byte)) *Decoder {
	return &Decoder{maxCapacity: maxCapacity, maxSection: maxSection, send: send, changed: make(chan struct{})}
}

// ReadInstructions processes the peer's encoder stream until it ends or is invalid.
func (d *Decoder) ReadInstructions(r reader) error {
	for {
		first, err := r.ReadByte()
		if err != nil {
			return err
		}
		if err := d.instruction(r, first); err != nil {
			return err
		}
	}
}

func (d *Decoder) instruction(r reader, first byte) error {
	var name, value string
	var err error
	fetch := func(index uint64) (field, error) { // relative to the newest entry
		d.mu.Lock()
		defer d.mu.Unlock()
		f, ok := d.table.get(d.table.inserted() - 1 - index)
		if index >= d.table.inserted() || !ok {
			return field{}, fmt.Errorf("invalid dynamic table index %d", index)
		}
		return f, nil
	}
	switch {
	case first&0x80 != 0: // insert with name reference
		index, err := readInteger(r, first, 6)
		if err != nil {
			return err
		}
		if first&0x40 != 0 {
			if index >= uint64(len(staticTableEntries)) {
				return fmt.Errorf("invalid static table index %d", index)
			}
			name = staticTableEntries[index].Name
		} else {
			f, err := fetch(index)
			if err != nil {
				return err
			}
			name = f.Name
		}
	case first&0x40 != 0: // insert with literal name
		if name, err = readString(r, first, 5, d.maxSection); err != nil {
			return err
		}
	case first&0x20 != 0: // set capacity
		capacity, err := readInteger(r, first, 5)
		if err != nil {
			return err
		}
		if capacity > d.maxCapacity {
			return errors.New("dynamic table capacity too large")
		}
		d.mu.Lock()
		d.table.setCapacity(capacity)
		d.mu.Unlock()
		return nil
	default: // duplicate
		index, err := readInteger(r, first, 5)
		if err != nil {
			return err
		}
		f, err := fetch(index)
		if err != nil {
			return err
		}
		return d.insert(f.Name, f.Value)
	}
	if first, err = r.ReadByte(); err != nil {
		return unexpected(err)
	}
	if value, err = readString(r, first, 7, d.maxSection); err != nil {
		return err
	}
	return d.insert(name, value)
}

func (d *Decoder) insert(name, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.table.insert(name, value) {
		return errors.New("entry larger than the dynamic table")
	}
	close(d.changed)
	d.changed = make(chan struct{})
	return nil
}

// Decode decodes a field section, waiting for the entries it needs. The context
// must end with the connection.
func (d *Decoder) Decode(ctx context.Context, stream uint64, block []byte) ([]field, error) {
	r := bytes.NewReader(block)
	first, err := r.ReadByte()
	if err != nil {
		return nil, unexpected(err)
	}
	encoded, err := readInteger(r, first, 8)
	if err != nil {
		return nil, err
	}
	if first, err = r.ReadByte(); err != nil {
		return nil, unexpected(err)
	}
	delta, err := readInteger(r, first, 7)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	required, err := d.requiredInsertCount(encoded)
	if err != nil {
		return nil, err
	}
	for d.table.inserted() < required {
		changed := d.changed
		d.mu.Unlock()
		select {
		case <-changed:
			d.mu.Lock()
		case <-ctx.Done():
			d.mu.Lock()
			return nil, context.Cause(ctx)
		}
	}
	if ctx.Err() != nil { // the peer must not get an acknowledgment after a cancellation
		return nil, context.Cause(ctx)
	}
	base := required + delta
	if first&0x80 != 0 {
		if delta >= required {
			return nil, errors.New("invalid base")
		}
		base = required - delta - 1
	}
	fields, err := d.fields(r, base, required)
	if err != nil {
		return nil, err
	}
	// As Chromium does, tell the peer about insertions only along with a section.
	var out []byte
	if required > 0 {
		out = appendInteger(out, 0x80, 7, stream)
		d.known = max(d.known, required)
	}
	if n := d.table.inserted(); n > d.known {
		out = appendInteger(out, 0, 6, n-d.known)
		d.known = n
	}
	if len(out) > 0 {
		d.send(out)
	}
	return fields, nil
}

// Cancel tells the peer that a stream's remaining field sections will not be read.
func (d *Decoder) Cancel(stream uint64) {
	if d.maxCapacity > 0 {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.send(appendInteger(nil, 0x40, 6, stream))
	}
}

// requiredInsertCount follows RFC 9204, section 4.5.1.1.
func (d *Decoder) requiredInsertCount(encoded uint64) (uint64, error) {
	if encoded == 0 {
		return 0, nil
	}
	entries := d.maxCapacity / 32
	full := 2 * entries
	if encoded > full {
		return 0, errors.New("invalid required insert count")
	}
	limit := d.table.inserted() + entries
	required := limit/full*full + encoded - 1
	if required > limit {
		if required <= full {
			return 0, errors.New("invalid required insert count")
		}
		required -= full
	}
	if required == 0 {
		return 0, errors.New("invalid required insert count")
	}
	return required, nil
}

func (d *Decoder) fields(r *bytes.Reader, base, required uint64) ([]field, error) {
	dynamic := func(index uint64) (field, error) {
		f, ok := d.table.get(index)
		if !ok || index >= required {
			return field{}, fmt.Errorf("invalid dynamic table index %d", index)
		}
		return f, nil
	}
	relative := func(index uint64) (field, error) {
		if index >= base {
			return field{}, fmt.Errorf("invalid relative index %d", index)
		}
		return dynamic(base - 1 - index)
	}
	static := func(index uint64) (field, error) {
		if index >= uint64(len(staticTableEntries)) {
			return field{}, fmt.Errorf("invalid static table index %d", index)
		}
		return staticTableEntries[index], nil
	}
	var fields []field
	var total uint64
	for {
		first, err := r.ReadByte()
		if err == io.EOF {
			return fields, nil
		}
		var f field
		prefix, literal, lookup := 0, true, relative
		switch {
		case first&0x80 != 0: // indexed
			prefix, literal = 6, false
			if first&0x40 != 0 {
				lookup = static
			}
		case first&0x40 != 0: // literal with name reference
			prefix = 4
			if first&0x10 != 0 {
				lookup = static
			}
		case first&0x20 != 0: // literal with literal name
			if f.Name, err = readString(r, first, 3, d.maxSection); err != nil {
				return nil, err
			}
		case first&0x10 != 0: // indexed, after the base
			prefix, literal = 4, false
			lookup = func(index uint64) (field, error) { return dynamic(base + index) }
		default: // literal with name reference, after the base
			prefix = 3
			lookup = func(index uint64) (field, error) { return dynamic(base + index) }
		}
		if prefix > 0 {
			index, err := readInteger(r, first, prefix)
			if err != nil {
				return nil, err
			}
			if f, err = lookup(index); err != nil {
				return nil, err
			}
		}
		if literal {
			if first, err = r.ReadByte(); err != nil {
				return nil, unexpected(err)
			}
			if f.Value, err = readString(r, first, 7, d.maxSection); err != nil {
				return nil, err
			}
		}
		fields = append(fields, f)
		if total += size(f.Name, f.Value); total > d.maxSection {
			return fields, nil // for the caller to refuse
		}
	}
}
