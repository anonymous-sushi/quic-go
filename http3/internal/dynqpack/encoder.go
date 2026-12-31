package dynqpack

import (
	"errors"
	"slices"
	"sync"
)

// Encoder encodes field sections. Its use of the dynamic table follows Chromium's
// QpackEncoder, so that the same requests give the same bytes.
type Encoder struct {
	mu          sync.Mutex
	table       table
	maxCapacity uint64 // announced by the peer
	maxBlocked  uint64
	known       uint64 // entries the peer has acknowledged
	pending     []byte // instructions not sent yet
	// sections lists, by stream, the entries used by sections in flight.
	sections map[uint64][]section
}

type section struct{ smallest, required uint64 }

// NewEncoder returns an encoder that uses only the static table until SetPeer.
func NewEncoder() *Encoder { return &Encoder{sections: make(map[uint64][]section)} }

// SetPeer applies the peer's settings.
func (e *Encoder) SetPeer(maxCapacity, maxBlocked uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	const limit = 65536 // Chromium's own
	e.maxCapacity, e.maxBlocked = maxCapacity, maxBlocked
	e.table.setCapacity(min(maxCapacity, limit))
	if maxCapacity == 0 {
		return // RFC 9204 forbids instructions then
	}
	e.pending = appendInteger(e.pending, 0x20, 5, e.table.capacity)
}

// Encode returns a field section and the instructions to send before it.
func (e *Encoder) Encode(stream uint64, fields []field) (instructions, block []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()

	type reference struct {
		kind  byte
		index uint64
		field field
	}
	const (
		literal = iota
		staticField
		staticName
		dynamicField
		dynamicName
	)
	oldest := min(e.smallestInFlight(), e.known) // unacknowledged entries must stay
	draining := e.drainingIndex()
	blocking := e.mayBlock(stream)
	var required uint64
	used := func(index uint64) {
		oldest = min(oldest, index)
		required = max(required, index+1)
	}
	insert := func(f field) uint64 {
		e.table.insert(f.Name, f.Value)
		return e.table.inserted() - 1
	}
	references := make([]reference, 0, len(fields))
	for _, f := range fields {
		ref := reference{kind: literal, field: f}
		n := size(f.Name, f.Value)
		if i, ok := staticPairs[pair{f.Name, f.Value}]; ok {
			ref.kind, ref.index = staticField, i
			references = append(references, ref)
			continue
		}
		if i, ok := e.find(f.Name, &f.Value); ok {
			if i >= draining && (blocking || i < e.known) {
				ref.kind, ref.index = dynamicField, i
			} else if i < draining && blocking && n <= e.room(min(oldest, i)) {
				e.pending = appendInteger(e.pending, 0, 5, e.table.inserted()-1-i)
				oldest = min(oldest, i) // like Chromium, although this is not a reference
				ref.kind, ref.index = dynamicField, insert(f)
			}
		}
		if ref.kind != literal {
			used(ref.index)
			references = append(references, ref)
			continue
		}

		// Without a usable entry for the whole field, only the name can be shared.
		static, isStatic := staticNames[f.Name]
		dynamic, isDynamic := e.find(f.Name, nil)
		limit := oldest
		if !isStatic && isDynamic {
			limit = min(oldest, dynamic)
		}
		if blocking && n <= e.room(limit) {
			switch {
			case isStatic:
				e.pending = appendInteger(e.pending, 0xc0, 6, static)
			case isDynamic:
				e.pending = appendInteger(e.pending, 0x80, 6, e.table.inserted()-1-dynamic)
			default:
				e.pending = appendString(e.pending, 0x40, 5, f.Name)
			}
			e.pending = appendString(e.pending, 0, 7, f.Value)
			oldest = limit
			ref.kind, ref.index = dynamicField, insert(f)
			used(ref.index)
		} else if isStatic {
			ref.kind, ref.index = staticName, static
		} else if isDynamic && dynamic >= draining && (blocking || dynamic < e.known) {
			ref.kind, ref.index = dynamicName, dynamic
			used(dynamic)
		}
		references = append(references, ref)
	}

	if required == 0 {
		block = append(block, 0, 0)
	} else {
		block = appendInteger(block, 0, 8, required%(2*(e.maxCapacity/32))+1)
		block = append(block, 0)
		e.sections[stream] = append(e.sections[stream], section{oldestOf(references, func(r reference) (uint64, bool) {
			return r.index, r.kind == dynamicField || r.kind == dynamicName
		}), required})
	}
	for _, r := range references {
		switch r.kind {
		case staticField:
			block = appendInteger(block, 0xc0, 6, r.index)
		case dynamicField:
			block = appendInteger(block, 0x80, 6, required-1-r.index)
		case staticName:
			block = appendInteger(block, 0x50, 4, r.index)
			block = appendString(block, 0, 7, r.field.Value)
		case dynamicName:
			block = appendInteger(block, 0x40, 4, required-1-r.index)
			block = appendString(block, 0, 7, r.field.Value)
		default:
			block = appendString(block, 0x20, 3, r.field.Name)
			block = appendString(block, 0, 7, r.field.Value)
		}
	}
	instructions, e.pending = e.pending, nil

	return instructions, block
}

func oldestOf[T any](items []T, index func(T) (uint64, bool)) uint64 {
	oldest := ^uint64(0)
	for _, item := range items {
		if i, ok := index(item); ok {
			oldest = min(oldest, i)
		}
	}
	return oldest
}

// find returns the newest entry with a name and, unless nil, a value.
func (e *Encoder) find(name string, value *string) (uint64, bool) {
	for i, f := range slices.Backward(e.table.entries) {
		if f.Name == name && (value == nil || f.Value == *value) {
			return e.table.dropped + uint64(i), true
		}
	}
	return 0, false
}

// room is the size of the largest entry that fits without evicting index.
func (e *Encoder) room(index uint64) uint64 {
	room := e.table.capacity - e.table.used
	for i, f := range e.table.entries {
		if e.table.dropped+uint64(i) >= index {
			break
		}
		room += size(f.Name, f.Value)
	}
	return room
}

// drainingIndex returns the first entry that is not about to be evicted: a quarter
// of the table is kept free of new references.
func (e *Encoder) drainingIndex() uint64 {
	index, space := e.table.dropped, e.table.capacity-e.table.used
	for _, f := range e.table.entries {
		if space >= e.table.capacity/4 {
			break
		}
		space += size(f.Name, f.Value)
		index++
	}
	return index
}

func (e *Encoder) smallestInFlight() uint64 {
	oldest := ^uint64(0)
	for _, sections := range e.sections {
		oldest = min(oldest, oldestOf(sections, func(s section) (uint64, bool) { return s.smallest, true }))
	}
	return oldest
}

func (e *Encoder) mayBlock(stream uint64) bool {
	blocked := uint64(0)
	for id, sections := range e.sections {
		if slices.ContainsFunc(sections, func(s section) bool { return s.required > e.known }) {
			if id == stream {
				return true
			}
			blocked++
		}
	}
	return blocked < e.maxBlocked
}

// ReadInstructions processes the peer's decoder stream until it ends or is invalid.
func (e *Encoder) ReadInstructions(r reader) error {
	for {
		first, err := r.ReadByte()
		if err != nil {
			return err
		}
		prefix := 6
		if first&0x80 != 0 {
			prefix = 7
		}
		v, err := readInteger(r, first, prefix)
		if err != nil {
			return err
		}
		e.mu.Lock()
		switch {
		case first&0x80 != 0: // section acknowledgment
			sections := e.sections[v]
			if len(sections) == 0 {
				err = errors.New("acknowledgment of an unknown section")
				break
			}
			e.known = max(e.known, sections[0].required)
			if e.sections[v] = sections[1:]; len(sections) == 1 {
				delete(e.sections, v)
			}
		case first&0x40 != 0: // stream cancellation
			delete(e.sections, v)
		default: // insert count increment
			if v == 0 || v > e.table.inserted()-e.known {
				err = errors.New("invalid insert count increment")
				break
			}
			e.known += v
		}
		e.mu.Unlock()
		if err != nil {
			return err
		}
	}
}
