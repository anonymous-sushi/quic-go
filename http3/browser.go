package http3

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3/internal/dynqpack"
	"github.com/anonymous-sushi/quic-go/quicvarint"
	"github.com/quic-go/qpack"
)

const (
	settingQPACKMaxTableCapacity = 0x1
	settingQPACKBlockedStreams   = 0x7
	frameTypePriorityUpdate      = 0xf0700

	errCodeQPACKEncoderStream ErrCode = 0x201
	errCodeQPACKDecoderStream ErrCode = 0x202
)

// A Setting is an HTTP/3 setting.
type Setting struct{ ID, Value uint64 }

// Browser makes client connections look like Chromium's. It must not be modified
// once used.
type Browser struct {
	// Settings are sent in this order. They replace all others, so they must agree
	// with the [Transport]'s fields.
	Settings []Setting
	// Grease adds a random reserved setting and a random reserved frame after them.
	Grease bool
	// Fields may reorder and split the header fields of a request, including the
	// pseudo-header fields. Names are lowercase. It must be concurrency-safe.
	Fields func([]qpack.HeaderField) []qpack.HeaderField
}

func (b *Browser) setting(id uint64) uint64 {
	for _, s := range b.Settings {
		if s.ID == id {
			return s.Value
		}
	}
	return 0
}

// qpackLimits are the limits a peer puts on our QPACK encoder. If its settings leave
// them out they are zero, and the encoder stream stays unused, as in Chromium.
type qpackLimits struct{ capacity, blocked uint64 }

// browserConn is the state of a connection that imitates a browser.
type browserConn struct {
	*Browser
	encoder *dynqpack.Encoder
	decoder *dynqpack.Decoder

	control, encoderStream, decoderStream *uniStream

	turn chan struct{} // full while a request is being written

	mu         sync.Mutex
	remembered *qpackLimits // from an earlier connection, for 0-RTT
	remember   func(qpackLimits)
}

// newBrowserConn opens the unidirectional streams, in Chromium's order, and sends
// the settings.
func newBrowserConn(conn *quic.Conn, config *Browser, maxFieldSectionSize int) (*browserConn, error) {
	b := &browserConn{Browser: config, encoder: dynqpack.NewEncoder(), turn: make(chan struct{}, 1)}
	for _, s := range []struct {
		stream **uniStream
		typ    byte
	}{
		{&b.control, streamTypeControlStream},
		{&b.decoderStream, streamTypeQPACKDecoderStream},
		{&b.encoderStream, streamTypeQPACKEncoderStream},
	} {
		str, err := conn.OpenUniStream()
		if err != nil {
			return nil, err
		}
		*s.stream = &uniStream{conn: conn, str: str, queue: []byte{s.typ}}
	}
	b.decoder = dynqpack.NewDecoder(config.setting(settingQPACKMaxTableCapacity), uint64(maxFieldSectionSize), b.decoderStream.write)

	var payload []byte
	for _, s := range config.Settings {
		payload = quicvarint.Append(payload, s.ID)
		payload = quicvarint.Append(payload, s.Value)
	}
	reserved := func() uint64 { return 0x1f*uint64(rand.Uint32()) + 0x21 }
	if config.Grease {
		payload = quicvarint.Append(payload, reserved())
		payload = quicvarint.Append(payload, uint64(rand.Uint32()))
	}
	frames := append([]byte{0x4}, quicvarint.Append(nil, uint64(len(payload)))...)
	frames = append(frames, payload...)
	if config.Grease {
		frames = quicvarint.Append(frames, reserved())
		n := rand.IntN(4)
		frames = append(frames, byte(n))
		for range n {
			frames = append(frames, byte(rand.Uint32()))
		}
	}
	b.control.write(frames)
	conn.Start()

	return b, nil
}

// useRemembered applies the limits an earlier connection got, so that 0-RTT
// requests can use the dynamic table.
func (b *browserConn) useRemembered(limits qpackLimits) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remembered = &limits
	b.encoder.SetPeer(limits.capacity, limits.blocked)
}

func (b *browserConn) handleSettings(other map[uint64]uint64) (ErrCode, error) {
	limits := qpackLimits{other[settingQPACKMaxTableCapacity], other[settingQPACKBlockedStreams]}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.remember != nil {
		b.remember(limits) // even if they end this connection, for the next one
	}
	if r := b.remembered; r != nil && r.capacity > 0 {
		if limits.capacity != r.capacity {
			return errCodeQPACKDecoderStream, errors.New("QPACK capacity differs from that of the resumed session")
		}
		if limits.blocked < r.blocked {
			return ErrCodeSettingsError, errors.New("fewer blocked streams than in the resumed session")
		}
	}
	b.encoder.SetPeer(limits.capacity, limits.blocked)
	return 0, nil
}

// writeRequest writes a HEADERS frame, along with everything that precedes it.
func (b *browserConn) writeRequest(w io.Writer, id quic.StreamID, fields []qpack.HeaderField) error {
	if b.Fields != nil {
		fields = b.Fields(fields)
	}
	if i := slices.IndexFunc(fields, func(f qpack.HeaderField) bool { return f.Name == "priority" }); i >= 0 {
		value := fields[i].Value
		if urgency, incremental := parsePriority(value); urgency != defaultPriorityUrgency || incremental {
			stream := uint64(id)
			frame := quicvarint.Append(nil, frameTypePriorityUpdate)
			frame = quicvarint.Append(frame, uint64(quicvarint.Len(stream)+len(value)))
			frame = quicvarint.Append(frame, stream)
			b.control.write(append(frame, value...))
		}
	}

	// The peer must see instructions in the order in which they were encoded.
	b.mu.Lock()
	instructions, block := b.encoder.Encode(uint64(id), fields)
	if len(instructions) > 0 {
		b.encoderStream.write(instructions)
	}
	b.mu.Unlock()
	frame := (&headersFrame{Length: uint64(len(block))}).Append(nil)
	_, err := w.Write(append(frame, block...))
	return err
}

// takeTurn waits until the previous request is in packets of its own, so that requests
// leave one by one, in the order of their streams. The returned function, which must be
// called once this one has been written, does not wait. Nothing waits here for long.
func (b *browserConn) takeTurn(ctx context.Context, conn *quic.Conn) (written func()) {
	const longest, longestQueue = 5 * time.Millisecond, 50 * time.Millisecond
	queueTimer := time.NewTimer(longestQueue)
	defer queueTimer.Stop()
	select {
	case b.turn <- struct{}{}:
	case <-queueTimer.C:
		return func() {}
	case <-ctx.Done():
		return func() {}
	}
	end := sync.OnceFunc(func() { <-b.turn })
	timer := time.AfterFunc(longest, end)
	return sync.OnceFunc(func() {
		conn.AfterFlush(func() {
			timer.Stop()
			end()
		})
	})
}

// decode returns the fields of a section as a [qpack.DecodeFunc]. It waits until
// the peer has sent the table entries that the section refers to.
func (b *browserConn) decode(ctx context.Context, id quic.StreamID, block []byte) qpack.DecodeFunc {
	fields, err := b.decoder.Decode(ctx, uint64(id), block)
	return func() (qpack.HeaderField, error) {
		if err != nil {
			return qpack.HeaderField{}, err
		}
		if len(fields) == 0 {
			return qpack.HeaderField{}, io.EOF
		}
		f := fields[0]
		fields = fields[1:]
		return f, nil
	}
}

// uniStream is an outgoing critical stream. Writes never block, and the stream
// type goes out along with the first one.
type uniStream struct {
	conn *quic.Conn
	str  *quic.SendStream

	mu      sync.Mutex
	queue   []byte
	writing bool // a goroutine is waiting to send the queue
}

func (s *uniStream) write(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queue = append(s.queue, p...)
	if s.writing {
		return
	}
	if err := s.str.TryWriteAll(s.queue); !errors.Is(err, quic.ErrWouldBlock) {
		s.queue = nil
		s.failed(err)
		return
	}
	s.writing = true
	go s.drain()
}

func (s *uniStream) drain() {
	for {
		s.mu.Lock()
		p := s.queue
		s.queue = nil
		if len(p) == 0 {
			s.writing = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		if _, err := s.str.Write(p); err != nil {
			s.failed(err)
			return // leaves writing set, so nothing is sent anymore
		}
	}
}

// failed ends the connection if the peer refuses a critical stream. Any other error
// means that the connection is gone, or its 0-RTT data was rejected.
func (s *uniStream) failed(err error) {
	if _, refused := errors.AsType[*quic.StreamError](err); refused {
		go s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
	}
}

// instructionReader reads QPACK instructions.
type instructionReader interface {
	io.Reader
	io.ByteReader
}

// handleQPACKStream reads one of the peer's QPACK streams.
func (c *rawConn) handleQPACKStream(read func(instructionReader) error, r instructionReader, code ErrCode) {
	err := read(r)
	if c.conn.Context().Err() != nil {
		return
	}
	if _, reset := errors.AsType[*quic.StreamError](err); reset || err == io.EOF {
		code = ErrCodeClosedCriticalStream
	}
	c.CloseWithError(quic.ApplicationErrorCode(code), "")
}
