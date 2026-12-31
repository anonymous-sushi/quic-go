package quic

import (
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/anonymous-sushi/quic-go/internal/ackhandler"
	"github.com/anonymous-sushi/quic-go/internal/protocol"
	"github.com/anonymous-sushi/quic-go/internal/wire"
)

// Browser describes what a client connection does differently from quic-go to
// match a browser. It must not be modified once used.
type Browser struct {
	// TransportParameters replaces the serialized transport parameters. It gets
	// the native ones, and must keep initial_source_connection_id. The limits it
	// announces must not exceed those of the Config.
	TransportParameters func(native []byte) []byte
	// DestinationConnectionIDLength is the length of the connection ID that the
	// client makes up for its first packets, 8 to 20. Zero picks one at random.
	DestinationConnectionIDLength int
	// Chromium reproduces Chromium's first flight: packet numbers from 1, and a
	// ClientHello cut into two packets of shuffled fragments, pings and padding.
	// Timers, acknowledgments and flow control follow Chromium as well, and
	// [Config].KeepAlivePeriod has no effect.
	Chromium bool
}

// browserKeepAlive is how long Chromium waits for a response before it sends a PING.
const browserKeepAlive = 15 * time.Second

// browserHandshakeIdleTimeout is how long Chromium waits for a server that is silent
// during the handshake, unless [Config].HandshakeIdleTimeout is set.
const browserHandshakeIdleTimeout = 4 * time.Second

// browserHandshakeTimeout limits the whole handshake with that idle timeout.
const browserHandshakeTimeout = 10 * time.Second

// idleClose is what Chromium sends when it gives up on a handshake.
func idleClose(idle, timeout time.Duration, undecryptable int) *TransportError {
	return &TransportError{ErrorMessage: fmt.Sprintf(
		"25:No recent network activity after %dus. Timeout:%ds num_undecryptable_packets: %d {}",
		idle.Microseconds(), int(timeout.Seconds()), undecryptable,
	)}
}

func (b *Browser) chromium() bool { return b != nil && b.Chromium }

// paddingFrame is padding between other frames.
type paddingFrame struct{ length protocol.ByteCount }

func (f *paddingFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return append(b, make([]byte, f.length)...), nil
}

func (f *paddingFrame) Length(protocol.Version) protocol.ByteCount { return f.length }

// scatter rewrites the CRYPTO frames of a first-flight packet as Chromium's "chaos
// protection" does: it splits them, adds pings, shuffles everything and spreads
// padding between the frames, filling size bytes exactly.
func scatter(frames []ackhandler.Frame, size protocol.ByteCount, rng *rand.Rand, v protocol.Version) []ackhandler.Frame {
	remaining := size
	for _, f := range frames {
		remaining -= f.Frame.Length(v)
	}
	// Recordings of Chrome 158 show 2 to 10 of both extra fragments and pings.
	for range 2 + rng.IntN(9) {
		i := rng.IntN(len(frames))
		f, ok := frames[i].Frame.(*wire.CryptoFrame)
		if !ok || len(f.Data) <= 1 {
			continue
		}
		n := 1 + rng.IntN(len(f.Data)-1)
		first := &wire.CryptoFrame{Offset: f.Offset, Data: f.Data[:n]}
		second := &wire.CryptoFrame{Offset: f.Offset + protocol.ByteCount(n), Data: f.Data[n:]}
		cost := first.Length(v) + second.Length(v) - f.Length(v)
		if cost > remaining {
			break
		}
		remaining -= cost
		frames = append(frames, ackhandler.Frame{Frame: second, Handler: frames[i].Handler})
		frames[i].Frame = first
	}
	for range min(2+rng.IntN(9), int(remaining)) {
		frames = append(frames, ackhandler.Frame{Frame: &wire.PingFrame{}, Handler: emptyHandler{}})
		remaining--
	}
	rng.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })

	out := make([]ackhandler.Frame, 0, 2*len(frames)+1)
	pad := func(n protocol.ByteCount) {
		if n > 0 {
			out = append(out, ackhandler.Frame{Frame: &paddingFrame{n}, Handler: emptyHandler{}})
			remaining -= n
		}
	}
	for _, f := range frames {
		pad(protocol.ByteCount(rng.IntN(int(remaining) + 1)))
		out = append(out, f)
	}
	pad(remaining)

	return out
}

// split cuts a ClientHello for Chromium's two first packets. The first carries its
// start and its end, the second the middle, which holds what identifies the server.
func split(hello []byte, rng *rand.Rand) (first, second []*wire.CryptoFrame) {
	const minStart, starts = 55, 32
	start := minStart + rng.IntN(starts)
	end := len(hello) - ((len(hello)-4)/2 - start)
	first = []*wire.CryptoFrame{{Data: hello[:start]}, {Offset: protocol.ByteCount(end), Data: hello[end:]}}

	return first, []*wire.CryptoFrame{{Offset: protocol.ByteCount(start), Data: hello[start:end]}}
}

// splittable reports whether a ClientHello has the size of a browser's: too large
// for one packet, and small enough for two.
func splittable(hello []byte) bool { return len(hello) > 1100 && len(hello) < 2300 }
