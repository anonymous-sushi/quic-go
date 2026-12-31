package quic

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anonymous-sushi/quic-go/internal/ackhandler"
	"github.com/anonymous-sushi/quic-go/internal/handshake"
	"github.com/anonymous-sushi/quic-go/internal/protocol"
	"github.com/anonymous-sushi/quic-go/internal/testdata"
	"github.com/anonymous-sushi/quic-go/internal/wire"
	"github.com/anonymous-sushi/quic-go/qlog"
	"github.com/anonymous-sushi/quic-go/qlogwriter"
	"github.com/anonymous-sushi/quic-go/testutils/events"
	"github.com/anonymous-sushi/quic-go/testutils/simnet"
	tls "github.com/saucesteals/tlsx"
)

// requireNothingRunning waits for connections and transports to end.
func requireNothingRunning(t *testing.T) {
	require.Eventually(t, func() bool { return !areConnsRunning() && !areTransportsRunning() }, 2*time.Second, 5*time.Millisecond)
}

func TestBrowserFirstFlight(t *testing.T) {
	server := newUDPConnLocalhost(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	done := make(chan struct{})
	defer func() {
		cancel()
		<-done
		requireNothingRunning(t)
	}()
	go func() {
		defer close(done)
		DialAddr(ctx, server.LocalAddr().String(), &tls.Config{ServerName: "site.example", NextProtos: []string{"h3"}}, &Config{
			InitialPacketSize: 1250,
			Browser:           &Browser{DestinationConnectionIDLength: 8, Chromium: true},
		})
	}()

	hello := make(map[int]byte)
	var opener handshake.LongHeaderOpener
	for i := 1; i <= 2; i++ {
		data := make([]byte, 1500)
		server.SetReadDeadline(time.Now().Add(time.Second))
		n, err := server.Read(data)
		require.NoError(t, err)
		require.Equal(t, 1250, n)
		hdr, packet, rest, err := wire.ParsePacket(data[:n])
		require.NoError(t, err)
		require.Empty(t, rest)
		require.Equal(t, 8, hdr.DestConnectionID.Len())
		require.Zero(t, hdr.SrcConnectionID.Len())
		if opener == nil {
			_, opener = handshake.NewInitialAEAD(hdr.DestConnectionID, protocol.PerspectiveServer, protocol.Version1)
		}
		ext, err := unpackLongHeader(opener, hdr, packet)
		require.NoError(t, err)
		require.Equal(t, protocol.PacketNumber(i), ext.PacketNumber)
		require.Equal(t, protocol.PacketNumberLen(i), ext.PacketNumberLen)
		payload, err := opener.Open(nil, packet[ext.ParsedLen():], ext.PacketNumber, packet[:ext.ParsedLen()])
		require.NoError(t, err)

		var cryptoFrames, pings int
		parser := wire.NewFrameParser(false, false, false)
		for {
			typ, l, err := parser.ParseType(payload, protocol.EncryptionInitial)
			if err != nil {
				break // the end
			}
			if typ == wire.FrameTypePadding {
				payload = payload[l:]
				continue
			}
			frame, m, err := parser.ParseLessCommonFrame(typ, payload[l:], protocol.Version1)
			require.NoError(t, err)
			payload = payload[l+m:]
			switch f := frame.(type) {
			case *wire.CryptoFrame:
				cryptoFrames++
				for j, b := range f.Data {
					require.NotContains(t, hello, int(f.Offset)+j)
					hello[int(f.Offset)+j] = b
				}
			case *wire.PingFrame:
				pings++
			default:
				t.Fatalf("unexpected frame: %T", f)
			}
		}
		require.Greater(t, cryptoFrames, 1)
		require.GreaterOrEqual(t, pings, 1)
		if i == 1 {
			require.Contains(t, hello, 0)
			require.NotContains(t, hello, 90) // where the server's name might be
		}
	}
	size := 4 + int(hello[1])<<16 + int(hello[2])<<8 + int(hello[3])
	require.Len(t, hello, size)
}

func TestBrowserScatter(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 5000 {
		data := make([]byte, 1+rng.IntN(1150))
		f := &wire.CryptoFrame{Offset: protocol.ByteCount(rng.IntN(1000)), Data: data}
		size := f.Length(protocol.Version1) + protocol.ByteCount(rng.IntN(60))
		var got, crypto protocol.ByteCount
		for _, f := range scatter([]ackhandler.Frame{{Frame: f}}, size, rng, protocol.Version1) {
			got += f.Frame.Length(protocol.Version1)
			if c, ok := f.Frame.(*wire.CryptoFrame); ok {
				crypto += protocol.ByteCount(len(c.Data))
			}
		}
		require.Equal(t, size, got)
		require.Equal(t, protocol.ByteCount(len(data)), crypto)
	}
}

func TestCorkIsBounded(t *testing.T) {
	defer requireNothingRunning(t)
	config := testdata.GetTLSConfig()
	config.NextProtos = []string{"x"}
	ln, err := ListenAddr("127.0.0.1:0", config, nil)
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &Config{Browser: &Browser{Chromium: true}})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	accepted, err := ln.Accept(ctx)
	require.NoError(t, err)

	uncork := conn.Cork() // and never uncork in time
	defer uncork()
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write([]byte("hello"))
	require.NoError(t, err)
	in, err := accepted.AcceptUniStream(ctx)
	require.NoError(t, err)
	b := make([]byte, 5)
	_, err = in.Read(b)
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
}

// TestBrowserLongToken covers tokens that leave no room for Chromium's first packets.
func TestBrowserLongToken(t *testing.T) {
	defer requireNothingRunning(t)
	config := testdata.GetTLSConfig()
	config.NextProtos = []string{"x"}
	ln, err := ListenAddr("127.0.0.1:0", config, nil)
	require.NoError(t, err)
	defer ln.Close()
	for _, size := range []int{1, 100, 300, 500, 900, 1100} {
		tokens := NewLRUTokenStore(1, 1)
		tokens.Put("localhost", &ClientToken{data: make([]byte, size)})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, NextProtos: []string{"x"}}, &Config{
			InitialPacketSize: 1250,
			TokenStore:        tokens,
			Browser:           &Browser{DestinationConnectionIDLength: 8, Chromium: true},
		})
		cancel()
		require.NoError(t, err, "token of %d bytes", size)
		conn.CloseWithError(0, "")
	}
}

// TestCorksDoNotAddUp checks that overlapping corks hold a packet only as long as one.
func TestCorksDoNotAddUp(t *testing.T) {
	defer requireNothingRunning(t)
	config := testdata.GetTLSConfig()
	config.NextProtos = []string{"x"}
	ln, err := ListenAddr("127.0.0.1:0", config, nil)
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &Config{Browser: &Browser{Chromium: true}})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	accepted, err := ln.Accept(ctx)
	require.NoError(t, err)

	stop, stopped := make(chan struct{}), make(chan struct{})
	previous := conn.Cork()
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				previous()
				return
			case <-time.After(2 * time.Millisecond):
				next := conn.Cork()
				previous()
				previous = next
			}
		}
	}()
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	start := time.Now()
	_, err = str.Write([]byte("hello"))
	require.NoError(t, err)
	_, err = accepted.AcceptUniStream(ctx)
	require.NoError(t, err)
	elapsed := time.Since(start)
	close(stop)
	<-stopped
	require.Less(t, elapsed, 200*time.Millisecond)
}

// browserPair connects a client that imitates Chromium to a server, in simulated time,
// and records what the client sends. Packets for which drop returns true get lost.
func browserPair(t *testing.T, rtt time.Duration, drop func(simnet.Packet) bool) (client, server *Conn, sent *events.Recorder) {
	t.Helper()
	var router simnet.Router = &simnet.PerfectRouter{}
	if drop != nil {
		router = &lossyRouter{drop: drop}
	}
	n := &simnet.Simnet{Router: router}
	settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
	clientConn := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 9001}, settings)
	serverConn := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 9002}, settings)
	config := testdata.GetTLSConfig()
	config.NextProtos = []string{"x"}
	ln, err := Listen(serverConn, config, &Config{DisablePathMTUDiscovery: true})
	require.NoError(t, err)
	sent = &events.Recorder{}
	client, err = Dial(t.Context(), clientConn, serverConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &Config{
		InitialPacketSize:              1250,
		DisablePathMTUDiscovery:        true,
		InitialStreamReceiveWindow:     6291456,
		MaxStreamReceiveWindow:         6291456,
		InitialConnectionReceiveWindow: 15728640,
		MaxConnectionReceiveWindow:     15728640,
		Browser:                        &Browser{DestinationConnectionIDLength: 8, Chromium: true},
		Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
			return &events.Trace{Recorder: sent}
		},
	})
	require.NoError(t, err)
	client.Start()
	server, err = ln.Accept(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		client.CloseWithError(0, "")
		ln.Close()
		clientConn.Close()
		serverConn.Close()
		n.Close()
	})
	return client, server, sent
}

type lossyRouter struct {
	simnet.PerfectRouter
	drop func(simnet.Packet) bool
}

func (r *lossyRouter) SendPacket(p simnet.Packet) error {
	if r.drop(p) {
		return nil
	}
	return r.PerfectRouter.SendPacket(p)
}

// packetsWith returns the sent packets that contain a frame of type T.
func packetsWith[T any](r *events.Recorder) []events.Event {
	var out []events.Event
	for _, e := range r.EventsWithTime(qlog.PacketSent{}) {
		if slices.ContainsFunc(e.Event.(qlog.PacketSent).Frames, func(f qlog.Frame) bool { _, ok := f.Frame.(T); return ok }) {
			out = append(out, e)
		}
	}
	return out
}

func TestBrowserKeepAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, sent := browserPair(t, 30*time.Millisecond, nil)
		time.Sleep(20 * time.Second) // nothing is open
		start := time.Now()
		str, err := client.OpenStreamSync(t.Context())
		require.NoError(t, err)
		_, err = str.Write([]byte("request"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		in, err := server.AcceptStream(t.Context())
		require.NoError(t, err)
		_, err = io.ReadAll(in)
		require.NoError(t, err)
		sent.Clear()
		time.Sleep(40 * time.Second)
		pings := packetsWith[*qlog.PingFrame](sent)
		require.Len(t, pings, 2)
		require.Equal(t, 15*time.Second, pings[0].Time.Sub(start))
		require.Equal(t, 30*time.Second, pings[1].Time.Sub(start))
		require.Equal(t, 25, pings[0].Event.(qlog.PacketSent).Raw.Length)

		_, err = in.Write([]byte("response"))
		require.NoError(t, err)
		require.NoError(t, in.Close())
		_, err = io.ReadAll(str)
		require.NoError(t, err)
		sent.Clear()
		time.Sleep(29 * time.Second)
		require.NoError(t, client.Context().Err())
		require.Empty(t, packetsWith[*qlog.PingFrame](sent))
		time.Sleep(2 * time.Second)
		require.ErrorIs(t, context.Cause(client.Context()), &IdleTimeoutError{})
	})
}

// TestBrowserPacketNumbers checks that only a probe leaves out a packet number.
func TestBrowserPacketNumbers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var silent atomic.Bool
		client, server, sent := browserPair(t, 10*time.Millisecond, func(p simnet.Packet) bool { return silent.Load() })
		go func() {
			for {
				str, err := server.AcceptUniStream(context.Background())
				if err != nil {
					return
				}
				go io.Copy(io.Discard, str)
			}
		}()
		str, err := client.OpenUniStream()
		require.NoError(t, err)
		_, err = str.Write(make([]byte, 3<<20))
		require.NoError(t, err)
		time.Sleep(time.Second)
		silent.Store(true)
		_, err = str.Write([]byte("lost"))
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond)
		next := protocol.PacketNumber(1)
		for _, e := range sent.Events(qlog.PacketSent{}) {
			require.Equal(t, next, e.(qlog.PacketSent).Header.PacketNumber)
			next++
		}
		require.Greater(t, next, protocol.PacketNumber(2000))
		sent.Clear()
		time.Sleep(100 * time.Millisecond)
		silent.Store(false)
		require.Equal(t, next+1, sent.Events(qlog.PacketSent{})[0].(qlog.PacketSent).Header.PacketNumber)
	})
}

// TestBrowserUnanswered checks the timing of a handshake that gets no answer.
func TestBrowserUnanswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		defer n.Close()
		clientConn := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 9001}, simnet.NodeBiDiLinkSettings{})
		defer clientConn.Close()
		silent := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 9002}, simnet.NodeBiDiLinkSettings{})
		defer silent.Close()
		sent := &events.Recorder{}
		start := time.Now()
		_, err := Dial(t.Context(), clientConn, silent.LocalAddr(), &tls.Config{ServerName: "site.example", NextProtos: []string{"h3"}}, &Config{
			InitialPacketSize: 1250,
			Browser:           &Browser{DestinationConnectionIDLength: 8, Chromium: true},
			Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
				return &events.Trace{Recorder: sent}
			},
		})
		require.ErrorIs(t, err, &IdleTimeoutError{})
		require.Equal(t, 4*time.Second, time.Since(start))

		var at []int64
		var numbers []protocol.PacketNumber
		var last qlog.PacketSent
		for _, e := range sent.EventsWithTime(qlog.PacketSent{}) {
			last = e.Event.(qlog.PacketSent)
			at = append(at, e.Time.Sub(start).Milliseconds())
			numbers = append(numbers, last.Header.PacketNumber)
			require.Equal(t, qlog.PacketTypeInitial, last.Header.PacketType)
			require.Equal(t, 1250, last.Raw.Length)
		}
		require.Equal(t, []int64{0, 0, 300, 900, 2100, 4000}, at)
		require.Equal(t, []protocol.PacketNumber{1, 2, 4, 6, 8, 9}, numbers)
		frame := last.Frames[len(last.Frames)-1].Frame.(*qlog.ConnectionCloseFrame)
		require.False(t, frame.IsApplicationError)
		require.Zero(t, frame.ErrorCode)
		require.Equal(t, "25:No recent network activity after 4000000us. Timeout:4s num_undecryptable_packets: 0 {}", frame.ReasonPhrase)
		require.Equal(t, 6, silent.Stats().PacketsRcvd)
	})
}

// TestBrowserDownload checks acknowledgments and flow control updates.
func TestBrowserDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server, sent := browserPair(t, 40*time.Millisecond, nil)
		go func() {
			str, err := server.OpenUniStream()
			if err != nil {
				return
			}
			defer str.Close()
			str.Write(make([]byte, 10<<20))
		}()
		str, err := client.AcceptUniStream(t.Context())
		require.NoError(t, err)
		n, err := io.Copy(io.Discard, str)
		require.NoError(t, err)
		require.EqualValues(t, 10<<20, n)
		time.Sleep(time.Second)

		steps := make(map[protocol.PacketNumber]int)
		var early, last protocol.PacketNumber
		var acks, sinceOther int
		var streamUpdates, dataUpdates []protocol.ByteCount
		for _, e := range sent.Events(qlog.PacketSent{}) {
			p := e.(qlog.PacketSent)
			if p.Header.PacketType != qlog.PacketType1RTT {
				continue
			}
			var elicits bool
			for _, f := range p.Frames {
				switch f := f.Frame.(type) {
				case *qlog.AckFrame:
					largest := f.LargestAcked()
					if largest > 120 {
						steps[largest-last]++
						acks++
						require.LessOrEqual(t, f.DelayTime, 10*time.Millisecond)
					} else if largest <= 100 && last > 0 {
						early = max(early, largest-last)
					}
					last = largest
				case *qlog.MaxDataFrame:
					elicits = true
					dataUpdates = append(dataUpdates, f.MaximumData)
				case *qlog.MaxStreamDataFrame:
					elicits = true
					streamUpdates = append(streamUpdates, f.MaximumStreamData)
				case *qlog.PingFrame:
					t.Fatal("unexpected PING")
				}
			}
			if elicits {
				require.LessOrEqual(t, sinceOther, 19)
				sinceOther = 0
			} else {
				sinceOther++
			}
		}
		t.Log("steps:", steps, "stream updates:", streamUpdates, "connection updates:", dataUpdates)
		require.LessOrEqual(t, early, protocol.PacketNumber(3)) // the server skips numbers
		require.Greater(t, 10*steps[10], 9*acks)
		require.Greater(t, streamUpdates[0], protocol.ByteCount(6291456*3/2))
		require.Less(t, streamUpdates[0], protocol.ByteCount(6291456*3/2+100000))
		require.EqualValues(t, 15728640, dataUpdates[0])
		require.Greater(t, len(dataUpdates), acks/25)
		require.Greater(t, dataUpdates[len(dataUpdates)-1], protocol.ByteCount(15728640*3/2))
	})
}

// TestBrowserHandshakeACKs checks that only a full handshake acknowledges the server's
// flight in a datagram of its own.
func TestBrowserHandshakeACKs(t *testing.T) {
	defer requireNothingRunning(t)
	config := testdata.GetTLSConfig()
	config.NextProtos = []string{"x"}
	ln, err := ListenAddr("127.0.0.1:0", config, nil)
	require.NoError(t, err)
	defer ln.Close()
	clientConfig := &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, NextProtos: []string{"x"}}
	var resumed bool
	for range 30 {
		sent := &events.Recorder{}
		if !resumed {
			clientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := DialAddr(ctx, ln.Addr().String(), clientConfig, &Config{
			InitialPacketSize: 1250,
			Browser:           &Browser{DestinationConnectionIDLength: 8, Chromium: true},
			Tracer: func(context.Context, bool, ConnectionID) qlogwriter.Trace {
				return &events.Trace{Recorder: sent}
			},
		})
		require.NoError(t, err)
		str, err := conn.OpenUniStream()
		require.NoError(t, err)
		_, err = str.Write([]byte("first data"))
		require.NoError(t, err)
		conn.Start()
		time.Sleep(50 * time.Millisecond) // for the session ticket
		require.Equal(t, resumed, conn.ConnectionState().TLS.DidResume)
		conn.CloseWithError(0, "")
		packets := sent.Events(qlog.PacketSent{})[2:] // after the ClientHello
		if p := packets[0].(qlog.PacketSent); p.Header.PacketType == qlog.PacketTypeInitial && p.Raw.Length == 1250 {
			continue // the server's flight arrived in pieces, which get their own ACKs
		}
		if resumed {
			require.Equal(t, qlog.PacketTypeHandshake, packets[0].(qlog.PacketSent).Header.PacketType)
			require.Len(t, packets[0].(qlog.PacketSent).Frames, 2)
			return
		}
		var size int
		for i, typ := range []qlog.PacketType{qlog.PacketTypeInitial, qlog.PacketTypeHandshake} {
			p := packets[i].(qlog.PacketSent)
			require.Equal(t, typ, p.Header.PacketType)
			require.IsType(t, &qlog.AckFrame{}, p.Frames[0].Frame)
			require.False(t, slices.ContainsFunc(p.Frames, func(f qlog.Frame) bool { _, ok := f.Frame.(*qlog.CryptoFrame); return ok }))
			size += p.Raw.Length
		}
		require.Equal(t, 1250, size)
		finished := packets[2].(qlog.PacketSent)
		require.Equal(t, qlog.PacketTypeHandshake, finished.Header.PacketType)
		require.IsType(t, &qlog.CryptoFrame{}, finished.Frames[0].Frame)
		resumed = true
	}
	t.Fatal("the server's flight always arrived in pieces")
}
