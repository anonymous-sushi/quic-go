package quic

import (
	"context"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anonymous-sushi/quic-go/internal/ackhandler"
	"github.com/anonymous-sushi/quic-go/internal/handshake"
	"github.com/anonymous-sushi/quic-go/internal/protocol"
	"github.com/anonymous-sushi/quic-go/internal/testdata"
	"github.com/anonymous-sushi/quic-go/internal/wire"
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
