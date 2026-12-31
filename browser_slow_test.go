package quic

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anonymous-sushi/quic-go/internal/testdata"
	"github.com/anonymous-sushi/quic-go/testutils/simnet"
	tls "github.com/saucesteals/tlsx"
)

// a slow, working path: HelloRetryRequest and a certificate chain beyond the amplification limit
func TestBrowserSlowHandshake(t *testing.T) {
	for _, lat := range []int{1100} {
		for _, name := range []string{"plain", "browser"} {
			t.Run(fmt.Sprint(name, lat), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
					st := simnet.NodeBiDiLinkSettings{Latency: time.Duration(lat) * time.Millisecond}
					cc := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 9001}, st)
					sc := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 9002}, st)
					defer func() { cc.Close(); sc.Close(); n.Close() }()
					config := testdata.GetTLSConfig()
					config.NextProtos = []string{"x"}
					config.CurvePreferences = []tls.CurveID{tls.CurveP384}
					config.Certificates = append([]tls.Certificate(nil), config.Certificates...)
					chain := config.Certificates[0].Certificate
					for range 100 {
						chain = append(chain[:len(chain):len(chain)], chain[0])
					}
					config.Certificates[0].Certificate = chain
					tr := &Transport{Conn: sc}
					defer tr.Close()
					ln, err := tr.Listen(config, &Config{HandshakeIdleTimeout: 20 * time.Second})
					require.NoError(t, err)
					defer ln.Close()
					var b *Browser
					if name == "browser" {
						b = &Browser{DestinationConnectionIDLength: 8, Chromium: true}
					}
					start := time.Now()
					c, err := Dial(t.Context(), cc, sc.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"},
						CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384}}, &Config{InitialPacketSize: 1250, Browser: b})
					t.Logf("%s: err=%v after %s", name, err, time.Since(start))
					require.NoError(t, err)
					c.CloseWithError(0, "")
					time.Sleep(20 * time.Second)
				})
			})
		}
	}
}

func TestBrowserWriteAndCloseLossSmallWindow(t *testing.T) {
	for _, win := range []uint64{1, 100, 1300, 5000} {
		synctest.Test(t, func(t *testing.T) {
			var n0 atomic.Int64
			drop := func(simnet.Packet) bool { i := n0.Add(1); return i > 20 && i%7 == 0 }
			n := &simnet.Simnet{Router: &lossyRouter{drop: drop}}
			st := simnet.NodeBiDiLinkSettings{Latency: 10 * time.Millisecond}
			cc := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 9001}, st)
			sc := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 9002}, st)
			config := testdata.GetTLSConfig()
			config.NextProtos = []string{"x"}
			ln, err := Listen(sc, config, &Config{DisablePathMTUDiscovery: true, InitialStreamReceiveWindow: win, MaxStreamReceiveWindow: win, InitialConnectionReceiveWindow: win, MaxConnectionReceiveWindow: win})
			require.NoError(t, err)
			c, err := Dial(t.Context(), cc, sc.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &Config{InitialPacketSize: 1250, DisablePathMTUDiscovery: true, Browser: &Browser{DestinationConnectionIDLength: 8, Chromium: true}})
			require.NoError(t, err)
			c.Start()
			s, err := ln.Accept(t.Context())
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Minute)
			defer cancel()
			for _, size := range []int{0, 1, 99, 1452, 1453, 4000} {
				str, err := c.OpenStreamSync(ctx)
				require.NoError(t, err)
				_, err = str.Write([]byte("h"))
				require.NoError(t, err)
				go str.WriteAndClose(make([]byte, size))
				in, err := s.AcceptStream(ctx)
				require.NoError(t, err)
				in.SetReadDeadline(time.Now().Add(10 * time.Minute))
				b, err := io.ReadAll(in)
				require.NoError(t, err, "win %d size %d", win, size)
				require.Len(t, b, size+1)
				in.Close()
				io.ReadAll(str)
			}
			time.Sleep(10 * time.Second)
			require.False(t, c.streamsMap.hasRequests())
			c.CloseWithError(0, "")
			ln.Close()
			cc.Close()
			sc.Close()
			n.Close()
		})
	}
}

// a cancelled request whose peer never answers STOP_SENDING
func TestBrowserCancelledKeepsAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, _ := browserPair(t, 30*time.Millisecond, nil)
		str, err := c.OpenStreamSync(t.Context())
		require.NoError(t, err)
		str.Write([]byte("request"))
		str.Close()
		in, err := s.AcceptStream(t.Context())
		require.NoError(t, err)
		io.ReadAll(in)
		in.sendStr.mutex.Lock()
		in.sendStr.resetErr = &StreamError{} // makes it ignore STOP_SENDING
		in.sendStr.mutex.Unlock()
		str.CancelRead(0x10c)
		str.CancelWrite(0x10c)
		time.Sleep(10 * time.Minute)
		require.Error(t, c.Context().Err(), "still open after 10 minutes")
	})
}
