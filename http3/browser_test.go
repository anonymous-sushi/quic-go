package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3/internal/dynqpack"
	"github.com/anonymous-sushi/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	tls "github.com/saucesteals/tlsx"
)

var testBrowser = &Browser{
	Settings: []Setting{{1, 65536}, {6, 262144}, {7, 100}, {0x33, 1}},
	Grease:   true,
}

func browserTransport() *Transport {
	return &Transport{
		TLSClientConfig: getTLSClientConfig(),
		QUICConfig: &quic.Config{
			InitialPacketSize: 1250,
			EnableDatagrams:   true,
			Browser:           &quic.Browser{DestinationConnectionIDLength: 8, Chromium: true},
		},
		EnableDatagrams:    true,
		DisableCompression: true,
		Browser:            testBrowser,
	}
}

// rawServer accepts one connection and leaves HTTP/3 to the test.
func rawServer(t *testing.T) (*quic.Listener, string) {
	t.Helper()
	config := getTLSConfig()
	config.NextProtos = []string{NextProtoH3}
	ln, err := quic.Listen(newUDPConnLocalhost(t), config, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	return ln, "https://" + strings.Replace(ln.Addr().String(), "127.0.0.1", "localhost", 1)
}

func TestBrowserConnection(t *testing.T) {
	ln, url := rawServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr := browserTransport()
	defer tr.Close()
	type result struct {
		resp *http.Response
		err  error
	}
	results := make(chan result, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/path", bytes.NewReader(make([]byte, 5000)))
		req.Header.Set("Priority", "u=1, i")
		resp, err := tr.RoundTrip(req)
		results <- result{resp, err}
	}()

	conn, err := ln.Accept(ctx)
	require.NoError(t, err)
	control, err := conn.AcceptUniStream(ctx)
	require.NoError(t, err)
	require.Equal(t, quic.StreamID(2), control.StreamID())
	r := quicvarint.NewReader(control)
	next := func() uint64 {
		v, err := quicvarint.Read(r)
		require.NoError(t, err)
		return v
	}
	require.Zero(t, next())
	require.EqualValues(t, 4, next())
	next()
	for _, s := range testBrowser.Settings {
		require.Equal(t, s, Setting{next(), next()})
	}
	require.EqualValues(t, 0x21%0x1f, next()%0x1f)
	next()
	require.EqualValues(t, 0x21%0x1f, next()%0x1f)
	_, err = io.CopyN(io.Discard, r, int64(next()))
	require.NoError(t, err)
	require.EqualValues(t, 0xf0700, next())
	update := make([]byte, next())
	_, err = io.ReadFull(r, update)
	require.NoError(t, err)
	require.Equal(t, "\x00u=1, i", string(update))

	// A single DATA frame holds the body.
	str, err := conn.AcceptStream(ctx)
	require.NoError(t, err)
	request, err := io.ReadAll(str)
	require.NoError(t, err)
	_, l, err := quicvarint.Parse(request[1:])
	require.NoError(t, err)
	n, _, _ := quicvarint.Parse(request[1:])
	data := request[1+l+int(n):]
	require.Equal(t, append([]byte{0, 0x53, 0x88}, make([]byte, 5000)...), data)

	// The response refers to table entries that arrive only later.
	encoder := dynqpack.NewEncoder()
	encoder.SetPeer(65536, 100)
	instructions, block := encoder.Encode(0, []qpack.HeaderField{
		{Name: ":status", Value: "200"}, {Name: "x-dynamic", Value: "yes"}, {Name: "x-dynamic", Value: "again"},
	})
	settings, err := conn.OpenUniStream()
	require.NoError(t, err)
	_, err = settings.Write([]byte{0, 4, 0})
	require.NoError(t, err)
	_, err = str.Write(append([]byte{1, byte(len(block))}, block...))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	select {
	case <-results:
		t.Fatal("decoded too early")
	case <-time.After(20 * time.Millisecond):
	}
	table, err := conn.OpenUniStream()
	require.NoError(t, err)
	_, err = table.Write(append([]byte{2}, instructions...))
	require.NoError(t, err)
	got := <-results
	require.NoError(t, got.err)
	require.Equal(t, []string{"yes", "again"}, got.resp.Header.Values("X-Dynamic"))

	// The decoder stream acknowledges the section. Settings came first.
	for {
		in, err := conn.AcceptUniStream(ctx)
		require.NoError(t, err)
		b := make([]byte, 2)
		_, err = io.ReadFull(in, b)
		require.NoError(t, err)
		if b[0] == 3 {
			require.Equal(t, quic.StreamID(6), in.StreamID())
			require.Equal(t, byte(0x80), b[1])
			break
		}
	}
}

func TestBrowserCanceledWhileBlocked(t *testing.T) {
	ln, url := rawServer(t)
	tr := browserTransport()
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reqCtx, cancelReq := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		_, err := tr.RoundTrip(req)
		done <- err
	}()
	conn, err := ln.Accept(ctx)
	require.NoError(t, err)
	str, err := conn.AcceptStream(ctx)
	require.NoError(t, err)
	_, err = str.Write([]byte{1, 3, 2, 0, 0x80})
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	cancelReq()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("request hangs")
	}
}

func TestBrowserSlowBody(t *testing.T) {
	ln := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // before reading anything
		w.(http.Flusher).Flush()
		io.Copy(w, r.Body)
	})}
	go server.Serve(ln)
	defer server.Close()
	tr := browserTransport()
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, out := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+strings.Replace(ln.LocalAddr().String(), "127.0.0.1", "localhost", 1), body)
	require.NoError(t, err)
	req.ContentLength = 6
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	go func() {
		io.WriteString(out, "abc")
		io.WriteString(out, "def")
		out.Close()
	}()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "abcdef", string(b))
}

func TestBrowser0RTT(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		conn := newUDPConnLocalhost(t)
		config := getTLSConfig()
		config.SetSessionTicketKeys([][32]byte{{1}})
		var early []bool
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) })
		server := &Server{TLSConfig: config, Handler: handler, QUICConfig: &quic.Config{Allow0RTT: true}}
		go server.Serve(conn)
		tr := browserTransport()
		tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(10)
		url := "https://" + strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)
		get := func(path string) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+path, nil)
			require.NoError(t, err)
			resp, err := tr.RoundTrip(req)
			require.NoError(t, err)
			b, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, path, string(b))
			tr.mutex.Lock()
			for _, cl := range tr.clients {
				early = append(early, cl.conn.ConnectionState().Used0RTT)
			}
			tr.mutex.Unlock()
		}
		get("/1")
		time.Sleep(50 * time.Millisecond) // for the session ticket
		tr.CloseIdleConnections()
		if !accepted {
			server.Close()
			// Another port, as the first server's socket is still being read from.
			conn = newUDPConnLocalhost(t)
			server = &Server{TLSConfig: config, Handler: handler, QUICConfig: &quic.Config{Allow0RTT: false}}
			go server.Serve(conn)
			url = "https://" + strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)
		}
		get("/2")
		require.Equal(t, []bool{false, accepted}, early)
		tr.Close()
		server.Close()
	}
}

func TestBrowserUnreachable(t *testing.T) {
	silent := newUDPConnLocalhost(t)
	tr := browserTransport()
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := tr.Connect(ctx, silent.LocalAddr().String(), false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
