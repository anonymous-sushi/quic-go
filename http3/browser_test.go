package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/http3/internal/dynqpack"
	"github.com/anonymous-sushi/quic-go/qlog"
	"github.com/anonymous-sushi/quic-go/qlogwriter"
	"github.com/anonymous-sushi/quic-go/quicvarint"
	"github.com/anonymous-sushi/quic-go/testutils/events"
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

// TestBrowser0RTTRejectedForMany checks that requests whose early data was refused
// share one new connection, and that the old one does not linger.
func TestBrowser0RTTRejectedForMany(t *testing.T) {
	config := getTLSConfig()
	config.SetSessionTicketKeys([][32]byte{{1}})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) })
	tr := browserTransport()
	defer tr.Close()
	tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	var mu sync.Mutex
	var conns []*quic.Conn
	tr.Dial = func(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
		conn, err := quic.DialAddrEarly(ctx, addr, tlsConfig, config)
		mu.Lock()
		defer mu.Unlock()
		conns = append(conns, conn)
		return conn, err
	}
	get := func(url string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
		}
		return err
	}
	start := func(early bool) string {
		conn := newUDPConnLocalhost(t)
		server := &Server{TLSConfig: config, Handler: handler, QUICConfig: &quic.Config{Allow0RTT: early}}
		go server.Serve(conn)
		t.Cleanup(func() { server.Close() })
		return "https://" + strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)
	}
	require.NoError(t, get(start(true)))
	time.Sleep(50 * time.Millisecond) // for the session ticket
	tr.CloseIdleConnections()

	conns = nil
	url := start(false)
	errs := make(chan error, 20)
	for range cap(errs) {
		go func() { errs <- get(url) }()
	}
	for range cap(errs) {
		require.NoError(t, <-errs)
	}
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, conns, 2)
	require.Error(t, conns[0].Context().Err())
	require.NoError(t, conns[1].Context().Err())
}

// TestBrowserRelearnsLimits checks that a server may change its QPACK limits.
func TestBrowserRelearnsLimits(t *testing.T) {
	var learned qpackLimits
	b := &browserConn{Browser: testBrowser, encoder: dynqpack.NewEncoder(), remember: func(l qpackLimits) { learned = l }}
	b.useRemembered(qpackLimits{capacity: 4096, blocked: 100})
	code, err := b.handleSettings(map[uint64]uint64{settingQPACKMaxTableCapacity: 8192, settingQPACKBlockedStreams: 100})
	require.Error(t, err)
	require.Equal(t, errCodeQPACKDecoderStream, code)
	require.Equal(t, qpackLimits{capacity: 8192, blocked: 100}, learned)
}

// TestBrowserDoesNotWait checks that no kind of request waits for the cork to expire.
func TestBrowserDoesNotWait(t *testing.T) {
	conn := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })}
	go server.Serve(conn)
	defer server.Close()
	tr := browserTransport()
	defer tr.Close()
	url := "https://" + strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)
	for name, body := range map[string]func() io.Reader{
		"none":    func() io.Reader { return nil },
		"empty":   func() io.Reader { return http.NoBody },
		"unknown": func() io.Reader { return io.MultiReader(strings.NewReader("abc")) },
		"known":   func() io.Reader { return strings.NewReader("abc") },
	} {
		fastest := time.Hour
		for range 20 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body())
			require.NoError(t, err)
			start := time.Now()
			resp, err := tr.RoundTrip(req)
			require.NoError(t, err)
			fastest = min(fastest, time.Since(start))
			resp.Body.Close()
			cancel()
		}
		require.Less(t, fastest, 4*time.Millisecond, name)
	}
}

// TestBrowserUnusedEncoderStream checks that a server that announces no dynamic table
// gets no encoder stream, not even when its settings are remembered for 0-RTT.
func TestBrowserUnusedEncoderStream(t *testing.T) {
	config := getTLSConfig()
	config.NextProtos = []string{NextProtoH3}
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), config, &quic.Config{Allow0RTT: true, EnableDatagrams: true})
	require.NoError(t, err)
	defer ln.Close()
	url := "https://" + strings.Replace(ln.Addr().String(), "127.0.0.1", "localhost", 1)
	tr := browserTransport()
	defer tr.Close()
	tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, resumed := range []bool{false, true} {
		done := make(chan error, 1)
		get := func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("X-Custom", "worth an entry in the dynamic table")
			_, err := tr.RoundTrip(req)
			done <- err
		}
		go get()
		conn, err := ln.Accept(ctx)
		require.NoError(t, err)
		control, err := conn.OpenUniStream()
		require.NoError(t, err)
		_, err = control.Write([]byte{0, 4, 0})
		require.NoError(t, err)
		for i := range 2 {
			if i > 0 {
				go get() // now with the settings
			}
			str, err := conn.AcceptStream(ctx)
			require.NoError(t, err)
			_, err = str.Write([]byte{1, 3, 0, 0, 0xd9}) // :status 200
			require.NoError(t, err)
			require.NoError(t, str.Close())
			require.NoError(t, <-done)
		}
		require.Equal(t, resumed, conn.ConnectionState().Used0RTT)
		var seen []quic.StreamID
		for {
			short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			str, err := conn.AcceptUniStream(short)
			cancel()
			if err != nil {
				break
			}
			b := make([]byte, 1)
			str.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if n, _ := str.Read(b); n > 0 {
				seen = append(seen, str.StreamID())
			}
		}
		require.Equal(t, []quic.StreamID{2}, seen)
		tr.CloseIdleConnections()
	}
}

// tracedBrowser returns a transport and a function listing the STREAM frames, other than
// those of unidirectional streams, and the control stream updates of each sent packet.
func tracedBrowser(t *testing.T) (*Transport, func() [][]qlog.StreamFrame) {
	t.Helper()
	sent := &events.Recorder{}
	tr := browserTransport()
	tr.QUICConfig.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		return &events.Trace{Recorder: sent}
	}
	return tr, func() [][]qlog.StreamFrame {
		var out [][]qlog.StreamFrame
		for _, e := range sent.Events(qlog.PacketSent{}) {
			var frames []qlog.StreamFrame
			for _, f := range e.(qlog.PacketSent).Frames {
				if f, ok := f.Frame.(*qlog.StreamFrame); ok {
					frames = append(frames, *f)
				}
			}
			if frames != nil {
				out = append(out, frames)
			}
		}
		return out
	}
}

// TestBrowserParallelRequests checks that each request gets a packet of its own.
func TestBrowserParallelRequests(t *testing.T) {
	conn := newUDPConnLocalhost(t)
	started := make(chan struct{}, 100)
	finished := make(chan struct{})
	finish := sync.OnceFunc(func() { close(finished) })
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			started <- struct{}{}
			<-finished
		}
	})}
	go server.Serve(conn)
	defer server.Close()
	defer finish()
	tr, sent := tracedBrowser(t)
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errs := make(chan error, 20)
	get := func(path string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)+path, nil)
		req.Header.Set("Priority", "u=1, i")
		_, err := tr.RoundTrip(req)
		errs <- err
	}
	get("/")
	require.NoError(t, <-errs)
	time.Sleep(20 * time.Millisecond)
	before := len(sent())
	const requests = 12
	for range requests {
		go get("/parallel")
	}
	for range requests {
		<-started
	}
	packets := sent()[before:]
	require.Len(t, packets, requests, "%v", packets)
	for i, frames := range packets {
		require.Len(t, frames, 2)
		require.Equal(t, quic.StreamID(2), frames[0].StreamID)
		require.Equal(t, quic.StreamID(4+4*i), frames[1].StreamID)
		require.True(t, frames[1].Fin)
	}
	finish()
	for range requests {
		require.NoError(t, <-errs)
	}
}

// TestBrowserSlowUploadHoldsNothingUp checks that requests do not wait for a body.
func TestBrowserSlowUploadHoldsNothingUp(t *testing.T) {
	conn := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })}
	go server.Serve(conn)
	defer server.Close()
	tr := browserTransport()
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "https://" + strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1)
	uploads := make(chan error, 2)
	var bodies []*io.PipeWriter
	for _, length := range []int64{3, -1} {
		body, out := io.Pipe()
		bodies = append(bodies, out)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
		require.NoError(t, err)
		req.ContentLength = length
		go func() {
			_, err := tr.RoundTrip(req)
			uploads <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	fastest := time.Hour
	for range 20 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		require.NoError(t, err)
		start := time.Now()
		_, err = tr.RoundTrip(req)
		require.NoError(t, err)
		fastest = min(fastest, time.Since(start))
	}
	require.Less(t, fastest, 4*time.Millisecond)
	for _, out := range bodies {
		io.WriteString(out, "abc")
		out.Close()
	}
	require.NoError(t, <-uploads)
	require.NoError(t, <-uploads)
}

// TestBrowserUploadEnd checks that the last packet with data ends the stream.
func TestBrowserUploadEnd(t *testing.T) {
	conn := newUDPConnLocalhost(t)
	received := make(chan int64, 1)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		received <- n
	})}
	go server.Serve(conn)
	defer server.Close()
	tr, sent := tracedBrowser(t)
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i, size := range []int64{3, 1000, 5000, 256 << 10, 3 << 20} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1), bytes.NewReader(make([]byte, size)))
		require.NoError(t, err)
		_, err = tr.RoundTrip(req)
		require.NoError(t, err)
		require.Equal(t, size, <-received)
		var fins int
		for _, frames := range sent() {
			for _, f := range frames {
				if f.StreamID == quic.StreamID(4*i) && f.Fin {
					fins++
					require.NotZero(t, f.Length, "body of %d bytes", size)
				}
			}
		}
		require.Equal(t, 1, fins)
	}
}

// TestBrowserLongBody checks that a body longer than announced fails.
func TestBrowserLongBody(t *testing.T) {
	conn := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
	})}
	go server.Serve(conn)
	defer server.Close()
	tr := browserTransport()
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+strings.Replace(conn.LocalAddr().String(), "127.0.0.1", "localhost", 1), strings.NewReader("abcdef"))
	require.NoError(t, err)
	req.ContentLength = 3
	_, err = tr.RoundTrip(req)
	require.Error(t, err)
}
