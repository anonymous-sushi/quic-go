package http3

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/stretchr/testify/require"
)

type slowBody struct {
	left, chunk int
	delay       time.Duration
	tail        time.Duration
}

func (s *slowBody) Read(p []byte) (int, error) {
	if s.left == 0 {
		time.Sleep(s.tail)
		return 0, io.EOF
	}
	time.Sleep(s.delay)
	n := min(len(p), s.chunk, s.left)
	s.left -= n
	return n, nil
}

func browserStress(t *testing.T, conf *quic.Config, cancels bool) {
	ln := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), QUICConfig: conf, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/big" {
			w.Write(make([]byte, 300<<10))
			return
		}
		fmt.Fprint(w, n)
	})}
	go server.Serve(ln)
	defer server.Close()
	tr := browserTransport()
	defer tr.Close()
	url := "https://" + strings.Replace(ln.LocalAddr().String(), "127.0.0.1", "localhost", 1)
	do := func(ctx context.Context, i int) error {
		var body io.Reader
		size := 0
		path := "/"
		switch i % 5 {
		case 0:
			path = "/big"
		case 1:
			size = 1 + rand.IntN(3000)
			body = &slowBody{left: size, chunk: 500, delay: time.Millisecond, tail: time.Duration(rand.IntN(20)) * time.Millisecond}
		case 2:
			size = 400 << 10
			body = bytes.NewReader(make([]byte, size))
		case 3:
			size = 20000
			body = &slowBody{left: size, chunk: 5000, delay: 12 * time.Millisecond, tail: 15 * time.Millisecond}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+path, body)
		if body == nil {
			req.Method = http.MethodGet
		}
		if i%2 == 0 {
			req.Header.Set("Priority", "u=1, i")
		}
		if size > 0 && i%7 != 0 {
			req.ContentLength = int64(size)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if path == "/" && string(b) != fmt.Sprint(size) {
			return fmt.Errorf("got %s want %d", b, size)
		}
		return nil
	}
	require.NoError(t, do(context.Background(), 4))
	time.Sleep(50 * time.Millisecond)
	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	var ok, canceled atomic.Int64
	for i := range 600 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			c := cancels && i%3 == 0
			if c {
				time.AfterFunc(time.Duration(rand.IntN(40000))*time.Microsecond, cancel)
			}
			if err := do(ctx, i); err != nil {
				if !c {
					t.Errorf("request %d: %v", i, err)
				}
				canceled.Add(1)
			} else {
				ok.Add(1)
			}
		})
		if i%50 == 0 {
			time.Sleep(3 * time.Millisecond)
		}
	}
	wg.Wait()
	t.Log("ok", ok.Load(), "failed", canceled.Load())
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= base+3 }, 5*time.Second, 20*time.Millisecond, "leak: %d -> %d", base, runtime.NumGoroutine())
	start := time.Now()
	require.NoError(t, do(context.Background(), 4))
	require.Less(t, time.Since(start), 100*time.Millisecond)
}

func TestBrowserStress(t *testing.T)       { browserStress(t, nil, false) }
func TestBrowserStressCancel(t *testing.T) { browserStress(t, nil, true) }
func TestBrowserStressSmall(t *testing.T) {
	browserStress(t, &quic.Config{InitialStreamReceiveWindow: 2000, MaxStreamReceiveWindow: 20000, InitialConnectionReceiveWindow: 3000, MaxConnectionReceiveWindow: 60000, MaxIncomingStreams: 10}, true)
}

// the second half of the body depends on the server having got the first
func TestBrowserInteractiveUpload(t *testing.T) {
	ln := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		b := make([]byte, 3)
		if _, err := io.ReadFull(r.Body, b); err != nil {
			return
		}
		w.Write(b)
		w.(http.Flusher).Flush()
		io.Copy(w, r.Body)
	})}
	go server.Serve(ln)
	defer server.Close()
	for _, l := range []int64{-1, 6} {
		t.Run(fmt.Sprint(l), func(t *testing.T) {
			tr := browserTransport()
			defer tr.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			body, out := io.Pipe()
			defer out.Close()
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+strings.Replace(ln.LocalAddr().String(), "127.0.0.1", "localhost", 1), body)
			req.ContentLength = l
			resp, err := tr.RoundTrip(req)
			require.NoError(t, err)
			go io.WriteString(out, "abc")
			b := make([]byte, 3)
			_, err = io.ReadFull(resp.Body, b)
			require.NoError(t, err)
			go func() { io.WriteString(out, "def"); out.Close() }()
			_, err = io.ReadFull(resp.Body, b)
			require.NoError(t, err)
		})
	}
}

type closeSpy struct {
	io.Reader
	closed chan struct{}
	once   sync.Once
	c      io.Closer
}

func (c *closeSpy) Close() error { c.once.Do(func() { close(c.closed) }); return c.c.Close() }

func TestBrowserCancelClosesBody(t *testing.T) {
	ln := newUDPConnLocalhost(t)
	server := &Server{TLSConfig: getTLSConfig(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })}
	go server.Serve(ln)
	defer server.Close()
	for _, sent := range []string{"", "abc", "abcdef"} {
		t.Run("sent="+sent, func(t *testing.T) {
			tr := browserTransport()
			defer tr.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body, out := io.Pipe()
			defer out.Close()
			spy := &closeSpy{Reader: body, c: body, closed: make(chan struct{})}
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+strings.Replace(ln.LocalAddr().String(), "127.0.0.1", "localhost", 1), spy)
			req.ContentLength = 6
			go io.WriteString(out, sent)
			time.AfterFunc(200*time.Millisecond, cancel)
			resp, err := tr.RoundTrip(req)
			t.Log("RoundTrip:", err)
			if err == nil {
				io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			select {
			case <-spy.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("body not closed 2s after the request ended")
			}
		})
	}
}
