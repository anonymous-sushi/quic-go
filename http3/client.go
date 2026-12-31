package http3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"sync"
	"time"

	"github.com/anonymous-sushi/quic-go"
	"github.com/anonymous-sushi/quic-go/qlogwriter"
)

const (
	// MethodGet0RTT allows a GET request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodGet0RTT = "GET_0RTT"
	// MethodHead0RTT allows a HEAD request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodHead0RTT = "HEAD_0RTT"
)

const (
	defaultUserAgent              = "quic-go HTTP/3"
	defaultMaxResponseHeaderBytes = 10 * 1 << 20 // 10 MB
)

var errGoAway = errors.New("connection in graceful shutdown")

type errConnUnusable struct{ e error }

func (e *errConnUnusable) Unwrap() error { return e.e }
func (e *errConnUnusable) Error() string { return fmt.Sprintf("http3: conn unusable: %s", e.e.Error()) }

const max1xxResponses = 5 // arbitrary bound on number of informational responses

var defaultQuicConfig = &quic.Config{
	MaxIncomingStreams: -1, // don't allow the server to create bidirectional streams
	KeepAlivePeriod:    10 * time.Second,
}

// ClientConn is an HTTP/3 client doing requests to a single remote server.
type ClientConn struct {
	conn    *quic.Conn
	rawConn *rawConn

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	additionalSettings map[uint64]uint64

	// disableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	disableCompression bool

	streamMx     sync.Mutex
	maxStreamID  quic.StreamID // set once a GOAWAY frame is received
	goAwayCtx    context.Context
	goAwayCancel context.CancelFunc

	qlogger qlogwriter.Recorder
	logger  *slog.Logger

	requestWriter *requestWriter
}

var _ http.RoundTripper = &ClientConn{}

func newClientConn(
	conn *quic.Conn,
	enableDatagrams bool,
	additionalSettings map[uint64]uint64,
	maxResponseHeaderBytes int,
	disableCompression bool,
	logger *slog.Logger,
	browser *Browser,
	remembered *qpackLimits,
	remember func(qpackLimits),
) *ClientConn {
	var qlogger qlogwriter.Recorder
	if qlogTrace := conn.QlogTrace(); qlogTrace != nil {
		qlogger = qlogTrace.AddProducer()
	}
	c := &ClientConn{
		conn:               conn,
		additionalSettings: additionalSettings,
		disableCompression: disableCompression,
		maxStreamID:        invalidStreamID,
		logger:             logger,
		qlogger:            qlogger,
	}
	c.goAwayCtx, c.goAwayCancel = context.WithCancel(context.Background())
	if maxResponseHeaderBytes <= 0 {
		maxResponseHeaderBytes = defaultMaxResponseHeaderBytes
	}
	c.requestWriter = newRequestWriter()
	c.rawConn = newRawConn(
		conn,
		enableDatagrams,
		maxResponseHeaderBytes,
		c.onStreamsEmpty,
		c.handleControlStream,
		qlogger,
		c.logger,
	)
	if browser != nil {
		b, err := newBrowserConn(conn, browser, maxResponseHeaderBytes)
		if err != nil {
			conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "")
			b = &browserConn{Browser: browser} // never used: no stream can be opened
		} else if remembered != nil {
			b.useRemembered(*remembered)
		}
		b.remember = remember
		c.rawConn.browser = b
		c.requestWriter.browser = b
		return c
	}
	// send the SETTINGs frame, using 0-RTT data, if possible
	go func() {
		_, err := c.rawConn.openControlStream(&settingsFrame{
			Datagram:            enableDatagrams,
			Other:               additionalSettings,
			MaxFieldSectionSize: int64(maxResponseHeaderBytes),
		})
		if err != nil {
			if c.logger != nil {
				c.logger.Debug("setting up connection failed", "error", err)
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "")
			return
		}
	}()
	return c
}

// OpenRequestStream opens a new request stream on the HTTP/3 connection.
func (c *ClientConn) OpenRequestStream(ctx context.Context) (*RequestStream, error) {
	return c.openRequestStream(ctx, nil)
}

func (c *ClientConn) openRequestStream(ctx context.Context, reqDone chan<- struct{}) (*RequestStream, error) {
	// RFC 9114 Section 5.2 prohibits opening any new request streams after GOAWAY.
	// The stream ID only identifies requests that were already in flight and might still be processed.
	if c.goAwayCtx.Err() != nil {
		return nil, errGoAway
	}

	openCtx, cancel := context.WithCancelCause(ctx)
	// A request blocked in OpenStreamSync has no request stream yet, so it is not in flight.
	stop := context.AfterFunc(c.goAwayCtx, func() { cancel(errGoAway) })
	str, err := c.conn.OpenStreamSync(openCtx)
	stop()
	cancel(nil)
	if err != nil {
		if context.Cause(openCtx) == errGoAway {
			return nil, errGoAway
		}
		return nil, maybeReplaceError(err)
	}

	// Check again in case GOAWAY raced with OpenStreamSync.
	if c.goAwayCtx.Err() != nil {
		str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return nil, errGoAway
	}

	hstr := c.rawConn.TrackStream(str)
	trace := httptrace.ContextClientTrace(ctx)
	return newRequestStream(
		newStream(hstr, c.rawConn, trace, c.qlogger),
		c.rawConn,
		c.requestWriter,
		reqDone,
		c.disableCompression,
	), nil
}

func (c *ClientConn) handleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

func (c *ClientConn) handleControlStream(str *quic.ReceiveStream, fp *frameParser) {
	for {
		f, err := fp.ParseNext(c.qlogger)
		if err != nil {
			if errors.Is(err, errPriorityUpdateForPush) {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
				return
			}
			_, isStreamError := errors.AsType[*quic.StreamError](err)
			if err == io.EOF || isStreamError {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
				return
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
			return
		}
		// GOAWAY is the only frame allowed at this point:
		// * unexpected frames are ignored by the frame parser
		// * we don't support any extension that might add support for more frames
		goaway, ok := f.(*goAwayFrame)
		if !ok {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return
		}
		if goaway.StreamID%4 != 0 { // client-initiated, bidirectional streams
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		c.streamMx.Lock()
		// the server is not allowed to increase the Stream ID in subsequent GOAWAY frames
		if c.maxStreamID != invalidStreamID && goaway.StreamID > c.maxStreamID {
			c.streamMx.Unlock()
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		c.maxStreamID = goaway.StreamID
		c.goAwayCancel()
		c.streamMx.Unlock()

		hasActiveStreams := c.rawConn.HasActiveStreams()
		// immediately close the connection if there are currently no active requests
		if !hasActiveStreams {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
			return
		}
	}
}

func (c *ClientConn) onStreamsEmpty() {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	// The server is performing a graceful shutdown.
	if c.maxStreamID != invalidStreamID {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
	}
}

func (c *ClientConn) hasActiveStreams() bool {
	return c.rawConn.HasActiveStreams()
}

// RoundTrip executes a request and returns a response
func (c *ClientConn) RoundTrip(req *http.Request) (*http.Response, error) {
	rsp, err := c.roundTrip(req)
	if err != nil && req.Context().Err() != nil {
		// if the context was canceled, return the context cancellation error
		err = req.Context().Err()
	}
	return rsp, err
}

// sendsEarly reports whether a request goes out as 0-RTT data if possible. Browsers
// do that for methods that are safe to replay.
func (c *ClientConn) sendsEarly(req *http.Request) bool {
	return c.rawConn.browser != nil && (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		(req.Body == nil || req.Body == http.NoBody)
}

func (c *ClientConn) roundTrip(req *http.Request) (*http.Response, error) {
	// Immediately send out this request, if this is a 0-RTT request.
	switch req.Method {
	case MethodGet0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodGet
	case MethodHead0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodHead
	default:
		if c.sendsEarly(req) {
			break
		}
		// wait for the handshake to complete
		select {
		case <-c.conn.HandshakeComplete():
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}

	// Don't open a stream for an Extended CONNECT request the server didn't enable.
	if isExtendedConnectRequest(req) {
		if err := c.rawConn.WaitForExtendedConnect(req.Context()); err != nil {
			return nil, err
		}
	}

	c.rawConn.AddQlogProducer()
	defer c.rawConn.RemoveQlogProducer()

	written := func() {}
	if b := c.rawConn.browser; b != nil && b.turn != nil {
		written = b.takeTurn(req.Context(), c.conn)
		defer written()
	}
	reqDone := make(chan struct{})
	str, err := c.openRequestStream(req.Context(), reqDone)
	if err != nil {
		return nil, &errConnUnusable{e: err}
	}

	// Request Cancellation:
	// This go routine keeps running even after RoundTripOpt() returns.
	// It is shut down when the application is done processing the body.
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-req.Context().Done():
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
			str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		case <-reqDone:
		}
	}()

	rsp, err := c.doRequest(req, str, written)
	if err != nil { // if any error occurred
		close(reqDone)
		<-done
		return nil, err
	}
	return rsp, nil
}

// ReceivedSettings returns a channel that is closed once the server's HTTP/3 settings were received.
// The settings can be obtained from [ClientConn.Settings] after the channel is closed.
func (c *ClientConn) ReceivedSettings() <-chan struct{} {
	return c.rawConn.ReceivedSettings()
}

// Settings returns the HTTP/3 settings for this connection.
// It is only valid to call this method after the channel returned by [ClientConn.ReceivedSettings] is closed.
func (c *ClientConn) Settings() *Settings {
	return c.rawConn.Settings()
}

// CloseWithError closes the connection with the given error code and message.
// It is invalid to call this function after the connection was closed.
func (c *ClientConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	return c.conn.CloseWithError(code, msg)
}

// Context returns a context that is cancelled when the connection is closed.
func (c *ClientConn) Context() context.Context {
	return c.conn.Context()
}

// LocalAddr returns the local address of the underlying QUIC connection.
func (c *ClientConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the underlying QUIC connection.
func (c *ClientConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// cancelingReader reads from the io.Reader.
// It cancels writing on the stream if any error other than io.EOF occurs.
type cancelingReader struct {
	r   io.Reader
	str *RequestStream
}

func (r *cancelingReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err != nil && err != io.EOF {
		r.str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
	}
	return n, err
}

// uncorkingBody uncorks when it is read again, so after its first part has been written.
type uncorkingBody struct {
	io.ReadCloser
	uncork func()
	begun  bool
}

func (b *uncorkingBody) Read(p []byte) (int, error) {
	if b.begun {
		b.uncork()
	}
	b.begun = true
	return b.ReadCloser.Read(p)
}

func (c *ClientConn) sendRequestBody(str *RequestStream, body io.ReadCloser, contentLength int64) error {
	defer body.Close()
	buf := make([]byte, bodyCopyBufferSize)
	sr := &cancelingReader{str: str, r: body}
	if contentLength == -1 {
		_, err := io.CopyBuffer(str, sr, buf)
		return err
	}

	// make sure we don't send more bytes than the content length
	n, err := io.CopyBuffer(str, io.LimitReader(sr, contentLength), buf)
	if err != nil {
		return err
	}
	var extra int64
	extra, err = io.CopyBuffer(io.Discard, sr, buf)
	n += extra
	if n > contentLength {
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return fmt.Errorf("http: ContentLength=%d with Body length %d", contentLength, n)
	}
	return err
}

// doRequest calls written as soon as another request may follow.
func (c *ClientConn) doRequest(req *http.Request, str *RequestStream, written func()) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	var sendingReqFailed bool
	uncork := func() {}
	if c.rawConn.browser != nil {
		release := c.conn.Cork()
		uncork = func() {
			release()
			written()
		}
		defer uncork()
		if req.Body != nil && req.Body != http.NoBody && req.ContentLength > 0 && len(req.Trailer) == 0 {
			return c.doBrowserUpload(req, str, uncork)
		}
	}
	if err := str.sendRequestHeader(req); err != nil {
		traceWroteRequest(trace, err)
		if c.logger != nil {
			c.logger.Debug("error writing request", "error", err)
		}
		sendingReqFailed = true
	}
	if !sendingReqFailed {
		if req.Body == nil || req.Body == http.NoBody {
			traceWroteRequest(trace, nil)
			str.Close()
			uncork()
		} else {
			// send the request body asynchronously
			go func() {
				defer str.Close()
				defer uncork()
				contentLength := int64(-1)
				// According to the documentation for http.Request.ContentLength,
				// a value of 0 with a non-nil Body is also treated as unknown content length.
				if req.ContentLength > 0 {
					contentLength = req.ContentLength
				}
				err := c.sendRequestBody(str, &uncorkingBody{ReadCloser: req.Body, uncork: uncork}, contentLength)
				traceWroteRequest(trace, err)
				if err != nil {
					if c.logger != nil {
						c.logger.Debug("error writing request", "error", err)
					}
					return
				}

				if len(req.Trailer) > 0 {
					if err := str.sendRequestTrailer(req); err != nil {
						if c.logger != nil {
							c.logger.Debug("error writing trailers", "error", err)
						}
					}
				}
			}()
		}
	}

	return c.readResponse(req, str)
}

// doBrowserUpload sends a request with a body of known size like Chromium does: the
// header, a single DATA frame and the first part of the body form one write.
func (c *ClientConn) doBrowserUpload(req *http.Request, str *RequestStream, uncork func()) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	str.prefix = new(bytes.Buffer)
	if err := str.sendRequestHeader(req); err != nil {
		traceWroteRequest(trace, err)
		return nil, err
	}
	go func() {
		defer str.Close()
		defer req.Body.Close()
		err := c.upload(req, str, uncork)
		traceWroteRequest(trace, err)
		if err != nil {
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
			if c.logger != nil {
				c.logger.Debug("error writing request", "error", err)
			}
		}
	}()
	return c.readResponse(req, str)
}

func (c *ClientConn) upload(req *http.Request, str *RequestStream, uncork func()) error {
	const chunkSize = 256 << 10
	type chunk struct {
		data []byte
		err  error
	}
	buf := make([]byte, min(req.ContentLength, chunkSize))
	type result struct {
		n   int
		err error
	}
	results := make(chan result, 1)
	var pending bool // a Read into buf[start:] goes on
	var start int
	var total int64
	read := func() chunk {
		begin, n := start, start
		start = 0
		for {
			if !pending {
				pending = true
				go func(b []byte) {
					n, err := req.Body.Read(b)
					results <- result{n, err}
				}(buf[n:])
			}
			var r result
			if n == begin {
				r = <-results
			} else {
				select {
				case r = <-results:
				case <-time.After(10 * time.Millisecond): // the rest may depend on the response
					start = n
					return chunk{buf[begin:n], nil}
				}
			}
			pending = false
			n += r.n
			total += int64(r.n)
			if r.err == io.EOF {
				r.err = nil // the length tells whether anything is missing
				if n == begin {
					r.err = io.ErrUnexpectedEOF
				}
				return chunk{buf[begin:n], r.err}
			}
			if r.err != nil || n == len(buf) || total >= req.ContentLength {
				return chunk{buf[begin:n], r.err}
			}
		}
	}
	first := make(chan chunk, 1)
	go func() { first <- read() }()
	timer := time.NewTimer(10 * time.Millisecond)
	defer timer.Stop()
	head := (&dataFrame{Length: uint64(req.ContentLength)}).Append(str.prefix.Bytes())
	var next chunk
	select {
	case next = <-first:
	case <-timer.C:
		// The body may depend on the response, so the header must not wait for it.
		if _, err := str.str.writeUnframed(head); err != nil {
			return err
		}
		uncork()
		head = nil
		next = <-first
	}
	remaining := req.ContentLength
	var longer chan bool // whether the body goes on after its announced length
	for {
		if next.err != nil {
			return next.err
		}
		if remaining -= int64(len(next.data)); remaining < 0 {
			return fmt.Errorf("http: ContentLength=%d with a longer Body", req.ContentLength)
		}
		data := next.data
		if len(head) > 0 {
			data = append(head, data...)
			head = nil
		}
		if remaining == 0 {
			longer = make(chan bool, 1)
			go func() {
				n, _ := io.ReadFull(req.Body, make([]byte, 1))
				longer <- n > 0
			}()
			timer.Reset(10 * time.Millisecond)
			select {
			case is := <-longer:
				if is {
					return fmt.Errorf("http: ContentLength=%d with a longer Body", req.ContentLength)
				}
				longer <- false
			case <-timer.C: // the body might end only after the response
			}
		}
		const small = 1000 // fits into a packet along with everything before it
		if len(data) > small || remaining > 0 {
			uncork()
		}
		if remaining == 0 {
			// The last packet with data also ends the stream.
			if _, err := str.str.QUICStream().WriteAndClose(data); err != nil {
				return maybeReplaceError(err)
			}
			uncork()
			return str.Close() // it is too late to fail, and the body might never end
		}
		if _, err := str.str.writeUnframed(data); err != nil {
			return err
		}
		next = read()
	}
}

// readResponse reads the final response header.
func (c *ClientConn) readResponse(req *http.Request, str *RequestStream) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	// copy from net/http: support 1xx responses
	var num1xx int // number of informational 1xx headers received
	var res *http.Response
	for {
		var err error
		res, err = str.ReadResponse()
		if err != nil {
			return nil, err
		}
		resCode := res.StatusCode
		if 100 <= resCode && resCode <= 199 {
			num1xx++
			if num1xx > max1xxResponses {
				str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				str.CancelWrite(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				return nil, errors.New("http3: too many 1xx informational responses")
			}
			traceGot1xxResponse(trace, resCode, textproto.MIMEHeader(res.Header))
			if resCode == http.StatusContinue {
				traceGot100Continue(trace)
			}
			continue
		}
		break
	}
	connState := c.conn.ConnectionState().TLS.Standard()
	res.TLS = &connState
	res.Request = req
	return res, nil
}

// RawClientConn is a low-level HTTP/3 client connection.
// It allows the application to take control of the stream accept loops,
// giving the application the ability to handle streams originating from the server.
type RawClientConn struct {
	*ClientConn
}

// HandleUnidirectionalStream handles an incoming unidirectional stream.
func (c *RawClientConn) HandleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

// HandleBidirectionalStream handles an incoming bidirectional stream.
func (c *ClientConn) HandleBidirectionalStream(str *quic.Stream) {
	// According to RFC 9114, the server is not allowed to open bidirectional streams.
	c.rawConn.CloseWithError(
		quic.ApplicationErrorCode(ErrCodeStreamCreationError),
		fmt.Sprintf("server opened bidirectional stream %d", str.StreamID()),
	)
}
