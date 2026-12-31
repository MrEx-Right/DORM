package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"
)

// inspectBody is the most of an answer's body handed to an inspector.
const inspectBody = 5 << 20

// RoundTrip sends req through rt and records it. inspect, if not nil, gets
// each answer with the part of its body that was read (up to 5 MB), whether
// or not recording is on.
//
// The answer reaches the caller as rt returned it: its body is copied while
// the caller reads it, never read ahead, so recording changes neither the
// timing nor the traffic. What a plugin does not read is not recorded.
func RoundTrip(rt http.RoundTripper, req *http.Request, src Source, inspect func(resp *http.Response, body []byte)) (*http.Response, error) {
	x := begin(req, src)
	out := req
	if x != nil {
		out = x.trace(req)
	}
	start := time.Now()
	resp, err := rt.RoundTrip(out)
	if x != nil {
		x.sent(out, start, resp, err)
	}
	if err != nil {
		return resp, err
	}

	b := &body{x: x, resp: resp, inspect: inspect, start: start, limit: MaxBody + 1}
	if inspect != nil {
		b.limit = inspectBody
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == http.NoBody || resp.Body == nil {
		b.eof = true
		b.finish()
		return resp, nil
	}
	if x == nil && inspect == nil {
		return resp, nil
	}
	b.rc = resp.Body
	resp.Body = b
	return resp, nil
}

// exchange is a request being recorded.
type exchange struct {
	id   uint64
	body *bodyCopy // the request's body, when it cannot be read a second time

	mu      sync.Mutex // the transport calls the trace from its own goroutines
	headers [][2]string
	remote  string
}

func begin(req *http.Request, src Source) *exchange {
	id := add(Row{
		Time:   time.Now(),
		Plugin: src.Plugin,
		Run:    src.Run,
		Method: strings.Clone(req.Method),
		URL:    clip(req.URL.String(), maxListURL),
		Host:   strings.Clone(req.URL.Host),
		State:  StateWaiting,
	})
	if id == 0 {
		return nil
	}
	return &exchange{id: id}
}

// trace returns req with hooks that note the headers as they are written,
// with those the transport adds (Host, Content-Length, Accept-Encoding).
func (x *exchange) trace(req *http.Request) *http.Request {
	out := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		// Also called when the transport tries again on a new connection.
		GotConn: func(c httptrace.GotConnInfo) {
			x.mu.Lock()
			x.headers = nil
			x.remote = c.Conn.RemoteAddr().String()
			x.mu.Unlock()
		},
		WroteHeaderField: func(k string, vs []string) {
			x.mu.Lock()
			for _, v := range vs {
				x.headers = append(x.headers, [2]string{k, v})
			}
			x.mu.Unlock()
		},
	}))
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		x.body = &bodyCopy{rc: req.Body}
		out.Body = x.body
	}
	return out
}

// sent records the request as it went out, and the answer's headers or err.
func (x *exchange) sent(req *http.Request, start time.Time, resp *http.Response, err error) {
	ms := time.Since(start).Milliseconds()
	m := Message{Line: req.Method + " " + req.URL.RequestURI() + " HTTP/1.1"}
	x.mu.Lock()
	m.Headers = slices.Clone(x.headers)
	x.mu.Unlock()
	if len(m.Headers) == 0 { // never written: no connection
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}
		m.Headers = append([][2]string{{"Host", host}}, sorted(req.Header)...)
	}
	var sent []byte
	if x.body != nil {
		sent, m.Size = x.body.read()
	} else if req.GetBody != nil {
		if rc, e := req.GetBody(); e == nil {
			sent, _ = io.ReadAll(io.LimitReader(rc, MaxBody+1))
			_ = rc.Close()
			m.Size = max(req.ContentLength, int64(len(sent)))
		}
	}
	r := disk.putMessage(m, sent)

	reason := ""
	if err != nil {
		reason = err.Error()
		if c := context.Cause(req.Context()); c != nil && c != context.Canceled {
			reason = c.Error() // "request timed out", not "context canceled"
		}
		reason = clip(reason, maxListURL)
	}
	update(x.id, func(row *Row) {
		row.req, row.Millis = r, ms
		if err != nil {
			row.State, row.Error = StateFailed, reason
			return
		}
		row.State, row.Status, row.Type = StateReceiving, resp.StatusCode, clip(mediaType(resp.Header), 100)
	})
}

// sorted lists h by name: Go does not keep the order headers arrived in.
func sorted(h http.Header) [][2]string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([][2]string, 0, len(h))
	for _, k := range names {
		for _, v := range h[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

// bodyCopy keeps the start of a request body while the transport reads it.
type bodyCopy struct {
	rc  io.ReadCloser
	mu  sync.Mutex
	buf bytes.Buffer
	n   int64
}

func (b *bodyCopy) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.mu.Lock()
	b.n += int64(n)
	if room := MaxBody + 1 - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(n, room)])
	}
	b.mu.Unlock()
	return n, err
}

func (b *bodyCopy) Close() error { return b.rc.Close() }

func (b *bodyCopy) read() ([]byte, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes()), b.n
}

// body copies an answer's body as the caller reads it. The exchange is
// complete when the caller reaches its end or closes it.
type body struct {
	rc      io.ReadCloser
	x       *exchange // nil when not recorded
	resp    *http.Response
	inspect func(*http.Response, []byte)
	start   time.Time
	limit   int

	mu   sync.Mutex // Close may come from another goroutine than Read
	buf  bytes.Buffer
	n    int64
	eof  bool
	err  error
	done bool
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.mu.Lock()
	if !b.done {
		b.n += int64(n)
		if room := b.limit - b.buf.Len(); room > 0 {
			b.buf.Write(p[:min(n, room)])
		}
		if err == io.EOF {
			b.eof = true
		} else if err != nil {
			b.err = err
		}
	}
	b.mu.Unlock()
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *body) Close() error {
	err := b.rc.Close()
	b.finish()
	return err
}

func (b *body) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return
	}
	b.done = true
	data, unpacked := b.buf.Bytes(), b.resp.Uncompressed
	size := b.n
	// Go unpacks gzip only when it asked for it; a caller that sent its own
	// Accept-Encoding (every client of the proxy on 8081) gets it packed.
	if !unpacked && strings.EqualFold(b.resp.Header.Get("Content-Encoding"), "gzip") {
		if plain := gunzip(data, b.limit); len(plain) > 0 {
			data, unpacked, size = plain, true, int64(len(plain))
		}
	}
	if b.inspect != nil {
		b.inspect(b.resp, data)
	}
	if b.x != nil {
		m := Message{
			Line:       b.resp.Proto + " " + b.resp.Status,
			Headers:    sorted(b.resp.Header),
			Size:       size,
			Unfinished: !b.eof && b.err == nil && b.n != b.resp.ContentLength,
			Unpacked:   unpacked,
			Millis:     time.Since(b.start).Milliseconds(),
		}
		if b.err != nil {
			m.Error = b.err.Error()
		}
		b.x.mu.Lock()
		m.Remote = b.x.remote
		b.x.mu.Unlock()
		r := disk.putMessage(m, data)
		update(b.x.id, func(row *Row) {
			row.resp, row.Size, row.State = r, size, StateDone
		})
	}
	b.buf = bytes.Buffer{}
}

// gunzip unpacks at most limit bytes of b, which may be cut off.
func gunzip(b []byte, limit int) []byte {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(z, int64(limit)))
	return out
}

// Tunnel records a CONNECT to host, whose content is encrypted. Call done
// with the bytes received when it ends, or with the error that prevented it.
func Tunnel(host string, src Source) (done func(received int64, err error)) {
	start := time.Now()
	id := add(Row{Time: start, Plugin: src.Plugin, Run: src.Run, Method: http.MethodConnect, URL: clip(host, maxListURL), Host: clip(host, maxListURL), State: StateReceiving})
	return func(received int64, err error) {
		update(id, func(row *Row) {
			row.State, row.Size, row.Millis = StateDone, received, time.Since(start).Milliseconds()
			if err != nil {
				row.State, row.Error = StateFailed, clip(err.Error(), maxListURL)
			}
		})
	}
}
