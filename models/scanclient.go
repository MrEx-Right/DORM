package models

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

// ScanRequestTimeout is how long one request on the scan route may take by
// default: from when it is sent to the end of its body, not counting the WAF
// Bypass delay in front of it.
const ScanRequestTimeout = 10 * time.Second

// NewScanClient returns a client on rt (a scan route transport) whose
// requests may take timeout each. Use it instead of http.Client.Timeout for
// anything on the scan route: Client.Timeout also counts the WAF Bypass
// delay the route waits before each request. With a 2-second delay and one
// redirect, 4 of a 10-second timeout went to waiting, and a site that needed
// 3 s per answer never answered in time: the plugin saw an error and
// reported nothing. Here the clock stops while the route waits.
//
// Each redirect hop gets its own timeout. followRedirects false returns the
// 3xx itself.
func NewScanClient(rt http.RoundTripper, timeout time.Duration, followRedirects bool) *http.Client {
	c := &http.Client{Transport: timedTransport{rt: rt, d: timeout}}
	if !followRedirects {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

// errRequestTimeout is the cause of a request stopped by its scan client's
// timeout.
var errRequestTimeout = timeoutError{}

type timeoutError struct{}

func (timeoutError) Error() string   { return "dorm: scan request timed out" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// timedTransport puts a RequestClock on each request and ends the request
// when the clock runs out. A transport below it that does not know the clock
// simply never pauses it: the request then gets a plain timeout.
type timedTransport struct {
	rt http.RoundTripper
	d  time.Duration
}

func (t timedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.d <= 0 {
		return t.rt.RoundTrip(req)
	}
	ctx, cancel := context.WithCancelCause(req.Context())
	clock := &RequestClock{left: t.d, started: time.Now()}
	clock.timer = time.AfterFunc(t.d, func() { cancel(errRequestTimeout) })
	end := func() {
		clock.stop()
		cancel(context.Canceled)
	}

	resp, err := t.rt.RoundTrip(req.WithContext(context.WithValue(ctx, requestClockKey{}, clock)))
	if err != nil {
		end()
		if context.Cause(ctx) == errRequestTimeout {
			return nil, errRequestTimeout
		}
		return nil, err
	}
	// The clock keeps running while the body is read, as Client.Timeout's
	// does; closing the body stops it.
	if rwc, ok := resp.Body.(io.ReadWriteCloser); ok { // 101 Switching Protocols
		resp.Body = &timedRWBody{ReadWriteCloser: rwc, end: end}
	} else {
		resp.Body = &timedBody{ReadCloser: resp.Body, end: end}
	}
	return resp, nil
}

type timedBody struct {
	io.ReadCloser
	once sync.Once
	end  func()
}

func (b *timedBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.end)
	return err
}

type timedRWBody struct {
	io.ReadWriteCloser
	once sync.Once
	end  func()
}

func (b *timedRWBody) Close() error {
	err := b.ReadWriteCloser.Close()
	b.once.Do(b.end)
	return err
}

type requestClockKey struct{}

// RequestClock is a scan request's timeout clock (NewScanClient). The scan
// route pauses it while it waits the WAF Bypass delay.
type RequestClock struct {
	mu      sync.Mutex
	timer   *time.Timer
	left    time.Duration // time left when the clock last stopped
	started time.Time     // when it last started running
	paused  bool
	stopped bool
}

// RequestClockFrom returns the clock of a request sent by a NewScanClient
// client, or nil.
func RequestClockFrom(ctx context.Context) *RequestClock {
	c, _ := ctx.Value(requestClockKey{}).(*RequestClock)
	return c
}

// Pause stops the clock. It returns false if the clock already ran out.
func (c *RequestClock) Pause() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || c.paused {
		return !c.stopped
	}
	if !c.timer.Stop() {
		return false // fired: the request is being cancelled
	}
	c.left -= time.Since(c.started)
	c.paused = true
	return true
}

// Resume starts the clock again with the time it had left.
func (c *RequestClock) Resume() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || !c.paused {
		return
	}
	c.paused = false
	c.started = time.Now()
	c.timer.Reset(max(c.left, 0))
}

func (c *RequestClock) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	c.timer.Stop()
}
