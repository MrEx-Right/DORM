package main

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"time"

	"DORM/models"
	"DORM/traffic"
)

// The scan's plugins share one limit of requests in flight per host. Each
// plugin run has a limit of its own (Settings page), but 30 runs together
// sent up to 100 requests at once: a small server, or a slow line, answered
// a part of them after the 10-second timeout and the plugins took that for
// "nothing found".
//
// The limit follows the target. Quick answers raise it, slow ones and lost
// requests lower it.
const (
	limitStart = 16
	limitMin   = 4
	limitMax   = scanConnsPerHost

	quickAnswer = time.Second     // the target has room for more
	slowAnswer  = 3 * time.Second // it is filling up: lower the limit before requests time out
	slowShare   = 10              // one slow answer in this many is a target filling up, a few among thousands are not
	limitPause  = 3 * time.Second // between two cuts: requests sent before a cut say nothing about it

	// A host that has answered none of this many requests in a row, at the
	// lowest limit, is down or blocks the scan. Sending less does not help
	// then, it only makes the scan longer, so the limit is off until the
	// next answer.
	silentAfter = 40
)

// hostLimiter holds the limits of one scan.
type hostLimiter struct {
	mu    sync.Mutex
	hosts map[string]*hostLimit
}

func (l *hostLimiter) host(name string) *hostLimit {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := l.hosts[name]
	if h == nil {
		if l.hosts == nil {
			l.hosts = map[string]*hostLimit{}
		}
		h = &hostLimit{limit: limitStart, inFlight: map[uint64]int{}}
		l.hosts[name] = h
	}
	return h
}

// hostLimit is the limit of one host, all its ports together: they are
// mostly one machine.
type hostLimit struct {
	mu       sync.Mutex
	limit    float64
	total    int            // requests in flight
	inFlight map[uint64]int // the same per plugin run
	queue    []*limitWaiter // in order of arrival
	lastCut  time.Time
	lost     int // requests in a row without an answer

	seen, slow int // the latest answers, and how many of them were slow
}

type limitWaiter struct {
	run   uint64
	ready chan struct{} // closed when the slot is given
}

// acquire waits for a slot. It returns ctx's error if ctx ends first.
func (h *hostLimit) acquire(ctx context.Context, run uint64) error {
	h.mu.Lock()
	if len(h.queue) == 0 && h.hasRoom() {
		h.take(run)
		h.mu.Unlock()
		return nil
	}
	w := &limitWaiter{run: run, ready: make(chan struct{})}
	h.queue = append(h.queue, w)
	h.mu.Unlock()

	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, q := range h.queue {
		if q == w {
			h.queue = append(h.queue[:i], h.queue[i+1:]...)
			return ctx.Err()
		}
	}
	h.put(run) // the slot came at the same moment
	return ctx.Err()
}

// enter takes a slot without waiting (models.Unqueued).
func (h *hostLimit) enter(run uint64) {
	h.mu.Lock()
	h.take(run)
	h.mu.Unlock()
}

func (h *hostLimit) release(run uint64) {
	h.mu.Lock()
	h.put(run)
	h.mu.Unlock()
}

func (h *hostLimit) hasRoom() bool {
	return h.total < int(h.limit) || h.silent() && h.total < limitMax
}

func (h *hostLimit) silent() bool { return h.lost >= silentAfter && h.limit <= limitMin }

func (h *hostLimit) take(run uint64) {
	h.total++
	h.inFlight[run]++
}

func (h *hostLimit) put(run uint64) {
	h.total--
	if h.inFlight[run]--; h.inFlight[run] <= 0 {
		delete(h.inFlight, run)
	}
	h.next()
}

// next gives free slots away: to the run with the fewest requests in flight,
// the longest waiting first. A quick check with a single request does not
// queue behind the thousands of a payload engine.
func (h *hostLimit) next() {
	for len(h.queue) > 0 && h.hasRoom() {
		best := 0
		for i, w := range h.queue {
			if h.inFlight[w.run] < h.inFlight[h.queue[best].run] {
				best = i
			}
		}
		w := h.queue[best]
		h.queue = append(h.queue[:best], h.queue[best+1:]...)
		h.take(w.run)
		close(w.ready)
	}
}

// answered adjusts the limit to an answer that took d.
func (h *hostLimit) answered(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lost = 0
	if h.seen >= 10*slowShare { // judge by the latest answers
		h.seen, h.slow = h.seen/2, h.slow/2
	}
	h.seen++
	switch {
	case d >= slowAnswer:
		h.slow++
		if h.slow*slowShare >= h.seen {
			h.cut(0.8)
		}
	case d <= quickAnswer && (len(h.queue) > 0 || h.total >= int(h.limit)):
		h.limit = math.Min(h.limit+1/h.limit, limitMax) // one more per round of answers
		h.next()
	}
}

// noAnswer adjusts the limit to a request that timed out.
func (h *hostLimit) noAnswer() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lost++
	h.cut(0.6)
	h.next()
}

func (h *hostLimit) cut(f float64) {
	if time.Since(h.lastCut) < limitPause {
		return
	}
	h.lastCut = time.Now()
	h.limit = math.Max(h.limit*f, limitMin)
}

// runStats counts a plugin run's requests to the scan's targets, and those
// that got no answer.
type runStats struct {
	mu         sync.Mutex
	sent, lost int
}

func (s *runStats) add(lost bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent++
	if lost {
		s.lost++
	}
}

func (s *runStats) counts() (sent, lost int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent, s.lost
}

// send passes req on through the host's limit.
func (urt *UARoundTripper) send(req *http.Request, inspect func(*http.Response, []byte)) (*http.Response, error) {
	if urt.Limiter == nil {
		return traffic.RoundTrip(urt.Proxied, req, urt.Source, inspect)
	}
	h, run := urt.Limiter.host(asciiHost(req.URL.Hostname())), urt.Source.Run
	unqueued := models.IsUnqueued(req)
	if unqueued {
		h.enter(run)
	} else {
		// Waiting for a slot is not the target being slow.
		clock := models.RequestClockFrom(req.Context())
		if !clock.Pause() {
			return nil, req.Context().Err()
		}
		if err := h.acquire(req.Context(), run); err != nil {
			return nil, err
		}
		clock.Resume()
		if urt.refused() { // the scan ended, or the run was abandoned, meanwhile
			h.release(run)
			return nil, errScanClosed
		}
	}
	var once sync.Once
	release := func() { once.Do(func() { h.release(run) }) }

	var stats *runStats // the run's own targets only
	if urt.Login != nil && urt.Login.allowed(req.URL.Hostname()) {
		stats = urt.Stats
	}
	start := time.Now()
	resp, err := traffic.RoundTrip(urt.Proxied, req, urt.Source, inspect)
	if err != nil {
		release()
		if context.Cause(req.Context()) != context.Canceled { // not given up by the plugin itself
			stats.add(true)
			if !unqueued && models.IsTimeout(req.Context(), err) {
				h.noAnswer()
			}
		}
		return resp, err
	}
	stats.add(false)
	if !unqueued { // a payload that makes the target sleep says nothing about its load
		h.answered(time.Since(start))
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		release()
		return resp, nil
	}
	// The slot is free when the body is read or closed, or, for a caller
	// that does neither, when the request's time is up.
	stop := context.AfterFunc(req.Context(), release)
	resp.Body = &limitedBody{ReadCloser: resp.Body, release: func() { stop(); release() }}
	return resp, nil
}

// Connect opens a raw connection in one of the host's slots. The slot is for
// opening it only: a plugin may hold several connections and send HTTP
// requests meanwhile, and runs waiting for each other's slots would never
// end.
func (j *jobRoute) Connect(ctx context.Context, address string, dial func() (net.Conn, error)) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	host = asciiHost(host)
	h := j.limiter.host(host)
	if err := h.acquire(ctx, j.run); err != nil {
		return nil, err
	}
	defer h.release(j.run)
	if j.Done() {
		return nil, models.ErrRunDone
	}
	c, err := dial()
	if ctx.Err() == nil && j.login.allowed(host) {
		// A refused connection or handshake is an answer.
		lost := err != nil && models.IsTimeout(ctx, err)
		j.stats.add(lost)
		if lost {
			h.noAnswer()
		}
	}
	return c, err
}

type limitedBody struct {
	io.ReadCloser
	release func()
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.release()
	}
	return n, err
}

func (b *limitedBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}
