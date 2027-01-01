package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ==========================================
// THE RUNNING SCAN, SEEN FROM THE DASHBOARD
// ==========================================
//
// A scan used to write straight to the browser page that started it. A refresh
// closed that connection: the scan went on, but no page showed its findings or
// could stop it. Now the scan writes here, and every page that opens reads it
// from the first finding on. Server mode has its own version (server.Queue).

// liveScan is the running scan, or the last one.
type liveScan struct {
	query    url.Values // can hold a login: never sent to a page
	targets  []string
	template bool // started on the Scan Templates page
	started  time.Time

	mu       sync.Mutex
	header   http.Header
	scanID   string
	frames   []string
	stopped  bool // by the user
	finished bool
	ended    time.Time
	changed  chan struct{} // closed when something above changes
}

var (
	liveMu   sync.Mutex
	lastScan *liveScan
)

func currentLiveScan() *liveScan {
	liveMu.Lock()
	defer liveMu.Unlock()
	return lastScan
}

// startLiveScan runs a scan. One that still runs is stopped first, and the new
// one begins when it has saved its results.
func startLiveScan(q url.Values) *liveScan {
	l := &liveScan{query: q, template: q.Get("customTemplates") != "", started: time.Now(), header: http.Header{}, changed: make(chan struct{})}
	targets := q.Get("targets")
	if targets == "" {
		targets = q.Get("target")
	}
	for _, t := range strings.Split(targets, ",") {
		if t = strings.TrimSpace(t); t != "" {
			l.targets = append(l.targets, t)
		}
	}

	liveMu.Lock()
	old := lastScan
	lastScan = l
	liveMu.Unlock()

	go func() {
		defer l.finish()
		defer func() {
			if p := recover(); p != nil {
				fmt.Printf("[!] Scan handler panic: %v\n", p)
				l.frame(`{"Status": "ERROR", "Message": "The scan ended in an error inside DORM. The details are in the DORM window."}`)
			}
		}()
		if old != nil {
			old.stop()
			old.wait(time.Minute)
		}
		if l.isStopped() {
			return
		}
		forgetLastScan()
		handleScan(l, &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/scan", RawQuery: q.Encode()}, Header: http.Header{}})
	}()
	return l
}

// The scan handler's http.ResponseWriter.
func (l *liveScan) Header() http.Header { return l.header }
func (l *liveScan) WriteHeader(int)     {}
func (l *liveScan) Flush()              {}

// Write takes one event; the handler writes each with a single call.
func (l *liveScan) Write(p []byte) (int, error) {
	if data, ok := bytes.CutPrefix(p, []byte("data: ")); ok {
		l.frame(string(bytes.TrimRight(data, "\n")))
	}
	return len(p), nil
}

func (l *liveScan) frame(data string) {
	var f struct{ Status, ScanID string }
	_ = json.Unmarshal([]byte(data), &f)
	if f.Status == "DONE" || f.Status == "CRAWLING_DOM" {
		return // DONE goes out once the record is saved; stream keeps the connection alive itself
	}
	l.mu.Lock()
	stop := false
	if f.Status == "STARTED" {
		l.scanID = f.ScanID
		stop = l.stopped // stopped before the scan could be
	}
	l.frames = append(l.frames, data)
	l.notify()
	l.mu.Unlock()
	if stop {
		cancelActiveScan()
	}
}

// notify wakes the streams. l.mu is held.
func (l *liveScan) notify() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *liveScan) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		l.frames = append(l.frames, `{"Status": "STOPPED"}`)
	}
	l.frames = append(l.frames, `{"Status": "DONE"}`)
	l.finished, l.ended, l.query = true, time.Now(), nil
	l.notify()
}

func (l *liveScan) isStopped() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stopped
}

// stop ends the scan. It reports false if it had ended already.
func (l *liveScan) stop() bool {
	l.mu.Lock()
	running, begun := !l.finished, l.scanID != ""
	if running {
		l.stopped = true
	}
	l.mu.Unlock()
	if running && begun {
		cancelActiveScan()
	}
	return running
}

// wait returns when the scan has ended, or after limit.
func (l *liveScan) wait(limit time.Duration) {
	timeout := time.After(limit)
	for {
		l.mu.Lock()
		finished, changed := l.finished, l.changed
		l.mu.Unlock()
		if finished {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			return
		}
	}
}

// handleStartScan is GET /scan: it starts a scan and streams it.
func handleStartScan(w http.ResponseWriter, r *http.Request) {
	startLiveScan(r.URL.Query()).stream(w, r)
}

// handleLiveScan is GET /api/scan/live: what a page needs to show the running
// scan, or the last one. {} = none since DORM started.
func handleLiveScan(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	l := currentLiveScan()
	if l == nil {
		_, _ = w.Write([]byte("{}"))
		return
	}
	l.mu.Lock()
	until := time.Now()
	if l.finished {
		until = l.ended
	}
	out := map[string]any{
		"targets": l.targets, "template": l.template, "scanID": l.scanID,
		"running": !l.finished, "stopping": l.stopped && !l.finished,
		"elapsed": int(until.Sub(l.started).Seconds()),
	}
	l.mu.Unlock()
	_ = json.NewEncoder(w).Encode(out)
}

// handleLiveScanStream is GET /api/scan/live/stream: the same scan's events
// from the first one on.
func handleLiveScanStream(w http.ResponseWriter, r *http.Request) {
	l := currentLiveScan()
	if l == nil {
		http.Error(w, "no scan", http.StatusNotFound)
		return
	}
	l.stream(w, r)
}

// stream sends the scan's events until it ends or the page leaves, which does
// not touch the scan.
func (l *liveScan) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	beat := time.NewTicker(10 * time.Second)
	defer beat.Stop()
	sent := 0
	for {
		l.mu.Lock()
		batch := l.frames[sent:len(l.frames):len(l.frames)]
		sent = len(l.frames)
		finished, changed := l.finished, l.changed
		l.mu.Unlock()
		if len(batch) > 0 {
			var b strings.Builder
			for _, f := range batch {
				b.WriteString("data: " + f + "\n\n")
			}
			if _, err := w.Write([]byte(b.String())); err != nil {
				return
			}
			flusher.Flush()
			continue
		}
		if finished {
			return
		}
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := w.Write([]byte(": heartbeat\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
