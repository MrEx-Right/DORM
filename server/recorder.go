package server

import (
	"bytes"
	"encoding/json"
	"net/http"
)

// recorder is the http.ResponseWriter DORM's /scan handler writes to when the
// queue runs it: it takes the place of the browser, and turns the event
// stream into the job's frames.
type recorder struct {
	l       *liveJob
	stop    func()
	started func(Job) // saves the job once its scan record is known
	header  http.Header
	buf     []byte
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(int)     {}
func (r *recorder) Flush()              {} // the handler needs an http.Flusher

// Write is never called concurrently: the handler has one serialized writer.
func (r *recorder) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	for {
		event, rest, ok := bytes.Cut(r.buf, []byte("\n\n"))
		if !ok {
			return len(p), nil
		}
		if data, ok := bytes.CutPrefix(event, []byte("data: ")); ok {
			r.frame(string(data))
		}
		r.buf = append([]byte(nil), rest...)
	}
}

func (r *recorder) frame(data string) {
	var f struct{ Status, ScanID, Message, Name string }
	if json.Unmarshal([]byte(data), &f) != nil {
		return
	}
	l := r.l
	l.mu.Lock()
	stop := false
	switch f.Status {
	case "DONE":
		// Sent before the scan's record is final; the queue sends its own
		// once it is.
		l.mu.Unlock()
		return
	case "CRAWLING_DOM":
		l.mu.Unlock()
		return // a keep-alive; every stream sends its own
	case "STARTED":
		l.job.ScanID = f.ScanID
		stop = l.cancelled // cancelled before the scan could be (Queue.stop)
	case "ERROR":
		l.job.Error = f.Message
	case "TIMEOUT", "UNANSWERED", "CRASHED", "HELD":
		l.timeouts = append(l.timeouts, json.RawMessage(data))
		l.unsaved = true
	case "":
		if f.Name != "" {
			l.findings = append(l.findings, json.RawMessage(data))
			l.unsaved = true
		}
	}
	l.frames = append(l.frames, data)
	job := l.job
	l.notify()
	l.mu.Unlock()
	if f.Status == "STARTED" {
		// At once, not when the job ends: if the server dies during the scan,
		// this is what still leads from the job to its findings.
		r.started(job)
	}
	if stop {
		r.stop()
	}
}
