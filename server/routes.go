package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/server-mode.js
var serverModeJS []byte

const heartbeatEvery = 15 * time.Second

var started = time.Now()

// routes puts the server's own routes in front of DORM's: /scan and /stop go
// through the queue, everything it does not name is DORM's.
func routes(d Deps, q *Queue, appDir string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", d.Routes)

	// The dashboard's files come from the app folder: the working directory
	// is the data folder.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { serveDashboard(w, appDir) })
	mux.Handle("GET /js/", noCache(http.StripPrefix("/js/", http.FileServer(http.Dir(filepath.Join(appDir, "web", "js"))))))
	mux.HandleFunc("GET /server/server-mode.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(serverModeJS)
	})

	mux.HandleFunc("/scan", q.handleScan) // any method: DORM's own would cancel the running scan
	mux.HandleFunc("/stop", q.handleStop)
	mux.HandleFunc("GET /api/server/jobs", q.handleJobs)
	mux.HandleFunc("POST /api/server/jobs", q.handleAdd)
	mux.HandleFunc("GET /api/server/jobs/{id}/stream", q.handleStream)
	mux.HandleFunc("POST /api/server/jobs/{id}/cancel", q.handleCancel)
	mux.HandleFunc("GET /healthz", q.handleHealth)
	return mux
}

func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		h.ServeHTTP(w, r)
	})
}

// serveDashboard sends DORM's dashboard page with the server mode script added.
func serveDashboard(w http.ResponseWriter, appDir string) {
	page, err := os.ReadFile(filepath.Join(appDir, "web", "dashboard.html"))
	if err != nil {
		http.Error(w, "dashboard not found", http.StatusInternalServerError)
		return
	}
	tag := []byte("<script src=\"/server/server-mode.js\"></script>\n")
	if i := bytes.LastIndex(page, []byte("</body>")); i >= 0 {
		page = append(page[:i:i], append(tag, page[i:]...)...)
	} else {
		page = append(page, tag...)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	_, _ = w.Write(page)
}

// handleScan is GET /scan: the same parameters and frames as DORM's own, but
// the scan waits its turn and goes on when the connection closes.
func (q *Queue) handleScan(w http.ResponseWriter, r *http.Request) {
	l, err := q.add(r.URL.Query())
	if err != nil {
		writeError(w, addStatus(err), err)
		return
	}
	q.stream(w, r, l)
}

// handleStop is GET /stop: it stops the running scan. The queue goes on.
func (q *Queue) handleStop(w http.ResponseWriter, _ *http.Request) {
	if q.cancelRunning() {
		_, _ = w.Write([]byte("Scan stopped"))
		return
	}
	_, _ = w.Write([]byte("No active scan"))
}

// handleAdd queues a scan: /scan's parameters as a form body, which keeps a
// login out of the URL.
func (q *Queue) handleAdd(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	l, err := q.add(r.Form)
	if err != nil {
		writeError(w, addStatus(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, l.snapshot())
}

func addStatus(err error) int {
	switch {
	case errors.Is(err, errNoTargets):
		return http.StatusBadRequest
	case errors.Is(err, errQueueFull):
		return http.StatusTooManyRequests
	}
	return http.StatusInternalServerError
}

// handleJobs lists the running scan, the queue in order, the finished jobs
// (newest first) and the updates.
func (q *Queue) handleJobs(w http.ResponseWriter, _ *http.Request) {
	type update struct {
		Name    string     `json:"name"`
		LastRun *time.Time `json:"lastRun,omitempty"`
		NextRun *time.Time `json:"nextRun,omitempty"`
		Error   string     `json:"error,omitempty"`
	}
	out := struct {
		Version  string    `json:"version"`
		Now      time.Time `json:"now"`
		Updating string    `json:"updating,omitempty"`
		Running  *Job      `json:"running"`
		Queued   []Job     `json:"queued"`
		Finished []Job     `json:"finished"`
		Updates  []update  `json:"updates"`
	}{Version: q.deps.Version, Now: time.Now(), Queued: []Job{}, Finished: []Job{}, Updates: []update{}}

	q.mu.Lock()
	out.Updating = q.updating
	if q.running != nil {
		j := q.running.snapshot()
		out.Running = &j
	}
	for _, l := range q.waiting {
		out.Queued = append(out.Queued, l.snapshot())
	}
	for _, u := range q.updates {
		v := update{Name: u.Name, Error: u.lastErr}
		if !u.lastRun.IsZero() {
			v.LastRun, v.NextRun = &u.lastRun, &u.due
		}
		out.Updates = append(out.Updates, v)
	}
	q.mu.Unlock()

	if err := q.db.Where("state NOT IN ?", []string{stateQueued, stateRunning}).
		Order("finished_at DESC").Limit(50).Find(&out.Finished).Error; err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (q *Queue) handleStream(w http.ResponseWriter, r *http.Request) {
	l := q.find(r.PathValue("id"))
	if l == nil {
		writeError(w, http.StatusNotFound, errNotLive)
		return
	}
	q.stream(w, r, l)
}

func (q *Queue) handleCancel(w http.ResponseWriter, r *http.Request) {
	if err := q.cancel(r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (q *Queue) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := q.db.WithContext(r.Context()).Exec("SELECT 1 FROM server_jobs LIMIT 1").Error; err != nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Errorf("database: %w", err))
		return
	}
	q.mu.Lock()
	running, waiting, updating := q.running != nil, len(q.waiting), q.updating
	q.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "version": q.deps.Version, "uptimeSeconds": int(time.Since(started).Seconds()),
		"scanning": running, "queued": waiting, "updating": updating,
	})
}

// stream sends a job's frames from its first one until it ends or the client
// leaves, which does not touch the scan.
func (q *Queue) stream(w http.ResponseWriter, r *http.Request, l *liveJob) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")

	beat := time.NewTicker(heartbeatEvery)
	defer beat.Stop()
	first, _ := json.Marshal(map[string]any{"Status": "QUEUED", "JobID": l.snapshot().ID, "Position": q.position(l)})
	batch := []string{string(first)}
	sent := 0
	for {
		var b strings.Builder
		for _, f := range batch {
			b.WriteString("data: " + f + "\n\n")
		}
		if _, err := w.Write([]byte(b.String())); err != nil {
			return
		}
		flusher.Flush()

		l.mu.Lock()
		batch = l.frames[sent:len(l.frames):len(l.frames)]
		sent = len(l.frames)
		finished, changed := l.finished, l.changed
		l.mu.Unlock()
		if len(batch) > 0 {
			continue
		}
		if finished {
			return
		}
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		case <-q.closed:
			return
		case <-beat.C:
			if _, err := w.Write([]byte(": heartbeat\n\n")); err != nil {
				return
			}
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
