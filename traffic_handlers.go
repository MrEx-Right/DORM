package main

import (
	"encoding/json"
	"net/http"
	"strconv"

	"DORM/traffic"
)

// ==========================================
// PROXY PAGE API
// ==========================================
//
// The requests DORM sent and the answers it got, as JSON. A raw connection
// (method TCP or TLS) has "talk", its steps in order, instead of a request
// and a response. Every call stands
// on its own (no stream, no session), so another program can read it the way
// the dashboard does.

// handleTraffic lists requests, newest first:
// GET /api/traffic?plugin=&run=&method=&status=2xx|404|failed&q=&before=&after=&limit=
func handleTraffic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	q := r.URL.Query()
	f := traffic.Filter{Plugin: q.Get("plugin"), Method: q.Get("method"), Status: q.Get("status"), Query: q.Get("q"), Limit: 200}
	for name, dst := range map[string]*uint64{"run": &f.Run, "before": &f.Before, "after": &f.After} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				http.Error(w, `{"error":"`+name+` must be a number"}`, http.StatusBadRequest)
				return
			}
			*dst = n
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			http.Error(w, `{"error":"limit must be 1 to 1000"}`, http.StatusBadRequest)
			return
		}
		f.Limit = n
	}
	_ = json.NewEncoder(w).Encode(traffic.List(f))
}

// handleTrafficGet returns one request and its answer in full: GET ?id=
func handleTrafficGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	id, err := strconv.ParseUint(r.URL.Query().Get("id"), 10, 64)
	if err != nil {
		http.Error(w, `{"error":"id must be a number"}`, http.StatusBadRequest)
		return
	}
	x := traffic.Get(id)
	if x == nil {
		http.Error(w, `{"error":"This request is no longer in the record."}`, http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(x)
}

// handleTrafficRecording switches recording: POST ?on=true|false
func handleTrafficRecording(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	on, err := strconv.ParseBool(r.URL.Query().Get("on"))
	if err != nil {
		http.Error(w, `{"error":"on must be true or false"}`, http.StatusBadRequest)
		return
	}
	traffic.SetRecording(on)
	_ = json.NewEncoder(w).Encode(map[string]bool{"recording": on})
}

// handleTrafficClear empties the record: POST
func handleTrafficClear(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"POST only"}`, http.StatusMethodNotAllowed)
		return
	}
	traffic.Reset()
	_, _ = w.Write([]byte(`{"ok":true}`))
}
