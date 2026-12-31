// Package traffic records the HTTP requests DORM sends and the answers it
// gets, for the Proxy page and its JSON API. It sits inside the scan's own
// transport, before TLS, so HTTPS is readable without a certificate, and
// every row knows which plugin run sent it. Raw TCP and TLS connections of
// plugins are recorded as a conversation (conn.go).
//
// The list lives in memory (the last maxRows requests); headers and bodies
// go to a size-capped file (store.go). A new scan starts an empty record.
package traffic

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// maxRows is how many requests the list keeps; older ones are dropped.
const maxRows = 100_000

// maxListURL is the most of a URL a list row holds. The detail has it whole.
const maxListURL = 500

// Source is who sent a request.
type Source struct {
	Plugin string // the plugin's name, or the part of DORM that sent it
	Run    uint64 // one plugin on one target; 0 outside a plugin run
}

var runs atomic.Uint64

// NewRun returns the ID of a new plugin run.
func NewRun() uint64 { return runs.Add(1) }

// The states of a request.
const (
	StateWaiting   = "waiting"   // sent, no answer yet
	StateReceiving = "receiving" // headers are in, the body is still being read
	StateDone      = "done"
	StateFailed    = "failed" // no answer: see Error
)

// Row is one request, or one raw connection, in the list.
type Row struct {
	ID     uint64    `json:"id"`
	Time   time.Time `json:"time"`
	Plugin string    `json:"plugin"`
	Run    uint64    `json:"run,omitempty"`
	Method string    `json:"method"`
	URL    string    `json:"url"`
	Host   string    `json:"host"`
	State  string    `json:"state"`
	Status int       `json:"status,omitempty"`
	Type   string    `json:"type,omitempty"` // the answer's media type
	Size   int64     `json:"size"`           // body bytes read, after unpacking
	Millis int64     `json:"ms"`             // until the answer's headers; a raw connection: until its end
	Error  string    `json:"error,omitempty"`

	req, resp ref // stored messages, zero until there is one
	talk      ref // a raw connection's conversation, zero until it is closed
}

var rec = struct {
	mu      sync.RWMutex
	off     bool
	rows    []*Row // by ID, without gaps; a row is replaced, never changed
	first   uint64 // ID of rows[0]
	next    uint64
	dropped uint64
}{first: 1, next: 1}

// Recording reports whether requests are being recorded.
func Recording() bool {
	rec.mu.RLock()
	defer rec.mu.RUnlock()
	return !rec.off
}

// SetRecording turns recording on or off. What was recorded stays.
func SetRecording(on bool) {
	rec.mu.Lock()
	rec.off = !on
	rec.mu.Unlock()
}

// Reset forgets everything recorded. IDs go on counting, so a request still
// on its way cannot end up in another one's row.
func Reset() {
	rec.mu.Lock()
	rec.rows = nil
	rec.first = rec.next
	rec.dropped = 0
	disk.reset() // under rec.mu: no new row may point into the old file
	rec.mu.Unlock()
}

// add records r as a new row and returns its ID, 0 when recording is off.
func add(r Row) uint64 {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.off {
		return 0
	}
	r.ID = rec.next
	rec.next++
	rec.rows = append(rec.rows, &r)
	// Dropped a tenth at a time, so the list is not moved on every request.
	if len(rec.rows) > maxRows+maxRows/10 {
		n := len(rec.rows) - maxRows
		rec.rows = append(make([]*Row, 0, maxRows+maxRows/10+1), rec.rows[n:]...)
		rec.first += uint64(n)
		rec.dropped += uint64(n)
	}
	return r.ID
}

// update changes row id, if the record still has it.
func update(id uint64, change func(*Row)) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if id < rec.first || id >= rec.next {
		return
	}
	r := *rec.rows[id-rec.first]
	change(&r)
	rec.rows[id-rec.first] = &r
}

func snapshot() (rows []*Row, dropped uint64, on bool) {
	rec.mu.RLock()
	defer rec.mu.RUnlock()
	return append([]*Row(nil), rec.rows...), rec.dropped, !rec.off
}

// Filter selects rows. Zero values select everything.
type Filter struct {
	Plugin string // exact name
	Run    uint64
	Method string
	Status string // "2xx" ... "5xx", an exact code, or "failed"
	Query  string // part of the URL, any case
	Before uint64 // only rows older than this ID
	After  uint64 // only rows newer than this ID
	Limit  int
}

func (f *Filter) match(r *Row) bool {
	switch {
	case f.Plugin != "" && r.Plugin != f.Plugin,
		f.Run != 0 && r.Run != f.Run,
		f.Method != "" && !strings.EqualFold(r.Method, f.Method):
		return false
	}
	if s := f.Status; s != "" {
		if s == StateFailed {
			if r.State != StateFailed {
				return false
			}
		} else if code := strconv.Itoa(r.Status); code != s && !strings.EqualFold(code[:1]+"xx", s) {
			return false
		}
	}
	return f.Query == "" || strings.Contains(strings.ToLower(r.URL), f.Query)
}

// Page is one page of the list, newest first.
type Page struct {
	Recording bool           `json:"recording"`
	Total     int            `json:"total"`   // rows kept
	Dropped   uint64         `json:"dropped"` // older rows no longer kept
	Matched   int            `json:"matched"` // rows the filter selects, on all pages
	Plugins   map[string]int `json:"plugins"` // rows per plugin, unfiltered
	Items     []*Row         `json:"items"`
}

// List returns the newest rows f selects.
func List(f Filter) Page {
	rows, dropped, on := snapshot()
	f.Query = strings.ToLower(f.Query)
	p := Page{Recording: on, Total: len(rows), Dropped: dropped, Plugins: map[string]int{}, Items: []*Row{}}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		p.Plugins[r.Plugin]++
		if !f.match(r) {
			continue
		}
		p.Matched++
		if (f.Before == 0 || r.ID < f.Before) && r.ID > f.After && len(p.Items) < f.Limit {
			p.Items = append(p.Items, r)
		}
	}
	return p
}

// Exchange is one request with its answer.
type Exchange struct {
	*Row
	// Request and Response are nil when there is none, or when it is no
	// longer kept.
	Request  *Message `json:"request"`
	Response *Message `json:"response"`
	// Talk is the conversation on a raw connection (method TCP or TLS),
	// which has no Request and Response.
	Talk    *Talk `json:"talk,omitempty"`
	Expired bool  `json:"expired,omitempty"` // headers and bodies made room for newer ones
}

// Get returns request id in full, or nil.
func Get(id uint64) *Exchange {
	rec.mu.RLock()
	defer rec.mu.RUnlock()
	if id < rec.first || id >= rec.next {
		return nil
	}
	x := &Exchange{Row: rec.rows[id-rec.first]}
	x.Request, x.Response = disk.message(x.req), disk.message(x.resp)
	if b := disk.get(x.talk); b != nil {
		var t Talk
		if json.Unmarshal(b, &t) == nil {
			x.Talk = &t
		}
	}
	x.Expired = (x.Talk == nil && x.talk.n > 0) || (x.Request == nil && x.req.n > 0) || (x.Response == nil && x.resp.n > 0)
	return x
}

func mediaType(h http.Header) string {
	t, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	return strings.ToLower(strings.TrimSpace(t))
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n] + "…"
	}
	return strings.Clone(strings.ToValidUTF8(s, "\uFFFD"))
}
