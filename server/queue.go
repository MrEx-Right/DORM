package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Job states.
const (
	stateQueued      = "queued"
	stateRunning     = "running"
	stateCompleted   = "completed"
	stateStopped     = "stopped"     // by the user
	stateFailed      = "failed"      // see Error
	stateInterrupted = "interrupted" // the server stopped during the scan
)

const (
	maxQueued   = 100
	keepJobs    = 200 // finished jobs kept in the list; their results stay in the scan history
	saveEvery   = 2 * time.Second
	updateRetry = time.Hour
	// updateOverdue is how long scans may put an update off.
	updateOverdue = 24 * time.Hour
)

// Job is one queued scan: a row of the server_jobs table.
type Job struct {
	ID string `gorm:"primaryKey" json:"id"`
	// Query holds the scan's /scan parameters. They can include a login
	// (auth, auth2), so they never leave the server and are erased as soon as
	// the job ends.
	Query      string     `json:"-"`
	Targets    string     `json:"targets"`
	State      string     `gorm:"index" json:"state"`
	ScanID     string     `json:"scanId,omitempty"` // the record in the scan history
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `gorm:"index" json:"createdAt"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

// TableName keeps the server's table apart from DORM's own.
func (Job) TableName() string { return "server_jobs" }

// liveJob is a job that has not finished: its frames are kept so that anyone
// who opens the stream late gets it from the start.
type liveJob struct {
	mu        sync.Mutex
	job       Job
	frames    []string
	findings  []json.RawMessage
	timeouts  []json.RawMessage
	unsaved   bool
	cancelled bool
	finished  bool
	changed   chan struct{} // closed and replaced whenever something above changes
}

func newLiveJob(j Job) *liveJob { return &liveJob{job: j, changed: make(chan struct{})} }

// notify wakes the streams. The caller holds l.mu.
func (l *liveJob) notify() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *liveJob) snapshot() Job {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.job
}

// Queue runs the scans one after the other: DORM's engine holds one scan's
// route, identity and out-of-band session at a time.
type Queue struct {
	db   *gorm.DB
	deps Deps

	mu       sync.Mutex
	waiting  []*liveJob
	running  *liveJob
	updating string // the update in progress
	updates  []updateState

	wake   chan struct{}
	closed chan struct{} // the server is stopping: end every stream
}

type updateState struct {
	Update
	ready   bool // its data is loaded: scans can run without waiting for it
	due     time.Time
	lastRun time.Time
	lastErr string
}

// mayWait reports whether a waiting scan goes before the update. An update
// put off for a day has its turn before the next scan, so a queue that never
// empties does not leave the data to age.
func (u *updateState) mayWait() bool {
	return u.ready && time.Since(u.due) < updateOverdue
}

var (
	errNoTargets = errors.New("no targets given")
	errQueueFull = fmt.Errorf("the queue is full (%d scans)", maxQueued)
	errNotLive   = errors.New("no queued or running scan with this id")
)

// newQueue loads the queue a previous run left behind.
func newQueue(db *gorm.DB, d Deps) (*Queue, error) {
	if err := db.AutoMigrate(&Job{}); err != nil {
		return nil, err
	}
	q := &Queue{db: db, deps: d, wake: make(chan struct{}, 1), closed: make(chan struct{})}
	for _, u := range d.Updates {
		q.updates = append(q.updates, updateState{Update: u, due: time.Now()})
	}

	// A scan that was running when the process died is not started again by
	// itself: it may be what killed the process. Its findings up to then are
	// in the history.
	now := time.Now()
	if err := db.Model(&Job{}).Where("state = ?", stateRunning).
		Updates(map[string]any{"state": stateInterrupted, "finished_at": now, "query": ""}).Error; err != nil {
		return nil, err
	}
	var jobs []Job
	if err := db.Where("state = ?", stateQueued).Order("created_at").Find(&jobs).Error; err != nil {
		return nil, err
	}
	for _, j := range jobs {
		q.waiting = append(q.waiting, newLiveJob(j))
	}
	if len(jobs) > 0 {
		log.Printf("[Server] %d queued scans restored", len(jobs))
	}
	return q, nil
}

// add queues a scan with the given /scan parameters.
func (q *Queue) add(params url.Values) (*liveJob, error) {
	raw := params.Get("targets")
	if raw == "" {
		raw = params.Get("target")
	}
	var targets []string
	for _, t := range strings.Split(raw, ",") {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return nil, errNoTargets
	}
	l := newLiveJob(Job{
		ID:        uuid.New().String(),
		Query:     params.Encode(),
		Targets:   strings.Join(targets, ", "),
		State:     stateQueued,
		CreatedAt: time.Now(),
	})

	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) >= maxQueued {
		return nil, errQueueFull
	}
	if err := q.db.Create(&l.job).Error; err != nil {
		return nil, err
	}
	q.waiting = append(q.waiting, l)
	q.signal()
	return l, nil
}

func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// find returns a queued or running job.
func (q *Queue) find(id string) *liveJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.running != nil && q.running.job.ID == id {
		return q.running
	}
	for _, l := range q.waiting {
		if l.job.ID == id {
			return l
		}
	}
	return nil
}

// position is the job's place in the queue: 1 = next, 0 = not waiting.
func (q *Queue) position(l *liveJob) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Index(q.waiting, l) + 1
}

// cancel takes a waiting job out of the queue, or stops the running one.
func (q *Queue) cancel(id string) error {
	q.mu.Lock()
	for i, l := range q.waiting {
		if l.job.ID == id {
			q.waiting = slices.Delete(q.waiting, i, i+1)
			q.mu.Unlock()
			q.finish(l, stateStopped, "")
			return nil
		}
	}
	l := q.running
	q.mu.Unlock()
	if l == nil || l.job.ID != id {
		return errNotLive
	}
	q.stop(l)
	return nil
}

// cancelRunning stops the running scan, if any (GET /stop).
func (q *Queue) cancelRunning() bool {
	q.mu.Lock()
	l := q.running
	q.mu.Unlock()
	if l == nil {
		return false
	}
	q.stop(l)
	return true
}

// stop cancels the running job's scan. When the scan has not got as far as
// registering its cancel function, StopScan finds nothing to cancel: the
// recorder repeats it on the scan's first frame, which comes after that.
func (q *Queue) stop(l *liveJob) {
	l.mu.Lock()
	l.cancelled = true
	l.mu.Unlock()
	q.deps.StopScan()
}

// run is the server's only worker. Updates and scans take turns, so a scan
// never sees the CVE index or the templates change under it. The first scan
// waits until they are loaded instead of missing their findings, but not for
// a newer version of what is on disk: that download makes way for it.
func (q *Queue) run(ctx context.Context) {
	q.loadAll()
	for ctx.Err() == nil {
		i, wait := q.dueUpdate()
		if i >= 0 {
			q.runUpdate(ctx, i)
			continue
		}
		if l := q.next(); l != nil {
			q.runJob(ctx, l)
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-q.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// loadAll puts the data that earlier runs left on disk in use.
func (q *Queue) loadAll() {
	for i := range q.updates {
		u := &q.updates[i]
		if u.Load == nil {
			continue
		}
		q.mu.Lock()
		q.updating = u.Name
		q.mu.Unlock()
		err := u.Load()
		if err != nil {
			log.Printf("[Server] %s: nothing on disk to start with (%v)", u.Name, err)
		}
		q.mu.Lock()
		q.updating, u.ready = "", err == nil
		q.mu.Unlock()
	}
}

// dueUpdate returns the update to run now, or -1 and the time until the next.
func (q *Queue) dueUpdate() (int, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	wait := time.Hour
	for i := range q.updates {
		u := &q.updates[i]
		left := time.Until(u.due)
		if left <= 0 {
			if len(q.waiting) > 0 && u.mayWait() {
				continue
			}
			return i, 0
		}
		wait = min(wait, left)
	}
	return -1, wait
}

func (q *Queue) runUpdate(ctx context.Context, i int) {
	q.mu.Lock()
	u := q.updates[i].Update
	q.updating = u.Name
	q.mu.Unlock()
	log.Printf("[Server] Updating: %s", u.Name)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("panic: %v", r)
			}
		}()
		done <- u.Run(runCtx)
	}()
	var err error
	putOff := false
wait:
	for {
		select {
		case err = <-done:
			break wait
		case <-ctx.Done():
			return // updates replace their files in one step: leaving here is safe
		case <-q.wake:
			q.mu.Lock()
			if len(q.waiting) > 0 && q.updates[i].mayWait() {
				putOff = true
				cancel()
			}
			q.mu.Unlock()
		}
	}

	now := time.Now()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.updating = ""
	st := &q.updates[i]
	if err != nil && putOff {
		log.Printf("[Server] Update put off: %s: a scan is waiting", u.Name)
		return // still due
	}
	st.lastRun, st.lastErr, st.due = now, "", now.Add(u.Every)
	if err == nil {
		st.ready = true
	} else {
		st.lastErr = err.Error()
		st.due = now.Add(min(updateRetry, u.Every))
		log.Printf("[Server] Update failed: %s: %v; next try at %s", u.Name, err, st.due.Format(time.TimeOnly))
	}
}

// next moves the first waiting job to running.
func (q *Queue) next() *liveJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) == 0 {
		return nil
	}
	l := q.waiting[0]
	q.waiting = slices.Delete(q.waiting, 0, 1)
	q.running = l
	return l
}

func (q *Queue) runJob(ctx context.Context, l *liveJob) {
	now := time.Now()
	l.mu.Lock()
	l.job.State, l.job.StartedAt = stateRunning, &now
	job := l.job
	l.notify()
	l.mu.Unlock()
	q.save(job)
	log.Printf("[Server] Scan started: %s (job %s)", job.Targets, job.ID)

	q.deps.BeforeScan()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[Server] Scan handler panic: %v", r)
			}
		}()
		req, err := http.NewRequest(http.MethodGet, "/scan?"+job.Query, nil)
		if err != nil {
			l.fail(err.Error())
			return
		}
		q.deps.Scan(&recorder{l: l, stop: q.deps.StopScan, started: q.save, header: http.Header{}}, req)
	}()

	tick := time.NewTicker(saveEvery)
	defer tick.Stop()
	stopping := ctx.Done()
	var giveUp <-chan time.Time
	interrupted := false
wait:
	for {
		select {
		case <-done:
			break wait
		case <-tick.C:
			q.savePartial(l)
		case <-stopping:
			stopping = nil
			interrupted = true
			giveUp = time.After(stopGrace)
			q.stop(l)
		case <-giveUp:
			log.Printf("[Server] The scan did not stop within %s", stopGrace)
			q.savePartial(l)
			break wait
		}
	}

	l.mu.Lock()
	scanID, cancelled, errMsg := l.job.ScanID, l.cancelled, l.job.Error
	l.mu.Unlock()
	state := stateCompleted
	switch {
	case interrupted:
		state = stateInterrupted
	case cancelled:
		state = stateStopped
	case errMsg != "":
		state = stateFailed
	case scanID == "":
		state, errMsg = stateFailed, "the scan did not start: no valid target"
	case q.deps.ScanStatus(scanID) == "Failed":
		state, errMsg = stateFailed, "the scan stopped with an internal error, see the server log"
	}

	q.mu.Lock()
	q.running = nil
	q.mu.Unlock()
	q.finish(l, state, errMsg)
}

// finish records a job's end and closes its streams.
func (q *Queue) finish(l *liveJob, state, errMsg string) {
	now := time.Now()
	l.mu.Lock()
	hadError := l.job.Error != ""
	l.job.State, l.job.Error, l.job.FinishedAt, l.job.Query = state, errMsg, &now, ""
	job := l.job
	if state == stateFailed && !hadError {
		l.frames = append(l.frames, statusFrame("ERROR", errMsg))
	}
	l.frames = append(l.frames, `{"Status": "DONE"}`)
	l.finished = true
	l.notify()
	l.mu.Unlock()

	q.save(job)
	log.Printf("[Server] Scan %s: %s (job %s) %s", state, job.Targets, job.ID, errMsg)

	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.db.Exec(`DELETE FROM server_jobs WHERE state NOT IN (?, ?) AND id NOT IN
		(SELECT id FROM server_jobs WHERE state NOT IN (?, ?) ORDER BY created_at DESC LIMIT ?)`,
		stateQueued, stateRunning, stateQueued, stateRunning, keepJobs).Error; err != nil {
		log.Printf("[Server] Job list cleanup failed: %v", err)
	}
}

func (q *Queue) save(j Job) {
	if err := q.db.Save(&j).Error; err != nil {
		log.Printf("[Server] Saving job %s failed: %v", j.ID, err)
	}
}

// savePartial writes the running scan's findings to its history record, so a
// crash or a power cut costs the last two seconds and not the whole scan.
func (q *Queue) savePartial(l *liveJob) {
	l.mu.Lock()
	id, findings, timeouts, unsaved := l.job.ScanID, slices.Clone(l.findings), slices.Clone(l.timeouts), l.unsaved
	l.unsaved = false
	l.mu.Unlock()
	if id == "" || !unsaved {
		return
	}
	if err := q.deps.SavePartial(id, findings, timeouts); err != nil {
		log.Printf("[Server] Saving partial results failed: %v", err)
		l.mu.Lock()
		l.unsaved = true
		l.mu.Unlock()
	}
}

func (q *Queue) close() { close(q.closed) }

func (l *liveJob) fail(msg string) {
	l.mu.Lock()
	l.job.Error = msg
	l.mu.Unlock()
}

func statusFrame(status, msg string) string {
	b, _ := json.Marshal(map[string]string{"Status": status, "Message": msg})
	return string(b)
}
