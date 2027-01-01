package models

import (
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// MaxWorkers caps a plugin run's requests in flight whatever the setting says.
const MaxWorkers = 16

// Workers is how many requests this run may have in flight: the scan's
// setting (Settings page), and always 1 with a WAF Bypass delay — a delay
// means one request, then the wait, then the next.
func (rc *RunContext) Workers() int {
	if rc == nil || rc.Policy.DelayMs > 0 || rc.MaxInFlight < 1 {
		return 1
	}
	if rc.MaxInFlight > MaxWorkers {
		return MaxWorkers
	}
	return rc.MaxInFlight
}

// First runs fn(0..n-1) on up to rc.Workers() goroutines and returns the
// finding of the lowest i that has one — the same finding a sequential loop
// would return, so a parallel run reports what a one-at-a-time run would.
// Work past a finding is skipped, as is all work once the run is done.
//
// Not for timing-based checks: concurrent requests to one host skew each
// other's response times.
func (rc *RunContext) First(n int, fn func(i int) *Vulnerability) *Vulnerability {
	w := rc.Workers()
	if w <= 1 || n <= 1 {
		for i := 0; i < n; i++ {
			if rc.Done() {
				return nil
			}
			if v := fn(i); v != nil {
				return v
			}
		}
		return nil
	}
	var (
		next  atomic.Int64
		best  atomic.Int64 // lowest index with a finding so far
		mu    sync.Mutex
		found = map[int64]*Vulnerability{}
		wg    sync.WaitGroup
		crash any
	)
	best.Store(int64(n))
	for k := 0; k < w && k < n; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A panic nobody recovers ends the whole program. It is handed to
			// the run's own goroutine, where the engine deals with it.
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					crash = fmt.Sprintf("%v\n%s", r, debug.Stack())
					mu.Unlock()
					next.Store(int64(n)) // the others stop
				}
			}()
			for {
				i := next.Add(1) - 1
				if i >= int64(n) || i >= best.Load() || rc.Done() {
					return
				}
				if v := fn(int(i)); v != nil {
					mu.Lock()
					found[i] = v
					mu.Unlock()
					for {
						b := best.Load()
						if i >= b || best.CompareAndSwap(b, i) {
							break
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	b := best.Load()
	if b >= int64(n) {
		if crash != nil {
			panic(crash)
		}
		return nil
	}
	return found[b]
}
