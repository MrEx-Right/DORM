package blindrceengine

import (
	"DORM/models"
	"net/http"
	"time"
)

// MeasureBaseline samples 3 clean GETs against endpoint and returns the
// slowest, the upper end of the endpoint's normal response time, used to
// tell a genuine sleep-induced delay apart from network/server jitter.
// client is the run's scan client: the baseline must take the same route,
// delay included, as the timed probes.
//
// It returns 0 (unknown) unless all three samples got an answer. It used to
// fall back to a made-up 500 ms when none did, and the probes against that
// unreachable or stalling endpoint then "confirmed" injection from their
// own timeouts.
func MeasureBaseline(client *http.Client, target models.ScanTarget, endpoint string) time.Duration {
	u := models.GetURL(target, endpoint)
	var slowest time.Duration
	for i := 0; i < 3; i++ {
		start := time.Now()
		resp, err := client.Get(u)
		elapsed := time.Since(start)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		if elapsed > slowest {
			slowest = elapsed
		}
	}
	return slowest
}

// TimingResult carries the outcome of a dual-timing (sleep-2 → sleep-7)
// confirmation probe against a single injection point.
type TimingResult struct {
	Confirmed bool
	T1        time.Duration
	T2        time.Duration
	Ratio     float64 // (T2 - baseline) / (T1 - baseline)
}

// Timing bounds. The scan client gives up after 10 s, so the sleep-7 probe
// can only be measured while baseline + 7 s stays clearly below that.
const (
	maxTimingBaseline = 2500 * time.Millisecond
	smallDelayMin     = 1500 * time.Millisecond // a sleep-2 probe adds at least this...
	smallDelayMax     = 4 * time.Second         // ...and at most this over the baseline
	largeDelayMin     = 5500 * time.Millisecond // a sleep-7 probe adds at least this
)

// timedProbe runs one probe and reports how long it took, and false when it
// got no answer: a timeout is the client giving up, not the server sleeping.
func timedProbe(probe func() (*http.Response, error)) (time.Duration, bool) {
	start := time.Now()
	resp, err := probe()
	elapsed := time.Since(start)
	if err != nil || resp == nil {
		return elapsed, false
	}
	_ = resp.Body.Close()
	return elapsed, true
}

// ConfirmTiming implements the adaptive delta analysis shared by every
// fuzzing phase. Delays are measured on top of the baseline: the sleep-2
// probe must add about 2 s, the sleep-7 probe about 7 s and about 3.5 times
// as much, and the sleep-2 probe must add about 2 s again when repeated — a
// real sleep repeats, a slow moment of the server does not. A probe that
// gets no answer never counts. small and large are supplied by the caller so
// the same logic serves GET, spider GET and POST call sites.
//
// The old check derived its threshold as 2 s minus half the baseline, so on
// a slow server a probe answered faster than the baseline still passed, and
// a sleep-7 probe that timed out at the client's 10 s cap counted as 10 s of
// delay. Both produced confirmed "command injection" on a server that only
// had uneven response times.
func ConfirmTiming(baseline time.Duration, small, large func() (*http.Response, error)) TimingResult {
	if baseline <= 0 || baseline > maxTimingBaseline {
		return TimingResult{} // no reliable baseline: nothing can be confirmed
	}
	inSmallBand := func(t time.Duration) bool {
		d := t - baseline
		return d >= smallDelayMin && d <= smallDelayMax
	}

	t1, ok := timedProbe(small)
	if !ok || !inSmallBand(t1) {
		return TimingResult{T1: t1}
	}

	t2, ok := timedProbe(large)
	res := TimingResult{T1: t1, T2: t2}
	if !ok {
		return res
	}
	d1, d2 := t1-baseline, t2-baseline
	res.Ratio = float64(d2) / float64(d1)
	if d2 < largeDelayMin || res.Ratio < 2.5 || res.Ratio > 5 {
		return res
	}

	t3, ok := timedProbe(small)
	if !ok || !inSmallBand(t3) {
		return res
	}
	res.Confirmed = true
	return res
}
