package bypassers

import (
	"math/rand"
	"time"
)

// DelayConfig holds the settings for request throttling.
type DelayConfig struct {
	BaseDelayMs int
	JitterMs    int // Maximum random variance added to base delay
}

// GlobalDelayConfig holds the active configuration applied from the UI.
var GlobalDelayConfig = DelayConfig{
	BaseDelayMs: 0,
	JitterMs:    0,
}

// Sleep pauses for the GlobalDelayConfig.
func Sleep() {
	time.Sleep(Delay(GlobalDelayConfig.BaseDelayMs, GlobalDelayConfig.JitterMs))
}

// Delay returns one request's throttle pause: baseMs plus or minus a random
// jitter of up to jitterMs (never below zero), to look like human/random
// traffic. Zero when baseMs <= 0.
//
// The settings come from the scan's policy (WAF Bypass page) carried by the
// request's client, not from a global.
func Delay(baseMs, jitterMs int) time.Duration {
	if baseMs <= 0 {
		return 0
	}
	delay := baseMs
	if jitterMs > 0 {
		// Random value between 0 and jitterMs
		jitter := rand.Intn(jitterMs + 1)

		// Randomly add or subtract the jitter (while ensuring we don't go below 0)
		if rand.Intn(2) == 0 {
			delay += jitter
		} else {
			delay -= jitter
			if delay < 0 {
				delay = 0
			}
		}
	}
	return time.Duration(delay) * time.Millisecond
}
