package models

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"DORM/bypassers"
	"DORM/traffic"
)

// Policy is the scan's WAF Bypass settings: the per-request delay and the
// payload encodings. It travels with the plugin run (RunContext) and its HTTP
// client instead of through globals; the User-Agent and identity follow the
// Traffic Morph panel live.
type Policy struct {
	DelayMs  int `json:"delayMs,omitempty"`
	JitterMs int `json:"jitterMs,omitempty"`

	CaseAlt   bool `json:"caseAlt,omitempty"`   // SQLi: random keyword casing
	HPP       bool `json:"hpp,omitempty"`       // SQLi: HTTP Parameter Pollution
	DoubleURL bool `json:"doubleURL,omitempty"` // XSS: double URL encoding
	NullByte  bool `json:"nullByte,omitempty"`  // XSS: %00 suffix
}

// Delay returns one request's pause under p.
func (p Policy) Delay() time.Duration { return bypassers.Delay(p.DelayMs, p.JitterMs) }

// JobRoute is one plugin run's way to the target: the scan route under the
// scan's policy, ended on its own when the run is abandoned. Wired by main
// (client.go).
type JobRoute interface {
	Client() *http.Client               // the scan client, with the user's auth header
	AnonTransport() http.RoundTripper   // the same route without the auth header
	UserAgent() string                  // the User-Agent for a request this run builds by hand
	Done() bool                         // the run was abandoned (timeout) or the scan ended
	HeldBack(r HeldReason, what string) // notes a request that was not sent

	// Connect runs dial, which opens a raw connection to address, when the
	// host has a free slot, and notes whether the host answered.
	Connect(ctx context.Context, address string, dial func() (net.Conn, error)) (net.Conn, error)
}

// HeldReason is why a request was not sent.
type HeldReason int

const (
	HeldWrites HeldReason = iota // it may store something, and the user did not allow that
	HeldRisky                    // it may delete, pay or log out: left to the user
)

// ErrRunDone is what a plugin run's dial returns after the run was abandoned
// or its scan ended.
var ErrRunDone = errors.New("dorm: plugin run has ended, connection not opened")

// RunContext is what the engine hands a plugin for one run against one
// target: its context, the scan's policy and its route. A nil *RunContext (or one without a Route) is valid and falls
// back to the active scan's shared client, so code outside the engine and
// tests can call a plugin with nil.
type RunContext struct {
	Ctx    context.Context
	Policy Policy
	Route  JobRoute

	// Source is what the Proxy page lists this run's raw connections under.
	Source traffic.Source

	// Accounts are the scan's two test accounts for the cross-user checks
	// (IDOR, BFLA/BOLA): the Auth Options header and the second account.
	Accounts [2]string

	// AllowWrites is the user's permission for checks that leave something
	// behind on the target (the New Scan page's switch); read it through
	// WritesAllowed().
	AllowWrites bool

	// MaxInFlight is the Settings page's requests-per-plugin value; read it
	// through Workers(), which also honours the scan's delay.
	MaxInFlight int

	// Deadline is when the engine stops this run (its time limit);
	// zero for no limit. Read it through TimeLeft().
	Deadline time.Time
}

func (rc *RunContext) route() JobRoute {
	if rc == nil {
		return nil
	}
	return rc.Route
}

// Context returns the run's context (Background when there is none).
func (rc *RunContext) Context() context.Context {
	if rc == nil || rc.Ctx == nil {
		return context.Background()
	}
	return rc.Ctx
}

// ScanPolicy returns the run's policy (the zero policy for a nil rc).
func (rc *RunContext) ScanPolicy() Policy {
	if rc == nil {
		return Policy{}
	}
	return rc.Policy
}

// WritesAllowed reports whether this run may leave something behind on the
// target: a stored test entry, a setting that is changed and set back.
func (rc *RunContext) WritesAllowed() bool { return rc != nil && rc.AllowWrites }

// MayWrite is WritesAllowed for one request or step, named by what ("POST
// /upload"). Without the permission it notes that this was left out, so the
// scan can say what it did not check.
func (rc *RunContext) MayWrite(what string) bool {
	if rc.WritesAllowed() {
		return true
	}
	rc.HeldBack(HeldWrites, what)
	return false
}

// HeldBack notes a request the check did not send.
func (rc *RunContext) HeldBack(r HeldReason, what string) {
	if route := rc.route(); route != nil {
		route.HeldBack(r, what)
	}
}

// Client returns the HTTP client for this run.
func (rc *RunContext) Client() *http.Client {
	if r := rc.route(); r != nil {
		return r.Client()
	}
	return GetClient()
}

// AnonTransport returns this run's route without the auth header, for
// plugins that build their own http.Client (own timeout, redirect policy or
// anonymous requests).
func (rc *RunContext) AnonTransport() http.RoundTripper {
	if r := rc.route(); r != nil {
		return r.AnonTransport()
	}
	return GetScanTransport()
}

// NoRedirectClient returns a private copy of the run's client that does not
// follow redirects. For "is this endpoint reachable / does this method work"
// checks a 3xx means "not this endpoint": following it turns PUT/DELETE into a
// GET (Go rewrites the method on 301/302/303) and lands on whatever page the
// redirect ends at, usually a 200 home page. The shared client is untouched.
func (rc *RunContext) NoRedirectClient() *http.Client {
	base := rc.Client()
	return &http.Client{
		Transport:     base.Transport, // keeps the scan client's request timeout
		Jar:           base.Jar,
		Timeout:       base.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// UserAgent returns the User-Agent for a request this run writes by hand
// (raw sockets, headless Chrome). The scan client sets it by itself.
func (rc *RunContext) UserAgent() string {
	if r := rc.route(); r != nil {
		return r.UserAgent()
	}
	return GetScanUserAgent()
}

// Done reports whether the run was abandoned or its scan ended.
func (rc *RunContext) Done() bool {
	if r := rc.route(); r != nil && r.Done() {
		return true
	}
	return rc.Context().Err() != nil
}

// TimeLeft is how long until the engine stops this run, or a day when it
// has no time limit. A plugin that collects its findings and reports them
// at the end stops sending new work when this runs low, so it can still
// report: a run stopped at its limit is dropped with everything it found.
func (rc *RunContext) TimeLeft() time.Duration {
	if rc == nil || rc.Deadline.IsZero() {
		return 24 * time.Hour
	}
	return time.Until(rc.Deadline)
}

// Sleep waits the scan's per-request delay, the raw-socket counterpart of
// the delay the scan client applies to every HTTP request. It returns false,
// at once, if the run is or becomes done.
func (rc *RunContext) Sleep() bool {
	var d time.Duration
	if rc != nil {
		d = rc.Policy.Delay()
	}
	if d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-rc.Context().Done():
			t.Stop()
		}
	}
	return !rc.Done()
}

// DialTimeout opens a raw connection for this run: it waits the scan's
// delay first and refuses once the run is done, so an abandoned raw-socket
// plugin stops opening connections like an abandoned HTTP plugin stops
// sending requests.
func (rc *RunContext) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	if !rc.Sleep() {
		return nil, ErrRunDone
	}
	d := net.Dialer{Timeout: timeout}
	return rc.connect(address, func() (net.Conn, error) {
		return traffic.Dial(rc.source(), traffic.MethodTCP, address, func() (net.Conn, error) {
			return d.DialContext(rc.Context(), network, address)
		})
	})
}

func (rc *RunContext) connect(address string, dial func() (net.Conn, error)) (net.Conn, error) {
	if r := rc.route(); r != nil {
		return r.Connect(rc.Context(), address, dial)
	}
	return dial()
}

func (rc *RunContext) source() traffic.Source {
	if rc == nil {
		return traffic.Source{Plugin: "DORM"}
	}
	return rc.Source
}

// TLSConn is a TLS connection as DialTLS returns it.
type TLSConn struct {
	net.Conn // reads and writes plain text, and records it
	tls      *tls.Conn
}

// ConnectionState returns the handshake's result.
func (c *TLSConn) ConnectionState() tls.ConnectionState { return c.tls.ConnectionState() }

// DialTLS is DialTimeout for a TLS connection (timeout 0 = none, like tls.Dial).
func (rc *RunContext) DialTLS(network, address string, timeout time.Duration, conf *tls.Config) (*TLSConn, error) {
	if !rc.Sleep() {
		return nil, ErrRunDone
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: conf}
	out := &TLSConn{}
	c, err := rc.connect(address, func() (net.Conn, error) {
		return traffic.Dial(rc.source(), traffic.MethodTLS, address, func() (net.Conn, error) {
			c, err := d.DialContext(rc.Context(), network, address)
			if err != nil {
				return nil, err
			}
			out.tls = c.(*tls.Conn)
			return c, nil
		})
	})
	if err != nil {
		return nil, err
	}
	out.Conn = c
	return out, nil
}
