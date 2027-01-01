package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"DORM/models"
	"DORM/sitemapper"
	"DORM/traffic"

	"golang.org/x/net/idna"
)

// ==========================================
// CLIENT & MIDDLEWARE LOGIC (AUTH & EVASION)
// ==========================================

var (
	activeClient    *http.Client      // the scan's root-policy client: models.GetClient() (pre-scan, SCI...)
	activeAnonRT    http.RoundTripper // same transport as activeClient, without the auth header
	activeTransport *http.Transport   // live-identity pool, kept so Traffic Morph's NEW IDENTITY can drop it
	activeProxyURL  string            // the route's proxy for non-Go clients (headless Chrome); "" = direct
	activeBgRT      http.RoundTripper // same route, never closed, not counted as scan traffic
	activeClosed    *atomic.Bool      // set when the scan that owns activeClient ends
	activeClientMu  sync.RWMutex

	// fallbackClient serves requests made before any scan built a client
	// (Spider page, SCI, background tasks): direct route, but still the
	// Traffic Morph User-Agent instead of Go-http-client/1.1.
	fallbackOnce   sync.Once
	fallbackClient *http.Client
	fallbackAnonRT http.RoundTripper
)

// newScanTransport builds the transport every scan request goes through.
// Traffic Morph reuses it (TLS fingerprint probe, egress check) so what the
// panel measures is exactly what a target sees.
//
// The dial and TLS handshake have their own timeouts, shorter than the
// clients' 10 s, and a host gets at most as many connections as the idle
// pool keeps for it. Without a dial timeout, a target that stopped
// answering SYNs left each request's dial running after its client gave up
// (until the OS connect timeout), so every retry added another; and with no
// per-host cap, a burst past the idle pool opened connections that were
// closed after one request.
func newScanTransport(proxyFunc func(*http.Request) (*url.URL, error)) *http.Transport {
	return &http.Transport{
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Always skip verify for intercepts
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: scanConnsPerHost,
		MaxConnsPerHost:     scanConnsPerHost,
		IdleConnTimeout:     90 * time.Second,
	}
}

// scanConnsPerHost is the most connections the scan keeps open to one host.
const scanConnsPerHost = 100

// scanProxyFunc resolves the UI's proxy settings into a Transport.Proxy func.
// SOCKS5 proxies without their own credentials get isolation credentials
// (Tor's IsolateSOCKSAuth builds a new circuit for new SOCKS credentials):
// the current Traffic Morph token, read per request, so a NEW IDENTITY
// mid-scan takes effect on the next connection.
//
// An address that cannot be used fails every request. It used to mean a direct
// connection: "127.0.0.1:8080" without the http:// showed the user's own IP to
// the target.
func scanProxyFunc(proxyEnabled bool, proxyURLStr string) func(*http.Request) (*url.URL, error) {
	if !proxyEnabled {
		return nil
	}
	proxyURL, err := parseProxy(proxyURLStr)
	if err != nil {
		return func(*http.Request) (*url.URL, error) { return nil, err }
	}
	if isOwnAnalyzer(proxyURL) {
		return nil
	}
	if !isSOCKSProxy(proxyURL) || proxyURL.User != nil {
		return http.ProxyURL(proxyURL)
	}
	return func(*http.Request) (*url.URL, error) {
		u := *proxyURL
		u.User = url.UserPassword("dorm", morphIsolationToken())
		return &u, nil
	}
}

// parseProxy reads the address of an upstream proxy as typed. "host:port" alone
// is an HTTP proxy, except on Tor's own ports.
func parseProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("the upstream proxy is on but has no address")
	}
	bare := !strings.Contains(raw, "://")
	if bare {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("the proxy address cannot be read. It looks like http://127.0.0.1:8082 or socks5h://127.0.0.1:9050")
	}
	if p := u.Port(); p != "" && validPort(p) == 0 {
		return nil, fmt.Errorf("the proxy address has an invalid port (%s)", p)
	}
	if bare && isLoopbackHost(strings.ToLower(u.Hostname())) && (u.Port() == "9050" || u.Port() == "9150") {
		u.Scheme = "socks5h"
	}
	if u.Scheme != "http" && u.Scheme != "https" && !isSOCKSProxy(u) {
		return nil, fmt.Errorf("%s:// proxies are not supported, only http, https, socks5 and socks5h", u.Scheme)
	}
	return u, nil
}

// isOwnAnalyzer reports whether u is DORM's analyzer proxy on this machine. A
// scan does not go through it: its requests are recorded and analyzed inside
// the scan client (UARoundTripper), where HTTPS is readable as well. The
// proxy is for other programs, such as the user's browser.
func isOwnAnalyzer(u *url.URL) bool {
	return u.Scheme == "http" && u.Port() == morphAnalyzerPort && isLoopbackHost(strings.ToLower(u.Hostname()))
}

// errScanClosed is what a finished scan's client returns instead of sending.
// ScannerPlugin.Run has no context, so the engine abandons a plugin that
// outlives pluginTimeout (and every plugin still running at STOP) and moves
// on; those goroutines used to keep scanning the target after DONE — minutes
// of traffic, visible in Traffic Morph. Refusing their requests makes them
// fall through their loops and exit.
var errScanClosed = errors.New("dorm: scan has ended, request not sent")

// dashboardPort is where main serves the dashboard and its API ("dorm serve
// -port" changes it).
var dashboardPort = "8080"

// errSelfRequest is what a scan request to DORM's own dashboard or analyzer
// returns instead of being sent.
var errSelfRequest = errors.New("dorm: request to DORM's own dashboard or analyzer refused")

// targetsDORMItself reports whether u is DORM's own dashboard/API or
// analyzer proxy on this machine. The dashboard refuses browser pages from
// other sites, but a scan request is a plain HTTP client, like curl: a
// target's robots.txt line "Sitemap: http://127.0.0.1:8080/stop", or a
// redirect to that URL, made the scan stop itself, and /scan?targets=...
// would start another one.
func targetsDORMItself(u *url.URL) bool {
	port := u.Port()
	if port != dashboardPort && port != morphAnalyzerPort {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if isLoopbackHost(host) {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified() // 0.0.0.0 and [::] reach this machine too
}

// scanRoute is one scan's way out to the target: proxy, auth header and
// lifetime. Every plugin run gets its own jobRoute on it, so an abandoned
// run can be refused on its own.
type scanRoute struct {
	auth     string
	login    *scanLogin
	viaProxy bool
	closed   *atomic.Bool    // set when the scan ends
	base     *http.Transport // Traffic Morph's live identity
	passive  *passiveFindings
	limiter  *hostLimiter // requests in flight per host, all plugins together
}

// end refuses every further request of the scan and drops its connections.
func (s *scanRoute) end() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	s.base.CloseIdleConnections()
}

// forJob returns the route of one plugin run under policy p. src is how its
// requests are listed on the Proxy page.
// guard is what the run may do to the target.
func (s *scanRoute) forJob(p models.Policy, src traffic.Source, guard writeGuard) *jobRoute {
	j := &jobRoute{guard: guard, policy: p, limiter: s.limiter, login: s.login, run: src.Run, scanClosed: s.closed}
	rt := UARoundTripper{Proxied: s.base, Login: s.login, MaxBody: maxScanBody, ViaProxy: s.viaProxy, Closed: s.closed, JobDone: &j.done, Policy: &j.policy, Source: src, Passive: s.passive, Limiter: s.limiter, Stats: &j.stats, Guard: &j.guard, Held: j.HeldBack}
	anon := rt
	j.anon = &anon
	rt.AuthHeader = s.auth
	j.client = models.NewScanClient(&rt, models.ScanRequestTimeout, true)
	return j
}

// jobRoute is models.JobRoute for one plugin run. abandon (the engine's
// pluginTimeout) refuses the run's further requests and dials, so a plugin
// left running in the background cannot keep scanning.
type jobRoute struct {
	client     *http.Client
	anon       *UARoundTripper
	policy     models.Policy
	limiter    *hostLimiter
	login      *scanLogin
	run        uint64
	scanClosed *atomic.Bool
	done       atomic.Bool
	stats      runStats
	guard      writeGuard
	held       heldBack
}

func (j *jobRoute) Client() *http.Client             { return j.client }
func (j *jobRoute) AnonTransport() http.RoundTripper { return j.anon }
func (j *jobRoute) UserAgent() string                { return morphUserAgent() }
func (j *jobRoute) Done() bool                       { return j.done.Load() || j.scanClosed.Load() }
func (j *jobRoute) abandon()                         { j.done.Store(true) }

func (j *jobRoute) HeldBack(r models.HeldReason, what string) { j.held.add(r, what) }

// writeGuard is what a run may do to the target.
type writeGuard struct {
	writes bool // requests may change something: the user's permission
	off    bool // nothing is held back: a template the user wrote sends what it says
}

// heldBack counts the requests of a plugin run that were not sent, and keeps
// where the first different ones would have gone.
type heldBack struct {
	mu   sync.Mutex
	n    [2]int
	what [2][]string
}

// maxHeldExamples is how many addresses a run names.
const maxHeldExamples = 8

func (h *heldBack) add(r models.HeldReason, what string) {
	if method, u, ok := strings.Cut(what, " "); ok && strings.Contains(u, "://") {
		what = method + " " + sitemapper.ShortAddress(u)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n[r]++
	if len(h.what[r]) < maxHeldExamples && !slices.Contains(h.what[r], what) {
		h.what[r] = append(h.what[r], what)
	}
}

func (h *heldBack) get(r models.HeldReason) (n int, what []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n[r], slices.Clone(h.what[r])
}

// errHeldBack is what a request gets that was not sent because it may change
// something on the target.
var errHeldBack = errors.New("dorm: request not sent, it may change something on the target")

// heldBack reports whether req must not be sent, and notes it. This is the
// one place every request of every check passes; before v2.3.0 the
// permission was up to each plugin, and most never asked.
func (urt *UARoundTripper) heldBack(req *http.Request) bool {
	if urt.Guard == nil || urt.Guard.off || urt.Login == nil {
		return false
	}
	u := req.URL.String()
	what := req.Method + " " + u
	// Logging out would leave the rest of the scan without its login.
	if (req.Method == http.MethodGet || req.Method == http.MethodPost) && urt.Login.carried(req) && sitemapper.EndsSession(u) {
		urt.Held(models.HeldRisky, what)
		return true
	}
	host := urt.Login.target(req.URL.Hostname())
	// The permission to write is not one to delete the account the scan uses.
	if sitemapper.DeletesAt(host, req.Method, u) {
		urt.Held(models.HeldRisky, what)
		return true
	}
	if urt.Guard.writes || models.IsAsksOnly(req) {
		return false
	}
	if !sitemapper.Writes(host, req.Method, u) {
		return false
	}
	urt.Held(models.HeldWrites, what)
	return true
}

// SetActiveClient builds the route for a new scan and makes its root-policy
// client the active one (models.GetClient, the pre-scan crawlers). The
// returned endScan closes it: call it when the scan finishes or is stopped.
// auth goes to hosts and their subdomains only; auth2 is the second test
// account, which plugins send themselves.
func SetActiveClient(auth, auth2 string, hosts []string, proxyEnabled bool, proxyURLStr string, root models.Policy) (route *scanRoute, endScan func()) {
	proxyFunc := scanProxyFunc(proxyEnabled, proxyURLStr)
	customTransport := newScanTransport(proxyFunc)
	route = &scanRoute{
		auth:     auth,
		login:    newScanLogin(hosts, auth, auth2),
		viaProxy: proxyFunc != nil,
		closed:   new(atomic.Bool),
		base:     customTransport,
		limiter:  &hostLimiter{},
	}
	route.passive = newPassiveFindings(route.login)
	currentPassive.Store(route.passive)
	traffic.Reset() // the Proxy page shows one scan at a time
	rootRoute := route.forJob(root, traffic.Source{Plugin: "Pre-scan"}, writeGuard{})
	bg := &UARoundTripper{Proxied: customTransport, ViaProxy: proxyFunc != nil, Background: true, Source: backgroundSource}

	proxyURL := ""
	if proxyFunc != nil {
		proxyURL = proxyURLStr // the browsers connect through it too
		if u, err := parseProxy(proxyURLStr); err == nil {
			proxyURL = u.String()
		}
	}

	activeClientMu.Lock()
	if activeClosed != nil {
		activeClosed.Store(true) // a new scan replaces (and has cancelled) the previous one
	}
	activeClient = rootRoute.client
	activeAnonRT = rootRoute.anon
	activeBgRT = bg
	activeTransport = customTransport
	activeProxyURL = proxyURL
	activeClosed = route.closed
	activeClientMu.Unlock()

	morphScanStarted(proxyEnabled && proxyFunc != nil, proxyURLStr, root)

	// The closed client stays the active one until the next scan: plugins
	// that call models.GetClient() per request must get the refusing client,
	// not a working fallback. Out-of-scan callers use the background route.
	return route, route.end
}

// maxScanBody is the most of one response a scan reads, after decompression;
// the rest is cut off as if the body ended there. Go unpacks gzip on its own,
// so without a cap a target could turn a 600 KB answer into gigabytes of
// memory. It is the largest limit any scan component sets for itself (a
// sitemap.xml).
const maxScanBody = 10 << 20

// cappedBody ends a response body after a fixed number of bytes.
type cappedBody struct {
	io.Reader
	io.Closer
}

// scanLogin is what a scan logs in with, and the hosts that may see it.
type scanLogin struct {
	hosts   []string
	names   []string    // the same as the user typed them: the site map's key
	headers [][2]string // name and value of each test account's header
}

func newScanLogin(hosts []string, accounts ...string) *scanLogin {
	l := &scanLogin{}
	for _, h := range hosts {
		l.hosts = append(l.hosts, asciiHost(h))
		l.names = append(l.names, h)
	}
	for _, a := range accounts {
		req := &http.Request{Header: http.Header{}}
		models.SetAccount(req, a)
		for k := range req.Header {
			if v := req.Header.Get(k); v != "" {
				l.headers = append(l.headers, [2]string{k, v})
			}
		}
	}
	return l
}

// allowed reports whether host is one of the scan's targets, its www twin or
// a subdomain of it.
func (l *scanLogin) allowed(host string) bool { return l.target(host) != "" }

// target returns the scan target host belongs to, or "".
func (l *scanLogin) target(host string) string {
	host = asciiHost(host)
	for i, t := range l.hosts {
		if sitemapper.RelatedHost(t, host) {
			return l.names[i]
		}
	}
	return ""
}

// carried reports whether req is logged in with one of the test accounts.
func (l *scanLogin) carried(req *http.Request) bool {
	return slices.ContainsFunc(l.headers, func(h [2]string) bool { return strings.Contains(req.Header.Get(h[0]), h[1]) })
}

// asciiHost is a host name as DNS has it: a target typed as "çiçek.com" is
// the same site as the "xn--..." its redirects name.
func asciiHost(h string) string {
	if a, err := idna.Lookup.ToASCII(h); err == nil {
		return a
	}
	return h
}

// strip takes the accounts off a request to a host that must not see them. A
// plugin may have set them itself, and http.Client repeats custom headers
// (X-Api-Key) when it follows a redirect to another site.
func (l *scanLogin) strip(req *http.Request) {
	for _, h := range l.headers {
		if strings.Contains(req.Header.Get(h[0]), h[1]) {
			req.Header.Del(h[0])
		}
	}
}

// --- PROXY MIDDLEWARE (The Brain) ---
type UARoundTripper struct {
	Proxied    http.RoundTripper
	AuthHeader string
	Login      *scanLogin       // who may see AuthHeader and the test accounts (nil = no login)
	MaxBody    int64            // most bytes of a response body to hand on (0 = all)
	ViaProxy   bool             // for Traffic Morph telemetry only
	Closed     *atomic.Bool     // the owning scan has ended: refuse (nil = never)
	JobDone    *atomic.Bool     // the owning plugin run was abandoned: refuse (nil = never)
	Policy     *models.Policy   // the scan's policy: the delay (nil = no delay)
	Background bool             // not scan traffic: not counted in Traffic Morph
	Source     traffic.Source   // who sends, for the Proxy page
	Passive    *passiveFindings // gets the answers of the scan's targets (nil = nobody)
	Limiter    *hostLimiter     // the scan's requests in flight per host (nil = no limit)
	Stats      *runStats        // counts the plugin run's requests (nil = nobody)

	Guard *writeGuard                            // what the run may do to the target (nil = anything)
	Held  func(r models.HeldReason, what string) // hears of a request that was not sent
}

// backgroundSource names requests of DORM that belong to no scan.
var backgroundSource = traffic.Source{Plugin: "DORM (background)"}

func (urt *UARoundTripper) refused() bool {
	return (urt.Closed != nil && urt.Closed.Load()) || (urt.JobDone != nil && urt.JobDone.Load())
}

func (urt *UARoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if urt.refused() {
		return nil, errScanClosed
	}
	// Every hop of a redirect comes back through here too.
	if targetsDORMItself(req.URL) {
		return nil, errSelfRequest
	}
	if urt.Login != nil && urt.Login.allowed(req.URL.Hostname()) {
		urt.logIn(req)
	}
	if urt.heldBack(req) {
		return nil, errHeldBack
	}

	// 1. WAF Rate Limiting / Jitter Bypass — first, so the identity below is
	// picked at send time: a NEW IDENTITY during the delay applies to this request.
	// The request's timeout clock (models.NewScanClient) stops meanwhile:
	// waiting is not the target being slow.
	if urt.Policy != nil {
		if d := urt.Policy.Delay(); d > 0 {
			clock := models.RequestClockFrom(req.Context())
			if !clock.Pause() {
				return nil, req.Context().Err()
			}
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-req.Context().Done():
				t.Stop()
				return nil, req.Context().Err()
			}
			clock.Resume()
		}
		if urt.refused() { // the scan ended, or the run was abandoned, during the delay
			return nil, errScanClosed
		}
	}

	// 2. User-Agent Rotation (Bukalemun)
	// The Traffic Morph switch: off at launch, one fixed DORM User-Agent;
	// on, per-request rotation or one sticky persona per identity. A request
	// whose User-Agent is the test payload itself keeps it.
	ua := req.Header.Get("User-Agent")
	if !models.UserAgentKept(req) {
		ua = morphUserAgent()
		req.Header.Set("User-Agent", ua)
	}

	// 3. Auth Injection (Cookie/Token), for the scan's targets only: a
	// redirect or a script on another host must not receive the login.
	if urt.Login != nil && !urt.Login.allowed(req.URL.Hostname()) {
		urt.Login.strip(req)
	} else {
		urt.logIn(req)
	}

	if !urt.Background {
		morphRecordRequest(ua, urt.ViaProxy, req.URL.Hostname())
	}

	var inspect func(*http.Response, []byte)
	if urt.Passive != nil && urt.Passive.wants(req.URL.Hostname()) {
		inspect = func(_ *http.Response, body []byte) { urt.Passive.inspect(req, body) }
	}
	resp, err := urt.send(req, inspect)
	if err == nil && urt.MaxBody > 0 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = cappedBody{io.LimitReader(resp.Body, urt.MaxBody), resp.Body}
	}
	return resp, err
}

// logIn puts the scan's Auth Options header ("Cookie: SESSID=...") on req.
func (urt *UARoundTripper) logIn(req *http.Request) {
	if k, v, ok := strings.Cut(urt.AuthHeader, ":"); ok {
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
}

func initFallbackClient() {
	fallbackOnce.Do(func() {
		t := newScanTransport(nil)
		fallbackAnonRT = &UARoundTripper{Proxied: t, Background: true, Source: backgroundSource}
		fallbackClient = models.NewScanClient(&UARoundTripper{Proxied: t, MaxBody: maxScanBody, Background: true, Source: backgroundSource}, models.ScanRequestTimeout, true)
	})
}

// Client Helper (Used by Plugins)
func getClient() *http.Client {
	activeClientMu.RLock()
	c := activeClient
	activeClientMu.RUnlock()

	if c == nil {
		// Fallback for background tasks running outside an active scan (if any)
		initFallbackClient()
		return fallbackClient
	}

	return c
}

// scanRoundTripper backs models.GetScanTransport, which calls it on every
// request: the current scan route without the auth header, or the direct
// persona fallback before any scan has run.
func scanRoundTripper() http.RoundTripper {
	activeClientMu.RLock()
	rt := activeAnonRT
	activeClientMu.RUnlock()
	if rt == nil {
		initFallbackClient()
		rt = fallbackAnonRT
	}
	return rt
}

// backgroundRoundTripper backs models.BackgroundRoundTripper: the last scan's
// route without its lifetime, or the direct persona fallback before any scan.
func backgroundRoundTripper() http.RoundTripper {
	activeClientMu.RLock()
	rt := activeBgRT
	activeClientMu.RUnlock()
	if rt == nil {
		initFallbackClient()
		rt = fallbackAnonRT
	}
	return rt
}

func getScanProxyURL() string {
	activeClientMu.RLock()
	defer activeClientMu.RUnlock()
	return activeProxyURL
}
