package nuclei

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"DORM/models"
	"DORM/plugins/ssrfengine"
)

// maxBody bounds how much of a response is read for matching.
const maxBody = 2 << 20

// maxCombos bounds one request's payload combinations (a clusterbomb of
// two large wordlists would otherwise send tens of thousands of requests).
// It matches the wordlist line cap, so no library template is cut short:
// the largest today send about 1600 requests.
const maxCombos = 5000

// addDomainVars sets nuclei's domain builtins for a host name, by the
// public suffix list: for www.example.co.uk, RDN is example.co.uk, DN is
// example, TLD is co.uk and SD is www. An IP address, or a name with no
// registrable domain, gets none of them, and neither does SD on the bare
// domain: a request that needs a missing one is not sent.
func addDomainVars(v vars, host string) {
	if host == "" || net.ParseIP(host) != nil {
		return
	}
	rdn, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return
	}
	tld, _ := publicsuffix.PublicSuffix(host)
	v["RDN"] = rdn
	v["DN"] = strings.TrimSuffix(rdn, "."+tld)
	v["TLD"] = tld
	if sd := strings.TrimSuffix(host, "."+rdn); sd != host {
		v["SD"] = sd
	}
}

var errOutOfScope = errors.New("request leaves the scan target")

// response is one HTTP exchange, as matchers and extractors see it.
type response struct {
	url      string
	status   int
	headers  http.Header
	cookies  []*http.Cookie
	body     string
	duration float64
	rawReq   string
}

// dslMap is the response as nuclei's DSL names it.
func (r *response) dslMap() map[string]any {
	var hb strings.Builder
	keys := make([]string, 0, len(r.headers))
	for k := range r.headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	m := make(map[string]any, len(keys)+16)
	for _, k := range keys {
		for _, v := range r.headers[k] {
			hb.WriteString(k)
			hb.WriteString(": ")
			hb.WriteString(v)
			hb.WriteString("\r\n")
		}
		m[normKey(k)] = strings.Join(r.headers[k], " ")
	}
	headers := hb.String()
	cl := len(r.body)
	if v := r.headers.Get("Content-Length"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cl = n
		}
	}
	full := fmt.Sprintf("HTTP/1.1 %d %s\r\n%s\r\n%s", r.status, http.StatusText(r.status), headers, r.body)
	m["body"] = r.body
	m["header"] = headers
	m["all_headers"] = headers
	m["status_code"] = float64(r.status)
	m["content_length"] = float64(cl)
	m["content_type"] = r.headers.Get("Content-Type")
	m["response"] = full
	m["raw"] = full
	m["all"] = headers + r.body
	m["duration"] = r.duration
	m["request"] = r.rawReq
	m["matched"] = r.url
	if u, err := url.Parse(r.url); err == nil {
		m["host"] = u.Hostname()
	}
	return m
}

// normKey is nuclei's DSL name for a header: lower case, - as _.
func normKey(k string) string { return strings.ReplaceAll(strings.ToLower(k), "-", "_") }

// run is one template on one target.
type run struct {
	rc     *models.RunContext
	t      *Template
	target models.ScanTarget
	host   string // the target's host name, for the scope check
	root   string // scheme://host[:port]
	jar    http.CookieJar
	base   vars
	oastID string
	oast   *ssrfengine.OASTSession
}

// Execute runs t against target and returns the finding, or nil.
//
// userVars are the scan's template variables (nuclei's -var), such as
// username and password for authenticated templates; a template that
// needs one the user did not give does not run.
func (t *Template) Execute(rc *models.RunContext, target models.ScanTarget, userVars map[string]string) *models.Vulnerability {
	root := models.GetURL(target, "")
	u, err := url.Parse(root)
	if err != nil {
		return nil
	}
	r := &run{rc: rc, t: t, target: target, host: strings.ToLower(u.Hostname()), root: root}
	r.jar, _ = cookiejar.New(nil)
	r.base = vars{
		"BaseURL":  root,
		"RootURL":  root,
		"Hostname": u.Host,
		"Host":     u.Hostname(),
		"FQDN":     u.Hostname(),
		"Port":     strconv.Itoa(target.Port),
		"Path":     "",
		"File":     "",
		"Scheme":   u.Scheme,
		"randstr":  randFrom(alnum, 27),
	}
	for i := 1; i <= 10; i++ {
		r.base["randstr_"+strconv.Itoa(i)] = randFrom(alnum, 27)
	}
	addDomainVars(r.base, r.host)

	if t.needOAST {
		r.oast = ssrfengine.ActiveOAST()
		if r.oast == nil {
			return nil // no OOB server for this scan: the template cannot prove anything
		}
		id, host := r.oast.NewHost()
		r.oastID = id
		r.base["interactsh-url"] = host
	}

	for k, x := range userVars {
		if _, builtin := r.base[k]; !builtin {
			r.base[k] = x
		}
	}
	for _, p := range t.vars {
		if x, ok := userVars[p.k]; ok {
			r.base[p.k] = x // the user's value wins over the template's default
			continue
		}
		val, err := interpolate(p.v, r.base)
		if err != nil {
			return nil
		}
		r.base[p.k] = val
	}

	if t.flow != nil {
		// nuclei reports each http(N) call's match as it happens, except
		// matches of internal matchers (a gate such as "is this Cherokee?").
		// The last reportable match is the finding.
		var last *matchResult
		for _, st := range t.flow {
			r.evalFlow(st, &last)
			if r.rc.Done() {
				return nil
			}
		}
		if last != nil {
			return r.finding(last)
		}
		return nil
	}

	for _, req := range t.reqs {
		if m := r.runRequest(req); m != nil && !m.internal {
			return r.finding(m)
		}
		if r.rc.Done() {
			return nil
		}
	}
	return nil
}

// evalFlow runs a flow statement: http(N) runs the N-th request block and
// is true when it matched; && || ! and parentheses short-circuit as in JS.
func (r *run) evalFlow(e *expr, last **matchResult) bool {
	switch e.kind {
	case eLit:
		return truthy(e.val)
	case eUnary:
		return !r.evalFlow(e.args[0], last)
	case eBinary:
		switch e.name {
		case "&&":
			return r.evalFlow(e.args[0], last) && r.evalFlow(e.args[1], last)
		case "||":
			return r.evalFlow(e.args[0], last) || r.evalFlow(e.args[1], last)
		}
	case eCall:
		if e.name != "http" || len(e.args) != 1 || e.args[0].kind != eLit || r.rc.Done() {
			return false
		}
		req := r.t.flowRequest(e.args[0].val)
		if req == nil {
			return false
		}
		m := r.runRequest(req)
		if m == nil {
			return false
		}
		if !m.internal {
			*last = m
		}
		return true
	}
	return false
}

// flowRequest is the request a flow's http(N) or http('id') names.
func (t *Template) flowRequest(arg any) *Request {
	if id, ok := arg.(string); ok {
		for _, r := range t.reqs {
			if r.ID == id {
				return r
			}
		}
		return nil
	}
	n, _ := toNumber(arg)
	if int(n) < 1 || int(n) > len(t.reqs) {
		return nil
	}
	return t.reqs[int(n)-1]
}

// matchResult is one request block's match.
type matchResult struct {
	resp     *response
	matcher  string
	public   []string
	internal bool // every matcher that decided it is internal: not reported
}

// item is one path or raw entry of a request.
type item struct {
	raw  bool
	text string
}

func (req *Request) items() []item {
	var out []item
	for _, p := range req.Path {
		out = append(out, item{text: p})
	}
	for _, p := range req.Raw {
		out = append(out, item{raw: true, text: p})
	}
	return out
}

func (r *run) runRequest(req *Request) *matchResult {
	items := req.items()
	combos := req.combos()
	if req.ReqCondition {
		for _, combo := range combos {
			if r.rc.Done() {
				return nil
			}
			if m := r.runChain(req, items, r.comboVars(combo)); m != nil {
				return m
			}
		}
		return nil
	}

	// Each (payload combination, path) pair is one independent request.
	n := len(combos) * len(items)
	one := func(i int) *matchResult {
		v := r.comboVars(combos[i/len(items)])
		resp, err := r.send(req, items[i%len(items)], v)
		if err != nil {
			return nil
		}
		m := resp.dslMap()
		r.addOAST(req, m)
		public := r.extract(req, resp, m, v)
		if len(req.Matchers) == 0 {
			if len(public) > 0 {
				return &matchResult{resp: resp, public: public}
			}
			return nil
		}
		if hit, name, internal := r.match(req, m, v); hit {
			return &matchResult{resp: resp, matcher: name, public: public, internal: internal}
		}
		return nil
	}
	workers := 1
	if req.parallelSafe() {
		workers = r.rc.Workers()
	}
	return firstMatch(r.rc, workers, n, one)
}

// comboVars is the run's variables plus one payload combination.
func (r *run) comboVars(combo map[string]string) vars {
	v := r.base.clone()
	for k, x := range combo {
		v[k] = x
	}
	return v
}

// runChain sends a req-condition block's requests in order and matches
// them together (body_1, status_code_2, ...).
func (r *run) runChain(req *Request, items []item, v vars) *matchResult {
	merged := map[string]any{}
	var last *response
	for i, it := range items {
		resp, err := r.send(req, it, v)
		if err != nil {
			return nil
		}
		m := resp.dslMap()
		r.extract(req, resp, m, v)
		for k, x := range m {
			merged[k+"_"+strconv.Itoa(i+1)] = x
			merged[k] = x
		}
		last = resp
	}
	if last == nil {
		return nil
	}
	r.addOAST(req, merged)
	public := r.extract(req, last, merged, v)
	if hit, name, internal := r.match(req, merged, v); hit || (len(req.Matchers) == 0 && len(public) > 0) {
		return &matchResult{resp: last, matcher: name, public: public, internal: internal}
	}
	return nil
}

// parallelSafe reports whether the block's requests may be in flight
// together: none feeds a variable to the next (named extractors), none
// measures response time (duration), and none waits on out-of-band hits.
func (req *Request) parallelSafe() bool {
	for _, e := range req.Extractors {
		if e.Name != "" {
			return false
		}
	}
	return !req.measuresTime() && !req.usesOAST()
}

func (req *Request) measuresTime() bool {
	for _, m := range req.Matchers {
		for _, d := range m.DSL {
			if strings.Contains(d, "duration") {
				return true
			}
		}
	}
	return false
}

// firstMatch runs fn(0..n-1) on up to workers goroutines and returns the
// match of the lowest i that has one, as a sequential loop would. Work past
// a match, and all work once the run is done, is skipped.
func firstMatch(rc *models.RunContext, workers, n int, fn func(i int) *matchResult) *matchResult {
	if workers <= 1 || n <= 1 {
		for i := 0; i < n; i++ {
			if rc.Done() {
				return nil
			}
			if m := fn(i); m != nil {
				return m
			}
		}
		return nil
	}
	var (
		next  atomic.Int64
		best  atomic.Int64
		mu    sync.Mutex
		found = map[int64]*matchResult{}
		wg    sync.WaitGroup
	)
	best.Store(int64(n))
	for k := 0; k < workers && k < n; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1) - 1
				if i >= int64(n) || i >= best.Load() || rc.Done() {
					return
				}
				if m := fn(int(i)); m != nil {
					mu.Lock()
					found[i] = m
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
	if b := best.Load(); b < int64(n) {
		return found[b]
	}
	return nil
}

// requestCount is the most requests the template sends to one target: each
// block's payload combinations times its paths (a flow may send fewer).
func (t *Template) requestCount() int {
	n := 0
	for _, req := range t.reqs {
		n += len(req.combos()) * len(req.items())
	}
	return n
}

// combos expands the request's payloads under its attack type.
func (req *Request) combos() []map[string]string {
	if len(req.payloads) == 0 {
		return []map[string]string{nil}
	}
	keys := make([]string, 0, len(req.payloads))
	for k := range req.payloads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []map[string]string
	switch strings.ToLower(req.Attack) {
	case "pitchfork":
		n := -1
		for _, k := range keys {
			if n < 0 || len(req.payloads[k]) < n {
				n = len(req.payloads[k])
			}
		}
		for i := 0; i < n && len(out) < maxCombos; i++ {
			c := map[string]string{}
			for _, k := range keys {
				c[k] = req.payloads[k][i]
			}
			out = append(out, c)
		}
	case "clusterbomb":
		out = []map[string]string{{}}
		for _, k := range keys {
			var next []map[string]string
			for _, c := range out {
				for _, val := range req.payloads[k] {
					if len(next) >= maxCombos {
						break
					}
					nc := make(map[string]string, len(c)+1)
					for a, b := range c {
						nc[a] = b
					}
					nc[k] = val
					next = append(next, nc)
				}
			}
			out = next
		}
	default: // batteringram, nuclei's default: one value in every position
		for _, k := range keys {
			for _, val := range req.payloads[k] {
				if len(out) >= maxCombos {
					break
				}
				c := map[string]string{}
				for _, k2 := range keys {
					c[k2] = val
				}
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		return []map[string]string{nil}
	}
	return out
}

// ---- sending ----

type rawRequest struct {
	method  string
	target  string
	headers [][2]string
	body    string
}

// parseRaw reads a raw request block (request line, headers, blank line,
// body). nuclei's @annotations before the request line are dropped.
func parseRaw(text string) (*rawRequest, error) {
	text = strings.TrimLeft(text, "\r\n\t ")
	lines := strings.Split(text, "\n")
	i := 0
	for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "@") {
		i++
	}
	if i >= len(lines) {
		return nil, errors.New("empty raw request")
	}
	line := strings.TrimRight(lines[i], "\r")
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return nil, fmt.Errorf("bad request line %q", line)
	}
	rr := &rawRequest{method: line[:sp]}
	rest := strings.TrimSpace(line[sp+1:])
	if h := strings.LastIndex(rest, " HTTP/"); h >= 0 {
		rest = rest[:h]
	}
	rr.target = rest
	i++
	for ; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(l) == "" {
			i++
			break
		}
		c := strings.IndexByte(l, ':')
		if c <= 0 {
			continue
		}
		rr.headers = append(rr.headers, [2]string{strings.TrimSpace(l[:c]), strings.TrimLeft(l[c+1:], " \t")})
	}
	if i < len(lines) {
		rr.body = strings.TrimRight(strings.Join(lines[i:], "\n"), "\r\n")
	}
	return rr, nil
}

// buildURL turns a template URL into a *url.URL, keeping odd paths
// (/..;/, %2e%2e, unencoded spaces) as written: nuclei sends them verbatim.
func buildURL(raw string) (*url.URL, error) {
	sch := strings.Index(raw, "://")
	if sch < 0 {
		return nil, fmt.Errorf("not a URL: %q", raw)
	}
	rest := raw[sch+3:]
	slash := strings.IndexAny(rest, "/?")
	host, path := rest, "/"
	if slash >= 0 {
		host, path = rest[:slash], rest[slash:]
		if strings.HasPrefix(path, "?") {
			path = "/" + path
		}
	}
	// {{BaseURL}}:9182 on a target that already has a port gives
	// host:8080:9182: the template's port wins, as in nuclei.
	if !strings.HasPrefix(host, "[") && strings.Count(host, ":") > 1 {
		first := strings.IndexByte(host, ':')
		last := strings.LastIndexByte(host, ':')
		host = host[:first] + host[last:]
		raw = raw[:sch+3] + host + path
		if slash < 0 {
			raw = raw[:len(raw)-1]
		}
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u, nil
	}
	return &url.URL{Scheme: raw[:sch], Host: host, Opaque: path}, nil
}

func (r *run) send(req *Request, it item, v vars) (*response, error) {
	var (
		method  = req.Method
		target  string
		absForm string // an absolute-form request target to another host
		body    string
		headers [][2]string
	)
	if method == "" {
		method = http.MethodGet
	}
	if it.raw {
		text, err := interpolate(it.text, v)
		if err != nil && !req.SkipVariablesCheck {
			return nil, err
		}
		rr, err := parseRaw(text)
		if err != nil {
			return nil, err
		}
		method, body, headers = rr.method, rr.body, rr.headers
		switch {
		case strings.HasPrefix(rr.target, "http://") || strings.HasPrefix(rr.target, "https://"):
			target = rr.target
			if au, err := buildURL(rr.target); err == nil && !strings.EqualFold(au.Hostname(), r.host) {
				// An absolute-form request line naming another host (SSRF
				// and proxy checks: GET http://127.0.0.1:8080/x with
				// Host: target) still goes to the target, request line
				// as written.
				absForm = rr.target
				target = r.root
			}
		case strings.HasPrefix(rr.target, "/"):
			target = r.root + rr.target
		default:
			target = r.root + "/" + rr.target
		}
	} else {
		var err error
		if target, err = interpolate(it.text, v); err != nil && !req.SkipVariablesCheck {
			return nil, err
		}
		if body, err = interpolate(req.Body, v); err != nil && !req.SkipVariablesCheck {
			return nil, err
		}
		hk := make([]string, 0, len(req.Headers))
		for k := range req.Headers {
			hk = append(hk, k)
		}
		sort.Strings(hk)
		for _, k := range hk {
			val, err := interpolate(req.Headers[k], v)
			if err != nil && !req.SkipVariablesCheck {
				return nil, err
			}
			headers = append(headers, [2]string{k, val})
		}
	}

	u, err := buildURL(target)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Hostname(), r.host) {
		return nil, errOutOfScope
	}

	var rb io.Reader
	if body != "" {
		rb = strings.NewReader(body)
	}
	hreq, err := http.NewRequestWithContext(r.rc.Context(), method, r.root, rb)
	if err != nil {
		return nil, err
	}
	hreq.URL = u
	hreq.Host = u.Host
	if absForm != "" {
		// An Opaque that does not start with "//" is the request line's
		// target verbatim; Scheme and Host still pick the connection.
		hreq.URL = &url.URL{Scheme: u.Scheme, Host: u.Host, Opaque: absForm}
	}
	for _, h := range headers {
		switch strings.ToLower(h[0]) {
		case "host":
			hreq.Host = h[1]
		case "content-length", "transfer-encoding", "connection":
			// computed by net/http
		default:
			hreq.Header.Add(h[0], h[1])
		}
	}

	base := r.rc.Client()
	client := &http.Client{
		Transport: base.Transport,
		Timeout:   base.Timeout,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if !req.Redirects && !req.HostRedirects {
				return http.ErrUseLastResponse
			}
			limit := req.MaxRedirects
			if limit <= 0 {
				limit = 10
			}
			if len(via) >= limit || !strings.EqualFold(next.URL.Hostname(), r.host) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	if !req.DisableCookie {
		client.Jar = r.jar
	}
	if req.measuresTime() {
		client = models.Unqueued(client)
	}

	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, err
	}
	limit := int64(maxBody)
	if req.MaxSize > 0 && int64(req.MaxSize) < limit {
		limit = int64(req.MaxSize)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()

	var rq strings.Builder
	rq.WriteString(method + " " + hreq.URL.RequestURI() + " HTTP/1.1\r\nHost: " + hreq.Host + "\r\n")
	for _, h := range headers {
		rq.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	rq.WriteString("\r\n" + body)

	final := u.String()
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL != u {
		final = resp.Request.URL.String()
	}
	return &response{
		url:      final,
		status:   resp.StatusCode,
		headers:  resp.Header,
		cookies:  resp.Cookies(),
		body:     string(b),
		duration: time.Since(start).Seconds(),
		rawReq:   rq.String(),
	}, nil
}

// ---- out-of-band ----

var (
	oastPollMu   sync.Mutex
	oastLastPoll time.Time
)

// addOAST waits briefly for interactions with this run's interactsh host
// and adds them to m, for matchers on interactsh_protocol/request.
func (r *run) addOAST(req *Request, m map[string]any) {
	if r.oast == nil || !req.usesOAST() {
		return
	}
	var hits []ssrfengine.Interaction
	for i := 0; i < 6; i++ {
		if hits = r.oast.Hits(r.oastID); len(hits) > 0 || r.rc.Done() {
			break
		}
		oastPollMu.Lock()
		if time.Since(oastLastPoll) >= time.Second {
			oastLastPoll = time.Now()
			ctx, cancel := context.WithTimeout(r.rc.Context(), 10*time.Second)
			_ = r.oast.Poll(ctx)
			cancel()
		}
		oastPollMu.Unlock()
		if hits = r.oast.Hits(r.oastID); len(hits) > 0 {
			break
		}
		select {
		case <-time.After(time.Second):
		case <-r.rc.Context().Done():
			return
		}
	}
	var protos, reqs, resps []string
	for _, h := range hits {
		protos = append(protos, h.Protocol)
		reqs = append(reqs, h.RawRequest)
		resps = append(resps, h.RawResponse)
	}
	m["interactsh_protocol"] = strings.Join(protos, "\n")
	m["interactsh_request"] = strings.Join(reqs, "\n")
	m["interactsh_response"] = strings.Join(resps, "\n")
}

func (req *Request) usesOAST() bool {
	for _, mt := range req.Matchers {
		if strings.HasPrefix(mt.Part, "interactsh") {
			return true
		}
		for _, d := range mt.DSL {
			if strings.Contains(d, "interactsh") {
				return true
			}
		}
	}
	return false
}

// ---- matchers ----

func (r *run) lookup(m map[string]any, v vars) env {
	return func(name string) (any, bool) {
		if x, ok := m[name]; ok {
			return x, true
		}
		if s, ok := v[name]; ok {
			return s, true
		}
		return nil, false
	}
}

// match evaluates the request's matchers; name is the first named matcher
// that matched, internal whether the matchers that decided it are all
// internal (nuclei does not report those).
func (r *run) match(req *Request, m map[string]any, v vars) (hit bool, name string, internal bool) {
	and := strings.EqualFold(req.MatchersCondition, "and")
	internal = true
	for _, mt := range req.Matchers {
		ok := r.matchOne(mt, m, v)
		if and && !ok {
			return false, "", false
		}
		if ok {
			hit = true
			internal = internal && mt.Internal
			if name == "" && mt.Name != "" {
				name = mt.Name
			}
			if !and {
				return true, name, internal
			}
		}
	}
	return hit, name, hit && internal
}

func (r *run) matchOne(mt *Matcher, m map[string]any, v vars) bool {
	part := mt.Part
	if part == "" {
		part = "body"
	}
	haystack := toString(m[part])
	and := strings.EqualFold(mt.Condition, "and")
	all := func(n int, test func(i int) bool) bool {
		if n == 0 {
			return false
		}
		for i := 0; i < n; i++ {
			ok := test(i)
			if and && !ok {
				return false
			}
			if !and && ok {
				return true
			}
		}
		return and
	}

	var ok bool
	switch mt.Type {
	case "status":
		code, _ := m["status_code"].(float64)
		for _, s := range mt.Status {
			if float64(s) == code {
				ok = true
				break
			}
		}
	case "size":
		size, _ := m["content_length"].(float64)
		for _, s := range mt.Size {
			if float64(s) == size {
				ok = true
				break
			}
		}
	case "word":
		hs := haystack
		if mt.CaseInsensitive {
			hs = strings.ToLower(hs)
		}
		ok = all(len(mt.Words), func(i int) bool {
			w := mt.Words[i]
			if strings.Contains(w, "{{") {
				var err error
				if w, err = interpolate(w, mergedVars(m, v)); err != nil {
					return false
				}
			}
			if strings.EqualFold(mt.Encoding, "hex") {
				b, err := hex.DecodeString(w)
				if err != nil {
					return false
				}
				w = string(b)
			}
			if mt.CaseInsensitive {
				w = strings.ToLower(w)
			}
			return strings.Contains(hs, w)
		})
	case "regex":
		ok = all(len(mt.Regex), func(i int) bool {
			re := mt.res[i]
			if re == nil {
				p, err := interpolate(mt.Regex[i], mergedVars(m, v))
				if err != nil {
					return false
				}
				if re, err = cachedRegexp(p); err != nil {
					return false
				}
			}
			return re.MatchString(haystack)
		})
	case "binary":
		ok = all(len(mt.Binary), func(i int) bool {
			b, err := hex.DecodeString(mt.Binary[i])
			return err == nil && strings.Contains(haystack, string(b))
		})
	case "dsl":
		e := r.lookup(m, v)
		ok = all(len(mt.DSL), func(i int) bool {
			ex := mt.dsl[i]
			if ex == nil {
				src, err := interpolate(mt.DSL[i], mergedVars(m, v))
				if err != nil {
					return false
				}
				if ex, err = compileExpr(src); err != nil {
					return false
				}
			}
			out, err := ex.eval(e)
			return err == nil && truthy(out)
		})
	}
	if mt.Negative {
		return !ok
	}
	return ok
}

// mergedVars is v plus the string response fields, for placeholders in
// matcher words, regexes and DSL.
func mergedVars(m map[string]any, v vars) vars {
	out := v.clone()
	for k, x := range m {
		if _, ok := out[k]; !ok {
			if s, ok := x.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

// ---- extractors ----

// extract runs the request's extractors. A named extractor's first value
// becomes a variable for the template's later requests (nuclei's dynamic
// values); the values of non-internal extractors are returned for the
// finding.
func (r *run) extract(req *Request, resp *response, m map[string]any, v vars) []string {
	var public []string
	var parsed any
	jsonDone := false
	for _, ex := range req.Extractors {
		part := ex.Part
		if part == "" {
			part = "body"
		}
		haystack := toString(m[part])
		var vals []string
		switch ex.Type {
		case "regex":
			for _, re := range ex.res {
				for _, sm := range re.FindAllStringSubmatch(haystack, 20) {
					if ex.Group < len(sm) {
						vals = append(vals, sm[ex.Group])
					}
				}
			}
		case "kval":
			for _, k := range ex.KVal {
				nk := normKey(k)
				if x, ok := m[nk]; ok {
					vals = append(vals, toString(x))
					continue
				}
				for _, c := range resp.cookies {
					if normKey(c.Name) == nk {
						vals = append(vals, c.Value)
						break
					}
				}
			}
		case "json":
			if !jsonDone {
				jsonDone = true
				_ = json.Unmarshal([]byte(toString(m["body"])), &parsed)
			}
			if parsed != nil {
				for _, p := range ex.jq {
					vals = append(vals, p.run(parsed)...)
				}
			}
		case "dsl":
			e := r.lookup(m, v)
			for _, ex2 := range ex.dsl {
				if out, err := ex2.eval(e); err == nil {
					if s := toString(out); s != "" {
						vals = append(vals, s)
					}
				}
			}
		}
		vals = dedupe(vals)
		if len(vals) == 0 {
			continue
		}
		if ex.Name != "" {
			v[ex.Name] = vals[0]
			r.base[ex.Name] = vals[0]
		}
		if !ex.Internal {
			public = append(public, vals...)
		}
	}
	return dedupe(public)
}

func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ---- finding ----

var defaultCVSS = map[string]float64{"critical": 9.0, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0}

func (r *run) finding(mr *matchResult) *models.Vulnerability {
	t := r.t
	resp, matcher, extracted := mr.resp, mr.matcher, mr.public
	var d strings.Builder
	if desc := strings.TrimSpace(t.Info.Description); desc != "" {
		d.WriteString(desc)
		d.WriteString("\n\n")
	}
	if imp := strings.TrimSpace(t.Info.Impact); imp != "" {
		d.WriteString("Impact: " + imp + "\n\n")
	}
	d.WriteString("Nuclei template: " + t.ID + "\n")
	d.WriteString("Matched at: " + resp.url + "\n")
	if matcher != "" {
		d.WriteString("Matcher: " + matcher + "\n")
	}
	if len(extracted) > 0 {
		if len(extracted) > 10 {
			extracted = extracted[:10]
		}
		d.WriteString("Extracted: " + strings.Join(extracted, ", ") + "\n")
	}
	if cves := t.Info.Classification.CVEID.CSV(); len(cves) > 0 {
		d.WriteString("CVE: " + strings.ToUpper(strings.Join(cves, ", ")) + "\n")
	}
	if cwes := t.Info.Classification.CWEID.CSV(); len(cwes) > 0 {
		d.WriteString("CWE: " + strings.ToUpper(strings.Join(cwes, ", ")) + "\n")
	}
	if t.Info.Classification.CVSSMetrics != "" {
		d.WriteString("CVSS vector: " + t.Info.Classification.CVSSMetrics + "\n")
	}

	cvss := t.Info.Classification.CVSSScore
	if cvss == 0 {
		cvss = defaultCVSS[t.Severity]
	}
	solution := strings.TrimSpace(t.Info.Remediation)
	if solution == "" {
		solution = "Apply the vendor's fix or mitigation listed in the references, or restrict access to the affected endpoint."
	}
	ref := "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + t.Path
	for _, x := range t.Info.Reference {
		if x = strings.TrimSpace(x); x != "" {
			ref = x
			break
		}
	}
	return &models.Vulnerability{
		Target:      r.target,
		Name:        t.Info.Name,
		Severity:    strings.ToUpper(t.Severity),
		CVSS:        cvss,
		Description: strings.TrimRight(d.String(), "\n"),
		Solution:    solution,
		Reference:   ref,
	}
}
