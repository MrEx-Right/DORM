package sqliengine

import (
	"DORM/models"
	"DORM/sitemapper"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ============================================================
//  FORMS & JSON REQUESTS — what the crawler found sent by POST
// ============================================================

const (
	maxSQLiForms  = 25
	maxSQLiFields = 12
)

// postPayloads break out of a quoted string whatever its quote is ('"), and
// out of one whose quotes are doubled or filtered (\). A form may feed an
// UPDATE or a DELETE, so nothing here may widen its WHERE: no OR, and no
// comment that would cut the rest of the statement off. Every form a site
// shows is tested, and most of them store what they get, so there are two
// payloads and not the forty of the GET grid.
var postPayloads = []string{`'"`, `\`}

// sleepPayload is a statement that sleeps once, not once per row, and leaves
// the rest of the query as it is.
type sleepPayload struct{ db, format string }

var sleepPayloads = []sleepPayload{
	// One text for a number, a '...' and a "..." context.
	{"MySQL/MariaDB", `(select(0)from(select(sleep(%d)))v)/*'+(select(0)from(select(sleep(%d)))v)+'"+(select(0)from(select(sleep(%d)))v)+"*/`},
	{"PostgreSQL", `'||(select 1 from pg_sleep(%d))||'`},
	{"PostgreSQL", `(select 1 from pg_sleep(%d))`},
}

func (p sleepPayload) with(seconds int) string {
	return strings.ReplaceAll(p.format, "%d", fmt.Sprint(seconds))
}

// postInput is one value of a form or a JSON request that can be replaced.
type postInput struct {
	where string // the address it is sent to
	kind  string // "form field" or "JSON value"
	name  string
	value string // what it holds when nothing is tested
	costs bool   // it orders or pays: error-based only, the time-based test repeats valid requests

	// send submits the whole request with this one value replaced.
	send func(rc *models.RunContext, value string, unqueued bool) (*http.Response, error)
}

// RunFormInjection tests the POST forms of the site and the JSON requests its
// pages send: error-based first, then time-based. Each request is complete,
// with a fresh CSRF token and a plausible value in every other field.
func RunFormInjection(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	inputs := append(formInputs(rc, target.IP), jsonInputs(rc, target.IP)...)

	type job struct {
		in      postInput
		payload string
	}
	var jobs []job
	for _, in := range inputs {
		for _, p := range postPayloads {
			jobs = append(jobs, job{in, in.value + p})
		}
	}
	if v := rc.First(len(jobs), func(i int) *models.Vulnerability {
		in, payload := jobs[i].in, jobs[i].payload
		body, ok := in.fetch(rc, payload)
		if !ok {
			return nil
		}
		errMsg := firstDBError(body)
		if errMsg == "" {
			return nil
		}
		// The error must come with the payload and go without it, twice: a
		// database that is out of connections shows errors now and then.
		for range 2 {
			if clean, ok := in.fetch(rc, in.value); !ok || strings.Contains(clean, errMsg) {
				return nil
			}
			if body, ok = in.fetch(rc, payload); !ok || !strings.Contains(body, errMsg) {
				return nil
			}
		}
		return &models.Vulnerability{
			Target: target, Name: "SQL Injection (POST Request, Error-Based)", Severity: "CRITICAL", CVSS: 9.8,
			Description: fmt.Sprintf("A database error appears when a quote is added to one value of a POST request, and is gone without it.\nURL: %s\nInput: %s %q\nPayload: %s\nError: %s  DB: %s",
				in.where, in.kind, in.name, payload, errMsg, FingerprintDB(body)),
			Solution:  "Use prepared statements for every value, including hidden fields and JSON.",
			Reference: "CWE-89: SQL Injection / OWASP A03:2021 – Injection",
		}
	}); v != nil {
		return v
	}

	// One at a time: requests side by side slow each other down.
	for _, in := range inputs {
		if rc.Done() || rc.TimeLeft() < 60*time.Second {
			return nil // leave the rest of the engine some time
		}
		if in.costs {
			continue
		}
		if v := timeBasedPost(rc, target, in); v != nil {
			return v
		}
	}
	return nil
}

const postSleep = 5

func timeBasedPost(rc *models.RunContext, target models.ScanTarget, in postInput) *models.Vulnerability {
	base, ok := in.timed(rc, in.value)
	if !ok || base > 3*time.Second {
		return nil
	}
	slept := func(d time.Duration) bool {
		return d >= postSleep*time.Second-300*time.Millisecond && d-base >= (postSleep-2)*time.Second
	}
	for _, p := range sleepPayloads {
		first, ok := in.timed(rc, p.with(postSleep))
		if !ok || !slept(first) {
			continue
		}
		// The delay must follow the number in the payload.
		none, ok := in.timed(rc, p.with(0))
		if !ok || first-none < (postSleep-2)*time.Second {
			continue
		}
		again, ok := in.timed(rc, p.with(postSleep))
		if !ok || !slept(again) {
			continue
		}
		return &models.Vulnerability{
			Target: target, Name: fmt.Sprintf("Blind SQL Injection (POST Request, Time-Based — %s)", p.db), Severity: "CRITICAL", CVSS: 9.8,
			Description: fmt.Sprintf("The database sleeps as long as one value of a POST request tells it to.\nURL: %s\nInput: %s %q\nPayload: %s\nSleep %d s: answered after %.1f s and %.1f s\nSleep 0 s: %.1f s\nPlain value: %.1f s",
				in.where, in.kind, in.name, p.with(postSleep), postSleep, first.Seconds(), again.Seconds(), none.Seconds(), base.Seconds()),
			Solution:  "Use prepared statements for every value, including hidden fields and JSON.",
			Reference: "CWE-89: SQL Injection / OWASP A03:2021 – Injection",
		}
	}
	return nil
}

func (in postInput) fetch(rc *models.RunContext, value string) (string, bool) {
	resp, err := in.send(rc, value, false)
	if err != nil {
		return "", false
	}
	return models.ReadBody(resp, 262144), true
}

// timed is how long the answer took; false without one.
func (in postInput) timed(rc *models.RunContext, value string) (time.Duration, bool) {
	start := time.Now()
	resp, err := in.send(rc, value, true)
	if err != nil {
		return 0, false
	}
	d := time.Since(start)
	_ = resp.Body.Close()
	return d, true
}

// formInputs lists the fields of the site's POST forms. One that may store or
// mail what it gets would do so some thirty times, so without the permission
// to write only searches, logins and the like are tested. One that deletes is
// never sent.
func formInputs(rc *models.RunContext, host string) []postInput {
	var out []postInput
	forms := 0
	for _, f := range sitemapper.Forms(host) {
		if f.Method != http.MethodPost || f.HasCaptcha() {
			continue
		}
		if f.Deletes() {
			rc.HeldBack(models.HeldRisky, "POST "+f.Action)
			continue
		}
		costs := f.Risky()
		if (costs || !f.Lookup()) && !rc.MayWrite("POST "+f.Action) {
			continue
		}
		if forms++; forms > maxSQLiForms {
			break
		}
		values, fields := f.Values(), 0
		seen := map[string]bool{}
		for _, field := range f.Inputs {
			if !values.Has(field.Name) || seen[field.Name] || field.IsToken() || field.Type == "submit" {
				continue
			}
			seen[field.Name] = true
			if fields++; fields > maxSQLiFields {
				break
			}
			value := values.Get(field.Name)
			if value == "" {
				value = "1"
			}
			out = append(out, postInput{
				where: f.Action, kind: "form field", name: field.Name, value: value, costs: costs,
				send: func(rc *models.RunContext, value string, unqueued bool) (*http.Response, error) {
					s := sitemapper.NewFormSession(rc, unqueued)
					form := f
					if f.HasToken() {
						form = s.Open(f)
					}
					v := form.Values()
					v.Set(field.Name, value)
					return s.Submit(form, v)
				},
			})
		}
	}
	return out
}

func jsonInputs(rc *models.RunContext, host string) []postInput {
	sm := sitemapper.GetSiteMap(host)
	if sm == nil {
		return nil
	}
	var out []postInput
	requests := 0
	for _, ep := range sm.Endpoints {
		if ep.Body == "" || (ep.Method != http.MethodPost && ep.Method != http.MethodPut && ep.Method != http.MethodPatch) {
			continue
		}
		if u, err := url.Parse(ep.URL); err != nil || !sitemapper.RelatedHost(host, u.Hostname()) {
			continue
		}
		if ep.Deletes() {
			rc.HeldBack(models.HeldRisky, ep.Method+" "+ep.URL)
			continue
		}
		costs := sitemapper.RiskyURL(ep.URL) || sitemapper.LeftAlone(host, ep.Method, ep.URL)
		asks := !costs && ep.Method == http.MethodPost && sitemapper.LookupURL(ep.URL)
		if !asks && !rc.MayWrite(ep.Method+" "+ep.URL) {
			continue
		}
		if requests++; requests > maxSQLiForms {
			break
		}
		for i, leaf := range jsonLeaves(ep.Body) {
			if i >= maxSQLiFields {
				break
			}
			out = append(out, postInput{
				where: ep.Method + " " + ep.URL, kind: "JSON value", name: strings.Join(leaf.path, "."), value: leaf.value, costs: costs,
				send: func(rc *models.RunContext, value string, unqueued bool) (*http.Response, error) {
					body := ep.Body
					if value != leaf.value {
						body = leaf.replace(ep.Body, value)
					}
					req, err := http.NewRequest(ep.Method, ep.URL, strings.NewReader(body))
					if err != nil {
						return nil, err
					}
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Accept", "application/json, text/plain, */*")
					return sitemapper.NewFormSession(rc, unqueued).Do(req)
				},
			})
		}
	}
	return out
}

// jsonLeaf is a text or number inside a JSON object, at any depth outside of
// lists.
type jsonLeaf struct {
	path  []string
	value string
}

func jsonLeaves(body string) []jsonLeaf {
	var root map[string]any
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	if d.Decode(&root) != nil {
		return nil
	}
	var out []jsonLeaf
	var walk func(m map[string]any, path []string)
	walk = func(m map[string]any, path []string) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			v := m[k]
			if (sitemapper.FormInput{Name: k}).IsToken() {
				continue
			}
			at := append(append([]string{}, path...), k)
			switch x := v.(type) {
			case string:
				out = append(out, jsonLeaf{at, x})
			case json.Number:
				out = append(out, jsonLeaf{at, x.String()})
			case map[string]any:
				walk(x, at)
			}
		}
	}
	walk(root, nil)
	return out
}

func (l jsonLeaf) replace(body, value string) string {
	var root map[string]any
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	if d.Decode(&root) != nil {
		return body
	}
	m := root
	for _, k := range l.path[:len(l.path)-1] {
		m, _ = m[k].(map[string]any)
	}
	if m != nil {
		m[l.path[len(l.path)-1]] = value
	}
	b, err := json.Marshal(root)
	if err != nil {
		return body
	}
	return string(b)
}
