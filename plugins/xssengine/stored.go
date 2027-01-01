package xssengine

import (
	"DORM/models"
	"DORM/sitemapper"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

// ============================================================
//  STORED XSS — "Form Tracer"
// ============================================================

// StoredXSSPlugin is an entry of its own in the plugin list, not a phase of
// XSSPlugin: a run returns one finding, so a reflected XSS would hide a
// stored one, and only this part needs the permission to write.
//
// It sends the site's own forms with a marked text in them and then
// looks for the text on the site's pages, in a new session. It writes to the
// target, so it runs only with the user's permission (WritesAllowed).
//
// The marker is an element no browser knows, with an onclick that does
// nothing: <dsx... onclick=1>. A visitor who comes across it sees nothing and
// runs nothing, but where it arrives as an element with its onclick, any
// other element with any other handler would have arrived too.
type StoredXSSPlugin struct{}

func (p *StoredXSSPlugin) Name() string { return "Stored XSS (Form Tracer)" }

const (
	maxStoredForms = 15
	maxStoredPages = 80
)

// storedXSSDone holds "scanID|host": the forms belong to the host, and the
// site on port 80 and on 443 would get every entry twice.
var storedXSSDone sync.Map

// storedProbe is one marked text sent in one field.
type storedProbe struct {
	form  sitemapper.Form
	field string
	tag   string
}

func (p storedProbe) payload() string { return `Dorm"'><` + p.tag + ` onclick=1>` }

// markerState is how a marker shows on a page, from worst to best.
type markerState int

const (
	markerAbsent  markerState = iota
	markerText                // there, but only as text
	markerElement             // an element, its onclick filtered out
	markerRaw                 // unescaped inside <textarea> or <title>, which it could close
	markerActive              // an element with its onclick
)

func (p *StoredXSSPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}
	sm := sitemapper.GetSiteMap(target.IP)
	if sm == nil {
		return nil
	}
	var forms []sitemapper.Form
	for _, f := range sitemapper.Forms(target.IP) {
		// A login or registration is no place for a public text, and a
		// form behind a captcha would only be refused.
		if f.Method != http.MethodPost || f.HasPassword() || f.HasCaptcha() || !slices.ContainsFunc(f.Inputs, sitemapper.FormInput.FreeText) {
			continue
		}
		if f.Risky() {
			rc.HeldBack(models.HeldRisky, "POST "+f.Action)
			continue
		}
		if !rc.MayWrite("POST " + f.Action) {
			continue
		}
		if len(forms) < maxStoredForms {
			forms = append(forms, f)
		}
	}
	if len(forms) == 0 {
		return nil
	}
	if sm.ScanID != "" {
		if _, taken := storedXSSDone.LoadOrStore(sm.ScanID+"|"+target.IP, true); taken {
			return nil
		}
	}

	t := &formTracer{rc: rc, host: target.IP, run: "dsx" + models.RandomToken(), pages: map[string]bool{}}
	for _, pg := range sm.Pages {
		if pg.StatusCode == 0 || pg.StatusCode == http.StatusOK {
			t.addPage(pg.URL)
		}
	}

	// Round 1 marks every text field at once. A form whose marker shows up
	// nowhere, not even escaped, may have refused one of them (a name with a
	// "<" in it), so round 2 marks its main field alone.
	for i, f := range forms {
		t.submit(i, f, false)
	}
	t.sweep()
	again := false
	for i, f := range forms {
		if !t.seenForm(i) && t.submit(i, f, true) {
			again = true
		}
	}
	if again {
		t.sweep()
	}
	who := map[int]string{}
	for n := range t.probes {
		if t.best[n].state > markerText {
			if w, ok := t.audience(n); ok {
				who[n] = w
			}
		}
	}
	t.retryOverwritten(forms, who)
	t.restore()
	return t.report(target, who)
}

type formTracer struct {
	rc     *models.RunContext
	host   string
	run    string
	probes []storedProbe
	byForm map[int][]int           // form index -> its probes
	before map[int]sitemapper.Form // the forms that took an entry, as the crawl found them
	landed map[int]string          // form index -> the page the site went to after the entry
	sent   []string                // the forms that took an entry

	order []string
	pages map[string]bool

	mu   sync.Mutex
	best map[int]markerHit
}

// markerHit is the page a marker shows on worst.
type markerHit struct {
	state markerState
	page  string
	csp   bool
}

func (t *formTracer) addPage(u string) {
	p, err := url.Parse(u)
	if err != nil || !sitemapper.RelatedHost(t.host, p.Hostname()) || sitemapper.RiskyLink(u) || strings.Contains(u, t.run) {
		return // with the marker in the address, the page only writes the address back
	}
	p.Fragment = ""
	if u = p.String(); !t.pages[u] && len(t.order) < maxStoredPages {
		t.pages[u] = true
		t.order = append(t.order, u)
	}
}

// submit sends form i with markers and notes the pages the answer leads to.
// It reports whether anything was sent.
func (t *formTracer) submit(i int, f sitemapper.Form, mainFieldOnly bool) bool {
	if t.rc.Done() || t.rc.TimeLeft() < 30*time.Second {
		return false
	}
	s := sitemapper.NewFormSession(t.rc, false)
	crawled := f
	f = s.Open(f)
	var fields []string
	for _, in := range f.Inputs {
		if in.AnyText() {
			fields = append(fields, in.Name)
		}
	}
	if len(fields) == 0 {
		for _, in := range f.Inputs {
			if in.FreeText() {
				fields = append(fields, in.Name)
			}
		}
	}
	if mainFieldOnly {
		if len(fields) < 2 {
			return false // round 1 did just that
		}
		main := fields[len(fields)-1]
		for _, in := range f.Inputs {
			if in.Type == "textarea" && in.FreeText() {
				main = in.Name
			}
		}
		fields = []string{main}
	}
	if len(fields) == 0 {
		return false
	}

	v := f.Values()
	if t.byForm == nil {
		t.byForm, t.best, t.before, t.landed = map[int][]int{}, map[int]markerHit{}, map[int]sitemapper.Form{}, map[int]string{}
	}
	for _, name := range fields {
		pr := storedProbe{form: f, field: name, tag: fmt.Sprintf("%sn%d", t.run, len(t.probes))}
		t.byForm[i] = append(t.byForm[i], len(t.probes))
		t.probes = append(t.probes, pr)
		v.Set(name, pr.payload())
	}
	resp, err := s.Submit(f, v)
	if err != nil {
		return false
	}
	body := models.ReadBody(resp, 1<<20)
	if resp.StatusCode < 400 {
		if where := f.PageURL; !slices.Contains(t.sent, where) {
			t.sent = append(t.sent, where)
		}
		t.before[i] = crawled // by now it may hold what another check sent
		t.landed[i] = resp.Request.URL.String()
	}

	// The entry shows on the form's page, on the page the site goes to
	// afterwards, or on one of the pages those link to.
	t.addPage(f.PageURL)
	final := resp.Request.URL
	t.addPage(final.String())
	links, _, _ := sitemapper.NewCrawlerForDOM(final, body, final.String()).ExtractAll()
	for _, l := range links[:min(len(links), 40)] {
		t.addPage(l)
	}
	return true
}

func (t *formTracer) seenForm(i int) bool {
	return slices.ContainsFunc(t.byForm[i], func(p int) bool { return t.best[p].state != markerAbsent })
}

// retryOverwritten sends the markers again to the forms that hold one value,
// a profile or a setting. The other checks of the scan fill in those forms
// too, and a marker they replaced before it was read looks like one that the
// site refused. Each try reads the page at once.
func (t *formTracer) retryOverwritten(forms []sitemapper.Form, who map[int]string) {
	for i, f := range forms {
		if _, took := t.before[i]; !took {
			continue
		}
		page := t.landed[i]
		for _, n := range t.byForm[i] {
			if t.best[n].state > markerText {
				page = t.best[n].page
			}
		}
		if t.settled(i, who) || !sitemapper.NewFormSession(t.rc, false).Changed(f) {
			continue
		}
		for _, pause := range []time.Duration{0, 2 * time.Second, 5 * time.Second, 10 * time.Second} {
			select {
			case <-t.rc.Context().Done():
				return
			case <-time.After(pause):
			}
			first := len(t.probes)
			if !t.submit(i, f, false) {
				break
			}
			t.look([]string{page, f.PageURL})
			for n := first; n < len(t.probes); n++ {
				if t.best[n].state > markerText {
					if w, ok := t.audience(n); ok {
						who[n] = w
					}
				}
			}
			if t.settled(i, who) {
				break
			}
		}
	}
}

// settled reports whether form i has its answer: a finding, or every field
// was seen to escape its marker.
func (t *formTracer) settled(i int, who map[int]string) bool {
	escaped := map[string]bool{}
	for _, n := range t.byForm[i] {
		if _, ok := who[n]; ok {
			return true
		}
		pr := t.probes[n]
		escaped[pr.field] = escaped[pr.field] || t.best[n].state == markerText
	}
	for _, ok := range escaped {
		if !ok {
			return false
		}
	}
	return true
}

// sweep looks for the markers on the site's pages.
func (t *formTracer) sweep() { t.look(slices.Clone(t.order)) }

func (t *formTracer) look(pages []string) {
	t.rc.First(len(pages), func(i int) *models.Vulnerability {
		// A session of its own: what the site keeps for the sender alone
		// (a preview, "thank you, ...") is not stored for others.
		resp, body, err := sitemapper.NewFormSession(t.rc, false).Get(pages[i])
		if err != nil || !strings.Contains(body, t.run) || strings.Contains(resp.Request.URL.String(), t.run) {
			return nil
		}
		states := markerStates(resp, body, t.run)
		t.mu.Lock()
		defer t.mu.Unlock()
		for n, pr := range t.probes {
			if st := states[pr.tag]; st > t.best[n].state {
				t.best[n] = markerHit{st, pages[i], strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src") || strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src")}
			}
		}
		return nil
	})
}

// markerStates returns how each marker of this run shows on a page.
func markerStates(resp *http.Response, body, run string) map[string]markerState {
	out := map[string]markerState{}
	note := func(tag string, st markerState) {
		if st > out[tag] {
			out[tag] = st
		}
	}
	// noteText notes every marker in s; raw: s is the content of an element
	// that takes only text, so a "<" in it was not escaped.
	noteText := func(s string, raw bool) {
		for rest := s; ; {
			i := strings.Index(rest, run)
			if i < 0 {
				return
			}
			end := i + len(run)
			for end < len(rest) && (rest[end] == 'n' || (rest[end] >= '0' && rest[end] <= '9')) {
				end++
			}
			st := markerText
			if raw && i > 0 && rest[i-1] == '<' {
				st = markerRaw
			}
			note(rest[i:end], st)
			rest = rest[end:]
		}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "html") {
		noteText(body, false)
		return out
	}
	noteText(body, false)

	// The tokenizer, not the parsed tree: it tells "<" from "&lt;" inside
	// <textarea> and <title>.
	z := html.NewTokenizer(strings.NewReader(body))
	textOnly := ""
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return out
		case html.TextToken:
			if textOnly == "textarea" || textOnly == "title" {
				noteText(string(z.Raw()), true)
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			textOnly = tok.Data
			if !strings.HasPrefix(tok.Data, run) {
				continue
			}
			st := markerElement
			for _, a := range tok.Attr {
				if a.Key == "onclick" {
					st = markerActive
				}
			}
			note(tok.Data, st)
		case html.EndTagToken:
			textOnly = ""
		}
	}
}

// audience is who gets to see marker n on its page: checked again, as a
// message shown once is gone by now.
func (t *formTracer) audience(n int) (who string, ok bool) {
	hit := t.best[n]
	shows := func(client *http.Client, account string) bool {
		req, err := http.NewRequest(http.MethodGet, hit.page, nil)
		if err != nil {
			return false
		}
		models.SetAccount(req, account)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		return markerStates(resp, models.ReadBody(resp, 1<<20), t.run)[t.probes[n].tag] >= hit.state
	}
	switch {
	case shows(t.rc.AccountClient(true), ""):
		return "every visitor, without a login", true
	case t.rc.Account(1) != "" && shows(t.rc.AccountClient(true), t.rc.Account(1)):
		return "the second test account, another user", true
	case t.rc.Account(0) != "" && shows(t.rc.AccountClient(true), t.rc.Account(0)):
		return "the account that sent it; whether other users see the page was not shown", true
	}
	return "", false
}

// restore puts back what the check replaced. A form that shows other content
// than before is a profile or a settings page: it is sent once more as it was,
// with every text, choice and checkbox. One that is blank again only took an
// entry, and sending it would add another.
func (t *formTracer) restore() {
	for _, i := range slices.Sorted(maps.Keys(t.before)) {
		f := t.before[i]
		s := sitemapper.NewFormSession(t.rc, false)
		// Nothing to put back: another check has replaced the entry, or the
		// form is blank because its entries go elsewhere.
		if !s.Restore(f) && !f.Filled() {
			continue
		}
		if _, body, err := s.Get(f.PageURL); err == nil && !strings.Contains(body, t.run) {
			t.sent = slices.DeleteFunc(t.sent, func(u string) bool { return u == f.PageURL })
		}
	}
}

// report builds the finding; who is who sees each marker (audience).
func (t *formTracer) report(target models.ScanTarget, seenBy map[int]string) *models.Vulnerability {
	type found struct {
		severity string
		cvss     float64
		line     string
	}
	var hits []found
	for n, pr := range t.probes {
		hit := t.best[n]
		who, ok := seenBy[n]
		if !ok {
			continue
		}
		f := found{"HIGH", 8.2, "the marker arrived as an element with its event handler"}
		switch {
		case hit.state == markerElement:
			f = found{"MEDIUM", 5.4, "the marker arrived as an element; its event handler was filtered out (HTML injection)"}
		case hit.state == markerRaw:
			f.line = "the marker is unescaped inside a <textarea> or <title>, which a payload can close"
		}
		if strings.HasPrefix(who, "the account that sent it") && f.cvss > 6.1 {
			f.severity, f.cvss = "MEDIUM", 6.1
		}
		f.line = fmt.Sprintf("Form: %s (field %q, sent to %s)\nShown on: %s\nEvidence: %s\nSeen by: %s", pr.form.PageURL, pr.field, pr.form.Action, hit.page, f.line, who)
		if hit.csp {
			f.line += "\nNote: the page has a Content-Security-Policy, which may stop a script from running"
		}
		hits = append(hits, f)
	}
	left := ""
	if len(t.sent) > 0 {
		left = "DORM sent test entries through the forms on these pages. Delete what is still there; every entry contains \"" + t.run + "\":\n" + strings.Join(t.sent, "\n")
	}
	if len(hits) == 0 {
		if left == "" {
			return nil
		}
		return &models.Vulnerability{
			Target: target, Name: "Test Entries Left by the Stored XSS Check", Severity: "INFO", CVSS: 0.0,
			Description: "No stored XSS was found. " + left,
			Solution:    "Delete the test entries.",
			Reference:   "CWE-79",
		}
	}
	slices.SortStableFunc(hits, func(a, b found) int { return int(10*b.cvss) - int(10*a.cvss) })
	lines := make([]string, len(hits))
	for i, h := range hits {
		lines[i] = h.line
	}
	return &models.Vulnerability{
		Target: target, Name: "Stored XSS", Severity: hits[0].severity, CVSS: hits[0].cvss,
		Description: "A text sent through a form is written into a page without escaping, so a script sent the same way would run in the browser of whoever opens that page.\n\n" +
			strings.Join(lines, "\n\n") + "\n\n" + left,
		Solution:  "Escape every stored text for the place it is written to (HTML, attribute, script) when the page is built. Where formatting is allowed, run it through an allow-list sanitizer. A Content-Security-Policy without 'unsafe-inline' limits the damage.",
		Reference: "CWE-79: Cross-site Scripting (Stored) / OWASP A03:2021 – Injection",
	}
}
