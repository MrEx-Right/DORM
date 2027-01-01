package sitemapper

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"DORM/models"
)

// ==========================================
// SUBMITTING FORMS
// ==========================================
//
// A form is submitted the way a browser does it: the page is opened first,
// for the CSRF token and the cookies it hands out, and every field gets a
// value a real visitor could have typed. A request with the tested parameter
// alone is turned away by the first "field is required" or token check, long
// before it reaches a query or a page.

// Forms returns the forms the crawl of host found, one per action and set of
// fields: a search box in the site's header is one form, not one per page.
func Forms(host string) []Form {
	sm := GetSiteMap(host)
	if sm == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Form
	for _, f := range sm.Forms {
		if k := f.key(); !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

// key identifies a form across pages and page loads: without the data in the
// query, which often holds an ID, but with what the query says about the
// action. On a site where index.php serves every page, the whole query left out
// made one form of all that have the same fields.
func (f Form) key() string {
	names := make([]string, 0, len(f.Inputs))
	for _, in := range f.Inputs {
		names = append(names, in.Name)
	}
	slices.Sort(names)
	return f.Method + " " + address(f.Action) + " " + strings.Join(slices.Compact(names), ",")
}

// Same reports whether g is the same form, perhaps on another page or from
// another load of the page.
func (f Form) Same(g Form) bool { return f.key() == g.key() }

var tokenField = regexp.MustCompile(`(?i)csrf|xsrf|_token$|^token$|authenticity|nonce|requestverification|^__(viewstate|event)|captcha|turnstile`)

// IsToken reports whether the field carries a value the server checks, such
// as a CSRF token: changing it only gets the request refused.
func (in FormInput) IsToken() bool { return tokenField.MatchString(in.Name) }

// typed reports whether a visitor types the field's value.
func (in FormInput) typed() bool {
	switch in.Type {
	case "submit", "button", "reset", "image", "file", "checkbox", "radio", "hidden", "select":
		return false
	}
	return true
}

// FreeText reports whether the field takes any text.
func (in FormInput) FreeText() bool {
	return (in.Type == "text" || in.Type == "textarea" || in.Type == "search") && !in.IsToken()
}

// AnyText reports whether the field takes any text and its name asks for no
// certain kind (an e-mail address, a date, a number).
func (in FormInput) AnyText() bool { return in.FreeText() && plausible(in) == defaultText }

// HasCaptcha reports whether the form asks for a captcha.
func (f Form) HasCaptcha() bool {
	return slices.ContainsFunc(f.Inputs, func(in FormInput) bool {
		n := strings.ToLower(in.Name)
		return strings.Contains(n, "captcha") || strings.Contains(n, "turnstile")
	})
}

// HasPassword reports whether the form asks for a password: a login, a
// registration, a password change.
func (f Form) HasPassword() bool {
	return slices.ContainsFunc(f.Inputs, func(in FormInput) bool { return in.Type == "password" })
}

// HasToken reports whether the form has a field that must be fetched fresh.
func (f Form) HasToken() bool { return slices.ContainsFunc(f.Inputs, FormInput.IsToken) }

var agreeField = regexp.MustCompile(`(?i)agree|accept|terms|consent|privacy|kvkk|onay`)

// Values fills the form in: what the page put there stays, empty fields get
// something plausible.
func (f Form) Values() url.Values {
	v := f.values(true)
	for _, in := range f.Inputs {
		// A choice the form asks for and that nobody has made yet.
		if in.Type == "radio" && !in.Disabled && !v.Has(in.Name) {
			v.Set(in.Name, orDefault(in.Value, "on"))
		}
	}
	return v
}

// Current is the form as the page shows it, sent without touching anything.
func (f Form) Current() url.Values { return f.values(false) }

func (f Form) values(fill bool) url.Values {
	v := url.Values{}
	for _, in := range f.Inputs {
		if in.Disabled {
			continue
		}
		switch in.Type {
		case "submit", "button", "reset", "image", "file":
			continue
		case "checkbox", "radio":
			if in.Checked || (fill && in.Type == "checkbox" && (in.Required || agreeField.MatchString(in.Name))) {
				if in.Type == "radio" || !v.Has(in.Name) {
					v.Set(in.Name, orDefault(in.Value, "on"))
				} else {
					v.Add(in.Name, orDefault(in.Value, "on")) // "tags[]", or the box's hidden fallback
				}
			}
			continue
		}
		if in.Type == "select" && (!fill || (len(in.Selected) > 0 && in.Value == in.Selected[0])) {
			for _, s := range in.Selected {
				v.Add(in.Name, s)
			}
			continue
		}
		if v.Has(in.Name) && !in.typed() { // "tags[]"
			v.Add(in.Name, in.Value)
			continue
		}
		val := in.Value
		if val == "" && fill && in.typed() {
			val = plausible(in)
		}
		v.Set(in.Name, val)
	}
	if b, ok := f.button(); ok && b.Name != "" {
		v.Set(b.Name, b.Value)
	}
	return v
}

const defaultText = "Dorm Test"

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// plausible is a value for an empty field, going by its type and name.
func plausible(in FormInput) string {
	n, w := strings.ToLower(in.Name), words(in.Name)
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(n, p) })
	}
	// Short ones as whole words only: "message" has "age" in it, "update"
	// has "date".
	hasWord := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return slices.Contains(w, p) })
	}
	switch in.Type {
	case "password":
		return "Dorm-Test-4711!"
	case "color":
		return "#336699"
	case "time":
		return "12:00"
	case "month":
		return "2026-01"
	case "week":
		return "2026-W02"
	case "datetime-local":
		return "2026-01-15T12:00"
	}
	switch {
	case in.Type == "email" || has("mail"):
		return "dorm-test@example.com"
	case in.Type == "url" || has("website", "homepage") || hasWord("url"):
		return "https://example.com/"
	case in.Type == "tel" || has("phone", "telefon") || hasWord("tel", "mobile", "gsm"):
		return "5550100100"
	case in.Type == "date" || has("birthdate", "startdate", "enddate") || hasWord("date", "tarih", "tarihi"):
		return "2026-01-15"
	case in.Type == "number" || in.Type == "range" || has("quantity", "postal", "postcode", "zipcode") || hasWord("qty", "amount", "age", "count", "number", "rating", "price", "zip", "adet", "id"):
		return "1"
	}
	return defaultText
}

// FormSession is one visitor: a client with its own cookies, logged in with
// the scan's first account.
type FormSession struct {
	client  *http.Client
	account string
	seeded  map[string]bool
}

// NewFormSession starts a visitor for one plugin run. unqueued is for checks
// that measure how long an answer takes.
func NewFormSession(rc *models.RunContext, unqueued bool) *FormSession {
	c := rc.AccountClient(true)
	if unqueued {
		c = models.Unqueued(c)
	}
	c.Jar, _ = cookiejar.New(nil)
	return &FormSession{client: c, account: rc.Account(0), seeded: map[string]bool{}}
}

// Do sends req as the visitor. A login that is a cookie goes into the cookie
// jar: sent as a fixed header it would replace the cookies the site hands
// out, the CSRF cookie among them. (The scan route takes the login off a
// request to any other host.)
func (s *FormSession) Do(req *http.Request) (*http.Response, error) {
	if s.account != "" {
		probe := &http.Request{Header: http.Header{}}
		models.SetAccount(probe, s.account)
		if cookies := probe.Cookies(); len(cookies) > 0 {
			if host := req.URL.Host; !s.seeded[host] {
				s.seeded[host] = true
				s.client.Jar.SetCookies(&url.URL{Scheme: req.URL.Scheme, Host: host, Path: "/"}, cookies)
			}
		} else {
			models.SetAccount(req, s.account)
		}
	}
	return s.client.Do(req)
}

// Get fetches a page as the visitor, up to 1 MB of it.
func (s *FormSession) Get(pageURL string) (resp *http.Response, body string, err error) {
	req, err := http.NewRequest(http.MethodGet, pageURL, nil)
	if err != nil {
		return nil, "", err
	}
	if resp, err = s.Do(req); err != nil {
		return nil, "", err
	}
	return resp, models.ReadBody(resp, 1<<20), nil
}

// Open loads the form's page and returns the form as it is there now, with a
// fresh token. A form the page does not show in its HTML (a script built it)
// is returned as the crawl saw it.
func (s *FormSession) Open(f Form) Form {
	resp, body, err := s.Get(f.PageURL)
	if err != nil {
		return f
	}
	final := resp.Request.URL
	_, forms, _ := NewCrawlerForDOM(final, body, final.String()).ExtractAll()
	for _, g := range forms {
		if g.key() == f.key() {
			return g
		}
	}
	return f
}

// Restore sends f with what it showed when it was found, if it shows something
// else by now: a settings form that a check has sent. It reports whether it
// did.
func (s *FormSession) Restore(f Form) bool {
	now := s.Open(f)
	if !f.changed(now) {
		return false
	}
	v := f.Current()
	for _, in := range now.Inputs {
		if in.IsToken() {
			v.Set(in.Name, in.Value)
		}
	}
	resp, err := s.Submit(f, v)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

// Changed reports whether f shows something else by now than when it was
// found: it holds a value, like a settings form.
func (s *FormSession) Changed(f Form) bool { return f.changed(s.Open(f)) }

// Filled reports whether a text field of f had content when it was found.
func (f Form) Filled() bool {
	v := f.Current()
	return slices.ContainsFunc(f.Inputs, func(in FormInput) bool { return in.FreeText() && v.Get(in.Name) != "" })
}

// changed reports whether two loads of a form differ in what a visitor sees.
func (f Form) changed(now Form) bool {
	a, b := f.Current(), now.Current()
	for _, in := range slices.Concat(f.Inputs, now.Inputs) {
		if !in.IsToken() && in.Type != "hidden" && !slices.Equal(a[in.Name], b[in.Name]) {
			return true
		}
	}
	return false
}

// Submit sends the form with values v and returns the answer; the caller
// reads and closes it.
func (s *FormSession) Submit(f Form, v url.Values) (*http.Response, error) {
	req, err := f.request(v)
	if err != nil {
		return nil, err
	}
	if f.Lookup() && !f.Risky() {
		req = models.AsksOnly(req)
	}
	req.Header.Set("Referer", f.PageURL)
	if u, err := url.Parse(f.PageURL); err == nil && f.Method != http.MethodGet {
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	}
	return s.Do(req)
}

func (f Form) request(v url.Values) (*http.Request, error) {
	if f.Method == http.MethodGet {
		u, err := url.Parse(f.Action)
		if err != nil {
			return nil, err
		}
		u.RawQuery = v.Encode()
		return http.NewRequest(http.MethodGet, u.String(), nil)
	}
	if f.Enctype != "multipart/form-data" {
		req, err := http.NewRequest(f.Method, f.Action, strings.NewReader(v.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return req, err
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, vals := range v {
		for _, val := range vals {
			_ = w.WriteField(k, val)
		}
	}
	for _, in := range f.Inputs { // an empty file field, as a browser sends it
		if in.Type == "file" {
			_, _ = w.CreateFormFile(in.Name, "")
		}
	}
	_ = w.Close()
	req, err := http.NewRequest(f.Method, f.Action, &body)
	if err == nil {
		req.Header.Set("Content-Type", w.FormDataContentType())
	}
	return req, err
}
