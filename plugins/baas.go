package plugins

import (
	"DORM/models"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

// ==================================================
// SUPABASE & FIREBASE EXPOSURE
// ==================================================
//
// An app on Supabase or Firebase talks to its database straight from the
// browser, with a key that is meant to be public. What protects the data is
// the project's access rules alone, and an app whose rules were never written
// works just as well as one whose rules are right. The plugin reads the
// address and key from the site's scripts and asks for data the way any
// visitor could.
//
// It only reads, one or a few rows per table, and reports the names of the
// columns, never a value. It creates no account and writes nothing.
type BaaSPlugin struct{}

func (p *BaaSPlugin) Name() string { return "Supabase & Firebase Exposure (Open Database Rules)" }

// baasHit is one thing a visitor can read.
type baasHit struct {
	severity string
	cvss     float64
	line     string
}

const (
	maxBaaSTables   = 60
	maxBaaSProjects = 3
)

func (p *BaaSPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	sources := siteSources(rc, target)
	if len(sources) == 0 {
		return nil
	}
	// The scan's login belongs to the site, not to its backend.
	c := &baasClient{rc: rc, http: models.NewScanClient(rc.AnonTransport(), 10*time.Second, true)}

	var hits []baasHit
	var projects []string
	for _, s := range supabaseProjects(sources) {
		if h := c.supabase(s, sources); len(h) > 0 {
			hits, projects = append(hits, h...), append(projects, "Supabase "+s.base)
		}
	}
	for _, f := range firebaseProjects(sources) {
		if h := c.firebase(f, sources); len(h) > 0 {
			hits, projects = append(hits, h...), append(projects, "Firebase "+f.label())
		}
	}
	if len(hits) == 0 {
		return nil
	}

	sort.SliceStable(hits, func(i, j int) bool { return hits[i].cvss > hits[j].cvss })
	lines := make([]string, len(hits))
	for i, h := range hits {
		lines[i] = fmt.Sprintf("[%s] %s", h.severity, h.line)
	}
	return &models.Vulnerability{
		Target:   target,
		Name:     "Database Readable by Anyone (Supabase / Firebase)",
		Severity: hits[0].severity,
		CVSS:     hits[0].cvss,
		Description: fmt.Sprintf(
			"The site's scripts name its backend, and the backend hands out the following without a login:\nProject: %s\n\n%s\n\nDORM read a few rows to get the column names; no value is part of this report. The public key in the scripts is not the problem, the missing access rules are.",
			strings.Join(projects, ", "), strings.Join(lines, "\n")),
		Solution:  "Supabase: enable Row Level Security on every table and write a policy for each kind of access; a table without it is open to the public key. Keep the service_role / secret key on the server only, and rotate it if it was ever in a script. Firebase: replace test-mode rules (\"allow read, write: if true\") with rules that check request.auth. Entries marked LOW may be public on purpose: check them against what the site is meant to show.",
		Reference: "CWE-862: Missing Authorization / CWE-284: Improper Access Control",
	}
}

type baasClient struct {
	rc   *models.RunContext
	http *http.Client
}

// do sends one request and returns status, headers and up to 1 MB of body;
// status 0 without an answer.
func (c *baasClient) do(method, u, body string, headers ...string) (int, http.Header, string) {
	if c.rc.Done() {
		return 0, nil, ""
	}
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		return 0, nil, ""
	}
	if body == "" {
		req.Body, req.ContentLength = nil, 0
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, ""
	}
	return resp.StatusCode, resp.Header, readBody(resp, 1<<20)
}

// ---------- which columns matter ----------

var secretColumns = map[string]bool{
	"password": true, "passwd": true, "passwordhash": true, "pwd": true, "sifre": true, "secret": true, "token": true, "apikey": true, "privatekey": true, "accesskey": true, "ssn": true,
	"iban": true, "cvv": true, "cvc": true, "cardnumber": true, "creditcard": true, "nationalid": true, "tckn": true, "tckimlik": true, "passport": true, "otp": true,
}

var personalColumns = map[string]bool{
	"email": true, "mail": true, "eposta": true, "phone": true, "telefon": true, "mobile": true, "address": true, "adres": true, "birthdate": true, "birthday": true, "dob": true, "dogum": true,
	"firstname": true, "lastname": true, "fullname": true, "surname": true, "soyad": true, "adsoyad": true, "salary": true, "ip": true, "latitude": true, "longitude": true, "street": true, "zipcode": true,
}

// columnIn reports whether a column holds what one of the words in set says:
// the name ends in it, alone ("user_email") or as two neighbours ("api_key",
// "firstName"), or in it and a word such as "hash". "email_verified" and
// "token_count" hold something else.
func columnIn(set map[string]bool, name string) bool {
	var parts []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	lower := false
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r):
			flush()
		case unicode.IsUpper(r) && lower:
			flush()
			cur.WriteRune(unicode.ToLower(r))
		default:
			cur.WriteRune(unicode.ToLower(r))
		}
		lower = unicode.IsLower(r)
	}
	flush()
	n := len(parts)
	for n > 1 && slices.Contains([]string{"hash", "digest", "encrypted", "value", "number", "no", "text"}, parts[n-1]) {
		if set[parts[n-2]+parts[n-1]] {
			return true
		}
		n--
	}
	if n == 0 {
		return false
	}
	if n > 1 && slices.Contains([]string{"contract", "token", "wallet", "mac"}, parts[n-2]) && parts[n-1] == "address" {
		return false // on a blockchain or a network card
	}
	return set[parts[n-1]] || (n > 1 && set[parts[n-2]+parts[n-1]])
}

// rate turns the columns of some rows into a severity. A column that is
// empty in every row read does not count: a table may have an "email" column
// and no address in it. Personal data takes two different values: one row
// with an e-mail and a phone number is the shop's own contact data.
func rate(rows []map[string]any) (severity string, cvss float64, columns string) {
	values := map[string]map[string]bool{}
	for _, row := range rows {
		for k, v := range row {
			if values[k] == nil {
				values[k] = map[string]bool{}
			}
			if _, isBool := v.(bool); !isBool && v != nil && v != "" {
				values[k][fmt.Sprint(v)] = true
			}
		}
	}
	names := make([]string, 0, len(values))
	secret, personal := false, false
	for k, distinct := range values {
		names = append(names, k)
		secret = secret || (len(distinct) > 0 && columnIn(secretColumns, k))
		personal = personal || (len(distinct) > 1 && columnIn(personalColumns, k))
	}
	slices.Sort(names)
	columns = strings.Join(names[:min(len(names), 25)], ", ")
	if len(names) > 25 {
		columns += fmt.Sprintf(" and %d more", len(names)-25)
	}
	switch {
	case secret:
		return "CRITICAL", 9.1, columns
	case personal:
		return "HIGH", 7.5, columns
	}
	return "LOW", 3.7, columns
}

// ---------- Supabase ----------

type supabaseProject struct {
	base   string // https://<ref>.supabase.co, or the project's own domain
	key    string // the public key
	secret string // a service_role or secret key found in the scripts
}

var (
	supabaseURLRe  = regexp.MustCompile(`https://[a-z0-9]{16,24}\.supabase\.(?:co|in)`)
	supabaseKeyRe  = regexp.MustCompile(`sb_(publishable|secret)_[A-Za-z0-9_-]{20,}`)
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}`)
	clientCallRe   = regexp.MustCompile("[\"'`](https?://[^\"'`\\s]{4,120})[\"'`]\\s*,\\s*[\"'`](eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+|sb_publishable_[A-Za-z0-9_-]+)[\"'`]")
	supabaseFromRe = regexp.MustCompile("(\\w*)\\.from\\(\\s*[\"'`]([A-Za-z_]\\w{0,62})[\"'`]\\s*\\)")
	tableHintRe    = regexp.MustCompile(`the table '(?:\w+\.)?(\w+)'`)
)

// jwtClaims returns the role and project of a Supabase key; ok is false for
// any other JWT.
func jwtClaims(tok string) (role, ref string, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	var c struct{ Iss, Role, Ref string }
	if json.Unmarshal(raw, &c) != nil || !strings.HasPrefix(c.Iss, "supabase") || (c.Role != "anon" && c.Role != "service_role") {
		return "", "", false
	}
	return c.Role, c.Ref, true
}

func supabaseProjects(sources []siteSource) []supabaseProject {
	byBase := map[string]*supabaseProject{}
	var order []string
	get := func(base string) *supabaseProject {
		base = strings.TrimRight(base, "/")
		if byBase[base] == nil {
			byBase[base] = &supabaseProject{base: base}
			order = append(order, base)
		}
		return byBase[base]
	}
	for _, s := range sources {
		urls := supabaseURLRe.FindAllString(s.Body, -1)
		for _, u := range urls {
			get(u)
		}
		// createClient("https://api.example.com", "<key>"): own domain.
		for _, m := range clientCallRe.FindAllStringSubmatch(s.Body, -1) {
			role, _, isJWT := jwtClaims(m[2])
			if (isJWT && role == "anon") || strings.HasPrefix(m[2], "sb_") {
				get(m[1]).key = m[2]
			}
		}
	}
	for _, s := range sources {
		for _, tok := range jwtRe.FindAllString(s.Body, -1) {
			role, ref, ok := jwtClaims(tok)
			if !ok {
				continue
			}
			var to []*supabaseProject
			if ref != "" {
				to = append(to, get("https://"+ref+".supabase.co"))
			} else {
				for _, b := range order {
					to = append(to, byBase[b])
				}
			}
			for _, p := range to {
				if role == "service_role" {
					p.secret = tok
				} else if p.key == "" {
					p.key = tok
				}
			}
		}
		// The new keys do not say which project they belong to.
		for _, m := range supabaseKeyRe.FindAllStringSubmatch(s.Body, -1) {
			for _, b := range order {
				if m[1] == "secret" {
					byBase[b].secret = m[0]
				} else if byBase[b].key == "" {
					byBase[b].key = m[0]
				}
			}
		}
	}
	var out []supabaseProject
	for _, b := range order {
		if p := byBase[b]; (p.key != "" || p.secret != "") && len(out) < maxBaaSProjects {
			out = append(out, *p)
		}
	}
	return out
}

func supabaseHeaders(key string) []string {
	h := []string{"apikey", key, "Accept", "application/json"}
	if strings.HasPrefix(key, "eyJ") {
		h = append(h, "Authorization", "Bearer "+key)
	}
	return h
}

func (c *baasClient) supabase(p supabaseProject, sources []siteSource) []baasHit {
	var hits []baasHit
	if p.secret != "" {
		status, _, body := c.do("GET", p.base+"/rest/v1/", "", supabaseHeaders(p.secret)...)
		// A secret key sent with a browser's User-Agent is refused with a
		// message that says so; a revoked one is just invalid.
		if status == 200 || (status == 401 && strings.Contains(strings.ToLower(body), "browser")) {
			hits = append(hits, baasHit{"CRITICAL", 9.8, fmt.Sprintf("%s: the scripts contain a working service_role / secret key (%s). It bypasses every access rule: whoever has it can read, change and delete all data.", p.base, maskKey(p.secret))})
		}
	}
	if p.key == "" {
		return hits
	}
	headers := supabaseHeaders(p.key)

	// The API's own description, where the project still gives it to the
	// public key, names every table.
	tables, buckets := map[string]bool{}, map[string]bool{}
	var spec struct {
		Definitions map[string]json.RawMessage `json:"definitions"`
	}
	if status, _, body := c.do("GET", p.base+"/rest/v1/", "", headers...); status == 200 {
		_ = json.Unmarshal([]byte(body), &spec)
	}
	for t := range spec.Definitions {
		tables[t] = true
	}
	for _, s := range sources {
		for _, m := range supabaseFromRe.FindAllStringSubmatch(s.Body, -1) {
			switch m[1] {
			case "Array", "Buffer", "Object", "Uint8Array":
			case "storage":
				buckets[m[2]] = true
			default:
				tables[m[2]] = true
			}
		}
	}
	for _, t := range []string{"users", "profiles", "customers", "orders", "messages", "payments", "contacts", "api_keys"} {
		tables[t] = true
	}

	tried := map[string]bool{}
	for round := 0; round < 2; round++ { // the second round: names from the hints of the first
		var names []string
		for t := range tables {
			if !tried[t] {
				names = append(names, t)
			}
		}
		slices.Sort(names)
		names = names[:min(len(names), max(0, maxBaaSTables-len(tried)))]
		found := make([]*baasHit, len(names))
		hints := make([]string, len(names))
		c.rc.First(len(names), func(i int) *models.Vulnerability {
			found[i], hints[i] = c.supabaseTable(p, names[i], headers)
			return nil
		})
		for i, n := range names {
			tried[n] = true
			if found[i] != nil {
				hits = append(hits, *found[i])
			}
			if hints[i] != "" {
				tables[hints[i]] = true
			}
		}
	}

	var listed []struct{ Name string }
	if status, _, body := c.do("GET", p.base+"/storage/v1/bucket", "", headers...); status == 200 && json.Unmarshal([]byte(body), &listed) == nil {
		for _, b := range listed {
			buckets[b.Name] = true
		}
	}
	names := make([]string, 0, len(buckets))
	for b := range buckets {
		names = append(names, b)
	}
	slices.Sort(names)
	for _, b := range names[:min(len(names), 20)] {
		var files []map[string]any
		status, _, body := c.do("POST", p.base+"/storage/v1/object/list/"+url.PathEscape(b), `{"prefix":"","limit":1,"offset":0}`, append(headers, "Content-Type", "application/json")...)
		if status == 200 && json.Unmarshal([]byte(body), &files) == nil && len(files) > 0 {
			hits = append(hits, baasHit{"MEDIUM", 5.3, fmt.Sprintf("storage bucket %q: anyone can list its files", b)})
		}
	}

	if len(hits) > 0 {
		var s struct {
			DisableSignup *bool `json:"disable_signup"`
			Autoconfirm   bool  `json:"mailer_autoconfirm"`
		}
		if status, _, body := c.do("GET", p.base+"/auth/v1/settings", "", headers...); status == 200 &&
			json.Unmarshal([]byte(body), &s) == nil && s.DisableSignup != nil && !*s.DisableSignup && s.Autoconfirm {
			hits = append(hits, baasHit{"INFO", 0, "sign-up is open and needs no confirmed e-mail, so data that is open to every logged-in user is in effect public too"})
		}
	}
	return hits
}

// supabaseTable reads up to 5 rows of a table. hint is a table the API says
// was probably meant.
func (c *baasClient) supabaseTable(p supabaseProject, table string, headers []string) (hit *baasHit, hint string) {
	status, h, body := c.do("GET", p.base+"/rest/v1/"+url.PathEscape(table)+"?select=*&limit=5", "", append(slices.Clone(headers), "Prefer", "count=estimated")...)
	if status != 200 && status != 206 {
		if m := tableHintRe.FindStringSubmatch(jsonStringField(body, "hint")); m != nil {
			hint = m[1]
		}
		return nil, hint
	}
	var rows []map[string]any
	if json.Unmarshal([]byte(body), &rows) != nil || len(rows) == 0 || len(rows[0]) == 0 {
		return nil, "" // Row Level Security answers with an empty list
	}
	sev, cvss, cols := rate(rows)
	count := ""
	if _, total, ok := strings.Cut(h.Get("Content-Range"), "/"); ok && total != "*" {
		count = " (about " + total + " rows)"
	}
	return &baasHit{sev, cvss, fmt.Sprintf("table %q%s: %s", table, count, cols)}, ""
}

// jsonStringField returns the string field name of a JSON object, or "".
func jsonStringField(body, name string) string {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil {
		return ""
	}
	s, _ := m[name].(string)
	return s
}

// ---------- Firebase ----------

type firebaseProject struct {
	id     string // project ID, for Firestore
	db     string // Realtime Database address
	bucket string
}

func (f firebaseProject) label() string {
	if f.id != "" {
		return f.id
	}
	return strings.TrimPrefix(f.db, "https://")
}

var (
	firebaseDBRe      = regexp.MustCompile(`https://([a-z0-9-]+)\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)`)
	firebaseIDRe      = regexp.MustCompile(`["']?projectId["']?\s*:\s*["'` + "`" + `]([a-z][a-z0-9-]{4,29})["'` + "`" + `]`)
	firebaseAuthRe    = regexp.MustCompile(`["']?authDomain["']?\s*:\s*["'` + "`" + `]([a-z][a-z0-9-]{4,29})\.(?:firebaseapp\.com|web\.app)["'` + "`" + `]`)
	firebaseBucketRe  = regexp.MustCompile(`["']?storageBucket["']?\s*:\s*["'` + "`" + `]([a-z0-9][a-z0-9._-]{4,80})["'` + "`" + `]`)
	firestoreNamesRe  = regexp.MustCompile("(?:\\bcollection|\\.collection|\\bcollectionGroup)\\(\\s*(?:[\\w$.]+\\s*,\\s*)?[\"'`]([A-Za-z_][\\w-]{0,60})[\"'`]")
	firestoreMinRe    = regexp.MustCompile("\\b[\\w$]{1,3}\\(\\s*[\\w$]{1,3}\\s*,\\s*[\"'`]([A-Za-z_][\\w-]{2,40})[\"'`]")
	firebaseRefRe     = regexp.MustCompile("(?:\\bref|\\.ref|\\.child)\\(\\s*(?:[\\w$.]+\\s*,\\s*)?[\"'`]/?([A-Za-z_][\\w-]{0,60})")
	firebaseCommonSet = []string{"users", "orders", "messages", "customers", "profiles", "chats"}
)

func firebaseProjects(sources []siteSource) []firebaseProject {
	var out []firebaseProject
	seen := map[string]bool{}
	for _, s := range sources {
		var f firebaseProject
		if m := firebaseAuthRe.FindStringSubmatch(s.Body); m != nil {
			f.id = m[1]
		}
		if m := firebaseIDRe.FindStringSubmatch(s.Body); m != nil && (f.id != "" || firebaseBucketRe.MatchString(s.Body)) {
			f.id = m[1] // projectId alone is a common name; next to a Firebase setting it is Firebase's
		}
		if m := firebaseDBRe.FindString(s.Body); m != "" {
			f.db = m
		}
		if f.id == "" && f.db == "" {
			continue
		}
		if m := firebaseBucketRe.FindStringSubmatch(s.Body); m != nil {
			f.bucket = m[1]
		}
		if k := f.id + "|" + f.db; !seen[k] && len(out) < maxBaaSProjects {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

func (c *baasClient) firebase(f firebaseProject, sources []siteSource) []baasHit {
	var hits []baasHit
	if f.db != "" {
		hits = append(hits, c.realtimeDB(f.db, sources)...)
	}
	if f.id != "" {
		hits = append(hits, c.firestore(f.id, sources)...)
	}
	if f.bucket != "" {
		status, _, body := c.do("GET", "https://firebasestorage.googleapis.com/v0/b/"+url.PathEscape(f.bucket)+"/o?maxResults=1", "")
		var list struct {
			Items []map[string]any `json:"items"`
		}
		if status == 200 && json.Unmarshal([]byte(body), &list) == nil && len(list.Items) > 0 {
			hits = append(hits, baasHit{"MEDIUM", 5.3, fmt.Sprintf("storage bucket %q: anyone can list its files", f.bucket)})
		}
	}
	return hits
}

func (c *baasClient) realtimeDB(db string, sources []siteSource) []baasHit {
	// shallow: the names at the top only, not the database.
	status, _, body := c.do("GET", db+"/.json?shallow=true", "")
	if status == 200 && strings.TrimSpace(body) == "null" {
		return []baasHit{{"MEDIUM", 5.3, "Realtime Database " + db + ": its rules let anyone read everything; it is empty at the moment"}}
	}
	var hits []baasHit
	paths := []string{}
	var top map[string]any
	if status == 200 && json.Unmarshal([]byte(body), &top) == nil && len(top) > 0 {
		names := make([]string, 0, len(top))
		for k := range top {
			names = append(names, k)
		}
		slices.Sort(names)
		hits = append(hits, baasHit{"HIGH", 8.6, fmt.Sprintf("Realtime Database %s: anyone can read the whole database. At the top: %s", db, strings.Join(names[:min(len(names), 25)], ", "))})
		paths = names[:min(len(names), 15)]
	} else if status == 401 || status == 403 {
		paths = namesIn(sources, firebaseCommonSet, 20, firebaseRefRe)
	} // else: switched off, or no database there
	for _, path := range paths {
		status, _, body := c.do("GET", db+"/"+url.PathEscape(path)+".json?orderBy=%22%24key%22&limitToFirst=3", "")
		var records map[string]any
		if status != 200 || json.Unmarshal([]byte(body), &records) != nil || len(records) == 0 {
			continue
		}
		var rows []map[string]any
		for _, r := range records {
			if m, ok := r.(map[string]any); ok {
				rows = append(rows, m)
			}
		}
		if len(rows) == 0 {
			rows = []map[string]any{records}
		}
		sev, cvss, cols := rate(rows)
		hits = append(hits, baasHit{sev, cvss, fmt.Sprintf("Realtime Database path /%s: %s", path, cols)})
	}
	return hits
}

func (c *baasClient) firestore(project string, sources []siteSource) []baasHit {
	base := "https://firestore.googleapis.com/v1/projects/" + project + "/databases/(default)/documents/"
	// A collection that cannot exist: an answer other than "denied" means the
	// rules allow everything.
	status, _, body := c.do("GET", base+"dorm-nx-"+models.RandomToken()+"?pageSize=1", "")
	open := status == 200 && models.LooksJSON(nil, body)
	if !open && status != 403 {
		return nil
	}
	var hits []baasHit
	if open {
		hits = append(hits, baasHit{"HIGH", 8.2, "Cloud Firestore of project " + project + ": its rules let anyone read any collection"})
	}
	for _, name := range namesIn(sources, firebaseCommonSet, 40, firestoreNamesRe, firestoreMinRe) {
		status, _, body := c.do("GET", base+url.PathEscape(name)+"?pageSize=3", "")
		var list struct {
			Documents []struct {
				Fields map[string]map[string]any `json:"fields"`
			} `json:"documents"`
		}
		if status != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Documents) == 0 {
			continue
		}
		var rows []map[string]any
		for _, d := range list.Documents {
			row := map[string]any{}
			for k, typed := range d.Fields { // {"email": {"stringValue": "..."}}
				row[k] = nil
				for t, v := range typed {
					if t != "nullValue" {
						row[k] = v
					}
				}
			}
			rows = append(rows, row)
		}
		sev, cvss, cols := rate(rows)
		hits = append(hits, baasHit{sev, cvss, fmt.Sprintf("Firestore collection %q: %s", name, cols)})
	}
	return hits
}

// namesIn returns the names the patterns capture in the sources, in the
// order of the patterns, then the common ones; at most limit.
func namesIn(sources []siteSource, common []string, limit int, patterns ...*regexp.Regexp) []string {
	var out []string
	add := func(n string) {
		if len(out) < limit && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for i, re := range patterns {
		var found []string
		for _, s := range sources {
			for _, m := range re.FindAllStringSubmatch(s.Body, -1) {
				found = append(found, m[1])
			}
		}
		if i > 0 { // a noisier pattern: the common names go first, then plurals
			for _, n := range common {
				add(n)
			}
			for _, n := range found {
				if strings.HasSuffix(n, "s") {
					add(n)
				}
			}
		}
		for _, n := range found {
			add(n)
		}
	}
	for _, n := range common {
		add(n)
	}
	return out
}
