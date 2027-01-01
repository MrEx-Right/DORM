package plugins

import (
	"DORM/models"
	"DORM/sitemapper"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// 46. INSECURE DESERIALIZATION
//
// Finds serialized objects of Java, PHP, .NET, Python and Ruby that the site
// keeps on the client: in cookies, hidden fields and links. The object alone
// shows a risk. The proof is that the server unpacks what comes back: the
// plugin sends the object cut short, which harms nothing, and looks for the
// error of the language's own deserializer.
//
// ASP.NET's __VIEWSTATE has a plugin of its own.
// The name must not hold a comma: the plugin filter is a comma-separated list.
type DeserializationPlugin struct{}

func (p *DeserializationPlugin) Name() string {
	return "Insecure Deserialization (Java / PHP / .NET / Python / Ruby)"
}

type serialFormat struct {
	name   string
	errors *regexp.Regexp // the deserializer's complaint about broken input
}

var (
	javaSerial   = &serialFormat{"Java (ObjectInputStream)", regexp.MustCompile(`java\.io\.(?:StreamCorrupted|EOF|InvalidClass|OptionalData|UTFDataFormat|InvalidObject)\w*Exception|ObjectInputStream`)}
	phpSerial    = &serialFormat{"PHP (serialize)", regexp.MustCompile(`unserialize\(\)`)}
	dotnetSerial = &serialFormat{".NET (BinaryFormatter)", regexp.MustCompile(`System\.Runtime\.Serialization|BinaryFormatter|End of Stream encountered before parsing`)}
	pickleSerial = &serialFormat{"Python (pickle)", regexp.MustCompile(`UnpicklingError|pickle data was truncated|unpickling stack underflow|Ran out of input|pickle\.loads|_pickle\.`)}
	rubySerial   = &serialFormat{"Ruby (Marshal)", regexp.MustCompile(`marshal data too short|marshal file format|dump format error|Marshal\.load`)}
)

var phpSerialRe = regexp.MustCompile(`^(?:[OC]:\d+:"[\w\\]+":\d+:\{|a:\d+:\{(?:\}|[isb]:))`)

// serialized is a recognized object and the encoding it came in.
type serialized struct {
	format *serialFormat
	raw    []byte
	encode func([]byte) string
}

// recognize tells whether a value the client holds is a serialized object,
// as it is or as Base64, hex or gzip in Base64. A value with a signature
// behind it (Rails and Django cookies: "BAh...--<hex>", "gAS...:1a2b:...")
// does not decode and is passed over: the server refuses it when changed.
func recognize(v string) *serialized {
	if u, err := url.QueryUnescape(v); err == nil && strings.Contains(v, "%") {
		v = u
	}
	if len(v) < 5 {
		return nil
	}
	if phpSerialRe.MatchString(v) {
		return &serialized{phpSerial, []byte(v), func(b []byte) string { return string(b) }}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(v)
		if err != nil {
			continue
		}
		if f := formatOf(b); f != nil {
			return &serialized{f, b, enc.EncodeToString}
		}
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			plain, _ := io.ReadAll(io.LimitReader(zr, 1<<20))
			if f := formatOf(plain); f != nil {
				return &serialized{f, plain, func(b []byte) string {
					var out bytes.Buffer
					w := gzip.NewWriter(&out)
					_, _ = w.Write(b)
					_ = w.Close()
					return enc.EncodeToString(out.Bytes())
				}}
			}
		}
		break
	}
	if b, err := hex.DecodeString(v); err == nil {
		if f := formatOf(b); f == javaSerial || f == dotnetSerial {
			return &serialized{f, b, hex.EncodeToString}
		}
	}
	return nil
}

func formatOf(b []byte) *serialFormat {
	switch {
	case bytes.HasPrefix(b, []byte{0xac, 0xed, 0x00, 0x05}):
		return javaSerial
	case bytes.HasPrefix(b, []byte{0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}):
		return dotnetSerial
	case phpSerialRe.Match(b):
		return phpSerial
	case len(b) >= 4 && b[0] == 0x80 && b[1] >= 2 && b[1] <= 5 && b[len(b)-1] == '.' && strings.IndexByte("\x95]}(cKXU\x8cGM)NJ", b[2]) >= 0:
		return pickleSerial
	case len(b) >= 4 && b[0] == 4 && b[1] == 8 && strings.IndexByte("{[oI:\"", b[2]) >= 0:
		return rubySerial
	}
	return nil
}

// broken is the object without its last third.
func (s *serialized) broken() string { return s.encode(s.raw[:len(s.raw)-1-len(s.raw)/3]) }

// serialPlace is where the client holds an object, and how to send another
// value from there.
type serialPlace struct {
	what string // `cookie "cart"`
	page string
	obj  *serialized
	send func(value string) (int, string)
}

func (p *DeserializationPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	places := findSerialized(rc, target)
	if len(places) == 0 {
		return nil
	}
	for _, pl := range places {
		if rc.Done() {
			return nil
		}
		intact := pl.obj.encode(pl.obj.raw)
		okStatus, okBody := pl.send(intact)
		status, body := pl.send(pl.obj.broken())
		if okStatus == 0 || status == 0 {
			continue
		}
		evidence := ""
		if m := pl.obj.format.errors.FindString(body); m != "" && !pl.obj.format.errors.MatchString(okBody) {
			evidence = "Cut short, it gets an error of the deserializer: " + m
		} else if okStatus < 400 && status >= 500 {
			// Again, both ways: the server may just have had a bad moment.
			s1, _ := pl.send(intact)
			s2, _ := pl.send(pl.obj.broken())
			if s1 < 400 && s1 != 0 && s2 >= 500 {
				evidence = fmt.Sprintf("Cut short, it makes the server fail (HTTP %d, twice); intact, it does not (HTTP %d).", status, okStatus)
			}
		}
		if evidence == "" {
			continue
		}
		return &models.Vulnerability{
			Target: target, Name: "Insecure Deserialization", Severity: "HIGH", CVSS: 8.1,
			Description: fmt.Sprintf("The server unpacks a serialized object that the client holds and can change.\nFormat: %s\nWhere: %s\nPage: %s\n%s\n\nWith a suitable class on the server, an object made for it runs code while it is unpacked. DORM did not try that.", pl.obj.format.name, pl.what, pl.page, evidence),
			Solution:    "Do not deserialize data from the client. Keep it on the server and hand out an ID, or use JSON. If it has to stay, sign it (HMAC) and check the signature before unpacking.",
			Reference:   "CWE-502: Deserialization of Untrusted Data",
		}
	}
	pl := places[0]
	return &models.Vulnerability{
		Target: target, Name: "Serialized Object Held by the Client", Severity: "MEDIUM", CVSS: 5.3,
		Description: fmt.Sprintf("The site gives the client a serialized object.\nFormat: %s\nWhere: %s\nPage: %s\n\nIf the server unpacks it when it comes back, whoever changes it may run code there. Sent back cut short it showed no reaction, or it sits in a form DORM may not send without the permission to write, so this is not confirmed.", pl.obj.format.name, pl.what, pl.page),
		Solution:    "Check whether the server unpacks the value. Keep the data on the server and hand out an ID, use JSON, or sign the value and check the signature first.",
		Reference:   "CWE-502: Deserialization of Untrusted Data",
	}
}

// findSerialized looks through the cookies, hidden fields and links of the
// site.
func findSerialized(rc *models.RunContext, target models.ScanTarget) []serialPlace {
	var out []serialPlace
	seen := map[string]bool{}
	add := func(what, page, value string, send func(string) (int, string)) {
		if seen[what] || len(out) >= 8 {
			return
		}
		if obj := recognize(value); obj != nil {
			seen[what] = true
			out = append(out, serialPlace{what, page, obj, send})
		}
	}
	get := func(u string, cookie *http.Cookie) (int, string, *http.Response) {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return 0, "", nil
		}
		client := rc.Client()
		if cookie != nil {
			// The scan client would replace the Cookie header with the login.
			client = rc.AccountClient(true)
			models.SetAccount(req, rc.Account(0))
			others := req.Cookies()
			req.Header.Del("Cookie")
			for _, c := range others {
				if c.Name != cookie.Name {
					req.AddCookie(c)
				}
			}
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil
		}
		return resp.StatusCode, readBody(resp, 262144), resp
	}
	withCookie := func(page string, c *http.Cookie) func(string) (int, string) {
		return func(v string) (int, string) {
			if strings.Contains(c.Value, "%") { // sent back the way it came
				v = url.QueryEscape(v)
			}
			status, body, _ := get(page, &http.Cookie{Name: c.Name, Value: v})
			return status, body
		}
	}

	pages := []string{getURL(target, "/")}
	addPage := func(u string, limit int) {
		if len(pages) < limit && onTarget(target, u) && !sitemapper.RiskyLink(u) && !slices.Contains(pages, u) {
			pages = append(pages, u)
		}
	}
	// Places that keep state in a cookie and that a crawl easily misses.
	for _, path := range []string{"/cart", "/api/cart", "/api/session", "/login", "/account", "/profile"} {
		addPage(getURL(target, path), 7)
	}
	sm := sitemapper.GetSiteMap(target.IP)
	if sm != nil {
		for _, pg := range sm.Pages {
			addPage(pg.URL, 18)
		}
		for _, ep := range sm.Endpoints { // an API may set the cookie, too
			if ep.Method == http.MethodGet && strings.Contains(ep.URL, "/api/") {
				addPage(ep.URL, 30)
			}
		}
	}
	for _, c := range loginCookies(rc) {
		add(fmt.Sprintf("cookie %q", c.Name), pages[0], c.Value, withCookie(pages[0], c))
	}
	answers := make([]*http.Response, len(pages))
	rc.First(len(pages), func(i int) *models.Vulnerability {
		_, _, answers[i] = get(pages[i], nil)
		return nil
	})
	for i, resp := range answers {
		if resp == nil {
			continue
		}
		for _, c := range resp.Cookies() {
			add(fmt.Sprintf("cookie %q", c.Name), pages[i], c.Value, withCookie(pages[i], c))
		}
	}
	if sm == nil {
		return out
	}

	for _, ep := range sm.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || ep.Method != http.MethodGet || !onTarget(target, ep.URL) || sitemapper.RiskyLink(ep.URL) {
			continue
		}
		for name, vals := range u.Query() {
			add(fmt.Sprintf("parameter %q", name), ep.URL, vals[0], func(v string) (int, string) {
				changed := *u
				q := changed.Query()
				q.Set(name, v)
				changed.RawQuery = q.Encode()
				status, body, _ := get(changed.String(), nil)
				return status, body
			})
		}
	}
	for _, f := range sitemapper.Forms(target.IP) {
		for _, in := range f.Inputs {
			if in.Type != "hidden" || strings.HasPrefix(in.Name, "__VIEWSTATE") {
				continue
			}
			add(fmt.Sprintf("hidden field %q", in.Name), f.PageURL, in.Value, func(v string) (int, string) {
				if f.Risky() {
					rc.HeldBack(models.HeldRisky, f.Method+" "+f.Action)
					return 0, ""
				}
				if f.HasCaptcha() || (!f.Lookup() && !rc.MayWrite(f.Method+" "+f.Action)) {
					return 0, "" // reported unconfirmed
				}
				s := sitemapper.NewFormSession(rc, false)
				form := f
				if f.HasToken() {
					form = s.Open(f)
				}
				vals := form.Values()
				vals.Set(in.Name, v)
				resp, err := s.Submit(form, vals)
				if err != nil {
					return 0, ""
				}
				return resp.StatusCode, readBody(resp, 262144)
			})
		}
	}
	return out
}
