package plugins

import (
	"DORM/models"
	"DORM/sitemapper"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// 47. NODE.JS PROTOTYPE POLLUTION - v3
//
// A server that merges a JSON body into an object without care lets
// "__proto__" write to Object.prototype, and from then on every object of the
// process has the new property. An answer that merely writes the body back is
// no proof, so the plugin looks for the property where only the prototype can
// have put it: in the answer to a later request that never mentioned it, or,
// with the user's permission, in a setting that changes all of its answers.
type PrototypePollutionPlugin struct{}

func (p *PrototypePollutionPlugin) Name() string { return "Node.js Prototype Pollution" }

const maxPollutionEP = 15

// jsonTarget is an address that takes JSON, with the body its page sends
// there ("" when unknown).
type jsonTarget struct{ method, url, body string }

// Without the permission to write, only addresses that ask for something are
// tested: even saving the same settings again is a change the user did not
// allow.
func jsonTargets(rc *models.RunContext, target models.ScanTarget) []jsonTarget {
	var out []jsonTarget
	seen := map[string]bool{}
	add := func(t jsonTarget) {
		if k := t.method + t.url; !seen[k] && len(out) < maxPollutionEP && !sitemapper.RiskyURL(t.url) {
			seen[k] = true
			out = append(out, t)
		}
	}
	if sm := sitemapper.GetSiteMap(target.IP); sm != nil {
		for _, known := range []bool{true, false} { // those with a body first
			for _, ep := range sm.Endpoints {
				if (ep.Method == http.MethodPost || ep.Method == http.MethodPut || ep.Method == http.MethodPatch) &&
					(ep.Body != "") == known && onTarget(target, ep.URL) {
					if sitemapper.RiskyURL(ep.URL) {
						rc.HeldBack(models.HeldRisky, ep.Method+" "+ep.URL)
					} else if (ep.Method == http.MethodPost && sitemapper.LookupURL(ep.URL)) || rc.MayWrite(ep.Method+" "+ep.URL) {
						add(jsonTarget{ep.Method, ep.URL, ep.Body})
					}
				}
			}
		}
	}
	for _, path := range []string{"/", "/api", "/graphql"} {
		add(jsonTarget{http.MethodPost, getURL(target, path), ""})
	}
	for _, path := range []string{"/api/settings", "/api/config", "/api/user", "/api/profile", "/api/preferences", "/api/merge", "/api/update", "/settings"} {
		if rc.MayWrite("POST " + path) {
			add(jsonTarget{http.MethodPost, getURL(target, path), ""})
		}
	}
	return out
}

// send posts the target's body with extra properties. status 0: no answer.
func (t jsonTarget) send(rc *models.RunContext, extra map[string]any) (status int, answer string) {
	status, _, answer = t.exchange(rc, extra)
	return status, answer
}

func (t jsonTarget) exchange(rc *models.RunContext, extra map[string]any) (status int, h http.Header, answer string) {
	body := map[string]any{}
	if t.body != "" {
		_ = json.Unmarshal([]byte(t.body), &body)
		if body == nil { // the page sends "null"
			body = map[string]any{}
		}
	}
	for k, v := range extra {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(t.method, t.url, strings.NewReader(string(b)))
	if err != nil {
		return 0, nil, ""
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := rc.Client().Do(req)
	if err != nil {
		return 0, nil, ""
	}
	return resp.StatusCode, resp.Header, readBody(resp, 262144)
}

// ownProperty reports whether a JSON answer has property key with the given
// value anywhere but inside one of the wrappers it was sent in: there it is
// only the request written back.
func ownProperty(answer, key, value string, wrappers ...string) bool {
	var root any
	if json.Unmarshal([]byte(answer), &root) != nil {
		return false
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			if s, ok := x[key].(string); ok && s == value {
				return true
			}
			for k, c := range x {
				if !slices.Contains(wrappers, k) && walk(c) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(x, walk)
		}
		return false
	}
	return walk(root)
}

func (p *PrototypePollutionPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	targets := jsonTargets(rc, target)
	// One after the other: what one request leaves in the process shows in
	// the answers to the others.
	for _, t := range targets {
		if rc.Done() {
			return nil
		}
		status, clean := t.send(rc, nil)
		if status == 0 || status == http.StatusNotFound || status == http.StatusMethodNotAllowed || !models.LooksJSON(nil, clean) {
			continue
		}
		if v := t.reflected(rc, target); v != nil {
			return v
		}
		if rc.WritesAllowed() {
			if v := t.settings(rc, target); v != nil {
				return v
			}
		}
	}
	return nil
}

// reflected sends a harmless property through __proto__ and looks for it in
// the answers.
func (t jsonTarget) reflected(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	key, value := "dorm"+models.RandomToken(), "pp"+models.RandomToken()
	ctlKey, ctlValue := "dorm"+models.RandomToken(), "pp"+models.RandomToken()
	inner := map[string]any{key: value}

	for _, attack := range []struct {
		name  string
		extra map[string]any
	}{
		{"__proto__", map[string]any{"__proto__": inner}},
		{"constructor.prototype", map[string]any{"constructor": map[string]any{"prototype": inner}}},
	} {
		_, answer := t.send(rc, attack.extra)
		direct := ownProperty(answer, key, value, "__proto__", "constructor", "prototype")
		_, later := t.send(rc, nil)
		global := ownProperty(later, key, value, "__proto__", "constructor", "prototype")
		if !direct && !global {
			continue
		}
		// A server that lifts every nested property to the top, or stores
		// what it is sent, does the same with a wrapper of any other name.
		_, ctl := t.send(rc, map[string]any{"dormwrap": map[string]any{ctlKey: ctlValue}})
		_, ctlLater := t.send(rc, nil)
		if ownProperty(ctl, ctlKey, ctlValue, "dormwrap") || ownProperty(ctlLater, ctlKey, ctlValue, "dormwrap") {
			continue
		}
		if global {
			return t.finding(target, "HIGH", 8.1, "Server-Side Prototype Pollution",
				fmt.Sprintf("A property sent once through %s turns up in the answer to a later request that did not contain it, so it was written to the prototype every object of the process shares.\nProperty: %s", attack.name, key),
				"The property has no meaning to the application and is gone when the server process restarts.")
		}
		return t.finding(target, "MEDIUM", 5.6, "Prototype Pollution Suspected",
			fmt.Sprintf("A property sent through %s becomes a property of the object the server answers with; the same property inside an object of another name does not.\nProperty: %s", attack.name, key),
			"It did not show in later requests, so the change may be limited to one object.")
	}
	return nil
}

// serverSetting is an option a Node.js library reads from the prototype when
// the application did not set it, and what its answers show then. Each one is
// harmless: it changes white space or adds a response header.
type serverSetting struct {
	key  string
	on   any
	seen func(h http.Header, body string) bool
	text string
}

const (
	oddIndent = "\n       \"" // seven spaces: no one's own setting
	oddHeader = "X-Dorm-Prototype"
)

var serverSettings = []serverSetting{
	{"json spaces", 7,
		func(_ http.Header, body string) bool { return strings.Contains(body, oddIndent) },
		"indented the JSON of its next answers by seven spaces: Express read the setting from the polluted prototype"},
	{"exposedHeaders", []string{oddHeader},
		func(h http.Header, _ string) bool {
			return strings.Contains(h.Get("Access-Control-Expose-Headers"), oddHeader)
		},
		"named that header in Access-Control-Expose-Headers of its next answers: the CORS library read the setting from the polluted prototype"},
}

// settings changes such options through the prototype. That reaches every
// visitor of the running server, so it needs the user's permission, and each
// one is set back at once.
func (t jsonTarget) settings(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	_, h, before := t.exchange(rc, nil)
	for _, s := range serverSettings {
		if s.seen(h, before) {
			continue
		}
		set := func(v any) { t.send(rc, map[string]any{"__proto__": map[string]any{s.key: v}}) }
		set(s.on)
		_, h1, during := t.exchange(rc, nil)
		set("")
		if !s.seen(h1, during) {
			continue
		}
		note := "DORM has set it back."
		if _, h2, after := t.exchange(rc, nil); s.seen(h2, after) {
			note = "DORM could not set it back: it stays until the server is restarted."
		}
		on, _ := json.Marshal(s.on)
		return t.finding(target, "HIGH", 8.1, "Server-Side Prototype Pollution",
			fmt.Sprintf("After one request with \"__proto__\": {%q: %s}, the server %s.", s.key, on, s.text), note)
	}
	return nil
}

func (t jsonTarget) finding(target models.ScanTarget, severity string, cvss float64, name, evidence, note string) *models.Vulnerability {
	return &models.Vulnerability{
		Target: target, Name: name, Severity: severity, CVSS: cvss,
		Description: fmt.Sprintf("Endpoint: %s %s\n%s\n%s\n\nDepending on what the application and its libraries read from their objects, this leads to denial of service, to skipped access checks (\"isAdmin\") or to code execution.", t.method, t.url, evidence, note),
		Solution:    "Drop the keys __proto__, constructor and prototype from input before merging it, or validate it against a schema that allows known keys only. Update the merge library, use Map or Object.create(null) for data from outside, and start Node.js with --disable-proto=delete.",
		Reference:   "CWE-1321: Improperly Controlled Modification of Object Prototype Attributes",
	}
}
