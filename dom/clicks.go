package dom

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"DORM/sitemapper"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// ==============================================================================
// Pressing buttons without setting anything off
// ==============================================================================
//
// A button may not say what it does, and what it does is often only in the
// site's scripts. So while the crawler presses buttons, the browser asks before
// it sends anything, and a request that could change the site, or a move to
// another site, is stopped there.
//
// An element that says it deletes, pays or orders is pressed last, when the
// browser stops every request (pressHeld): nothing reaches the site, but the
// address and the data behind the button are known and go to the checks. One
// that logs out is never pressed, since that alone can end the session in the
// browser. Whatever was stopped is in the site map, marked as such.

// pressable is what tells an element's purpose, and where it leads.
type pressable struct {
	Text   string   `json:"text"`   // what a visitor reads on it
	Names  []string `json:"names"`  // id, class, script, icons...
	Links  []string `json:"links"`  // addresses it opens
	Method string   `json:"method"` // of the addresses in Sends
	Sends  []string `json:"sends"`  // addresses it sends something to
	Fields []string `json:"fields"` // of the form it submits

	Scripted bool `json:"scripted"` // not a plain link: data-url and the like are for a script
}

// describeElement looks at the element without touching it, and keeps it for
// the click: by then the index may mean another one.
const describeElement = `
(function() {
	var el = window.__dormEl = document.querySelectorAll(%q)[%d];
	if (!el) return "";
	var at = function(e, a) { return (e.getAttribute(a) || "").slice(0, 300); };
	var d = {text: "", names: [], links: [], method: "", sends: [], fields: []};
	var say = [(el.innerText || "").slice(0, 120), at(el, "aria-label"), at(el, "title"), at(el, "data-tooltip"), at(el, "data-original-title"), at(el, "data-confirm")];
	if (el.tagName === "INPUT") say.push(at(el, "value"));
	at(el, "aria-labelledby").split(/\s+/).forEach(function(id) {
		var l = id && document.getElementById(id);
		if (l) say.push((l.textContent || "").slice(0, 120));
	});
	["id", "class", "name", "value", "onclick", "data-action", "data-testid", "data-test", "data-method", "data-target", "data-bs-target", "ng-click", "@click", "v-on:click", "wire:click", "x-on:click"].forEach(function(a) {
		if (at(el, a)) d.names.push(at(el, a));
	});
	Array.prototype.slice.call(el.querySelectorAll("i, svg, use, img, [class*=icon]"), 0, 4).forEach(function(c) {
		["class", "data-icon", "data-testid", "data-lucide", "href", "xlink:href"].forEach(function(a) { if (at(c, a)) d.names.push(at(c, a)); });
		say.push(at(c, "alt"));
		var t = c.querySelector && c.querySelector("title");
		if (t) say.push(t.textContent.slice(0, 80));
		if (c.tagName === "IMG") d.names.push(at(c, "src").split("?")[0].split("/").pop());
	});
	d.scripted = !at(el, "href") && !at(el, "hx-get");
	d.text = say.filter(Boolean).join(" . ");
	["href", "data-href", "data-url", "data-route", "hx-get"].forEach(function(a) { if (at(el, a)) d.links.push(at(el, a)); });
	["hx-post", "hx-put", "hx-patch", "hx-delete", "formaction"].forEach(function(a) {
		if (!at(el, a)) return;
		d.sends.push(at(el, a));
		d.method = a === "formaction" ? "POST" : a.slice(3).toUpperCase();
	});
	if (/^(post|put|patch|delete)$/i.test(at(el, "data-method"))) { // a link that Rails or Laravel sends as a form
		d.method = at(el, "data-method").toUpperCase();
		d.sends = d.sends.concat(d.links);
		d.links = [];
	}
	if (el.form && (el.type || "submit") === "submit") {
		var f = el.form, hidden = f.querySelector("input[name=_method]");
		d.method = (hidden && hidden.value || at(el, "formmethod") || at(f, "method") || "GET").toUpperCase();
		if (!d.sends.length) d.sends.push(at(f, "action") || location.href);
		Array.prototype.forEach.call(f.elements, function(i) { if (i.name && d.fields.indexOf(i.name) < 0) d.fields.push(i.name); });
	}
	return JSON.stringify(d);
})()
`

// pressElement clicks the element describeElement kept. A new tab would be out
// of the crawler's sight, so the page opens everything in this one.
const pressElement = `
(function() {
	var el = window.__dormEl;
	if (!el) return;
	window.open = function(u) { if (u) (window.__dormRoutes = window.__dormRoutes || []).push(String(u)); return null; };
	var t = el.closest("[target]"); if (t) t.removeAttribute("target");
	if (el.form) el.form.removeAttribute("target");
	el.removeAttribute("formtarget");
	el.click();
})()
`

// risky reports whether pressing the element may delete, pay, order or log out.
func (p pressable) risky(resolve func(string) string) bool {
	if sitemapper.RiskyText(p.Text) || slices.ContainsFunc(p.Names, sitemapper.RiskyName) {
		return true
	}
	if slices.ContainsFunc(p.Links, func(u string) bool { a := resolve(u); return a != "" && sitemapper.RiskyLink(a) }) {
		return true
	}
	switch p.Method {
	case "DELETE":
		return true
	case "", "GET":
		return slices.ContainsFunc(p.Sends, func(u string) bool { a := resolve(u); return a != "" && sitemapper.RiskyLink(a) })
	}
	return slices.ContainsFunc(p.Sends, func(u string) bool { a := resolve(u); return a != "" && sitemapper.RiskyURL(a) })
}

// label is the element's text for a list.
func (p pressable) label(selector string) string {
	text, _, _ := strings.Cut(p.Text, " . ")
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > 60 {
		text = string(r[:60]) + "..."
	}
	if text == "" {
		return selector
	}
	return text
}

// known reports whether the page itself says what the element sends or opens,
// so that there is nothing to learn from pressing it.
func (p pressable) known() bool {
	return len(p.Sends) > 0 || slices.ContainsFunc(p.Links, func(u string) bool {
		u = strings.ToLower(strings.TrimSpace(u))
		return u != "" && !strings.HasPrefix(u, "#") && !strings.HasPrefix(u, "javascript:")
	}) && !p.Scripted
}

// notPressed records an element that may do harm, with every address it
// names.
func (c *DOMCrawler) notPressed(p pressable, selector, pageURL string) {
	label := p.label(selector)
	where := pageURL
	add := func(method, raw string, params []string) {
		abs := c.resolveFrom(pageURL, raw)
		if abs == "" || !c.inScope(abs) {
			return
		}
		where = abs
		if method == "" {
			method = "GET"
		}
		if method == "GET" {
			params = append(params, queryNames(abs)...)
		}
		c.result.addEndpoint(sitemapper.Endpoint{URL: abs, Method: method, Params: params, Source: "dom_button", NotOpened: label})
	}
	for _, u := range p.Links {
		if !strings.HasPrefix(strings.TrimSpace(u), "#") {
			add("GET", u, nil)
		}
	}
	for _, u := range p.Sends {
		add(p.Method, u, p.Fields)
	}
	for _, n := range p.Names { // onclick="location='/account/delete?id=5'"
		for _, u := range sitemapper.ExtractPathsFromJS(n) {
			add("GET", u, nil)
		}
	}
	c.emit(EventSkipped, where, selector, label, fmt.Sprintf("not carried out: %q may delete, pay or log out", label), 0)
}

func queryNames(u string) []string {
	p, err := url.Parse(u)
	if err != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(p.Query()))
}

// clickGuard decides what a page may send while its buttons are pressed.
type clickGuard struct {
	c *DOMCrawler

	mu   sync.Mutex
	held string // label of the harmful element being pressed: nothing is sent
}

func (g *clickGuard) holding() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held
}

func (g *clickGuard) holdAll(label string) {
	g.mu.Lock()
	g.held = label
	g.mu.Unlock()
}

// guardClicks makes the browser ask before each request that a click sets off.
// Everything is recorded, whether it was sent or not. nil = the browser cannot
// do that.
func (c *DOMCrawler) guardClicks(tabCtx context.Context) *clickGuard {
	g := &clickGuard{c: c}
	paused := chromedp.Events(tabCtx, fetch.RequestPaused)
	dialogs := chromedp.Events(tabCtx, page.JavascriptDialogOpening)
	go func() {
		for ev, err := range paused {
			if err != nil {
				return
			}
			if reason := g.mustHold(ev); reason != "" {
				_, _ = chromedp.Call(tabCtx, fetch.FailRequest, fetch.FailRequestParams{RequestID: ev.RequestID, ErrorReason: network.ErrorReasonAborted})
				c.emit(EventSkipped, ev.Request.URL, "", ev.Request.Method, ev.Request.Method+" not sent: "+reason, 0)
				continue
			}
			_, _ = chromedp.Call(tabCtx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
		}
	}()
	go func() {
		// "Are you sure?" holds the page until it is answered: no. Leaving a
		// page with unsaved changes is fine.
		for ev, err := range dialogs {
			if err != nil {
				return
			}
			_, _ = chromedp.Call(tabCtx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: ev.Type == "beforeunload"})
		}
	}()
	var patterns []*fetch.RequestPattern
	for _, t := range []network.ResourceType{network.ResourceTypeDocument, network.ResourceTypeXHR, network.ResourceTypeFetch, network.ResourceTypePing, network.ResourceTypeOther} {
		patterns = append(patterns, &fetch.RequestPattern{URLPattern: "*", ResourceType: t})
	}
	ctx, cancel := context.WithTimeout(tabCtx, 5*time.Second)
	defer cancel()
	// A service worker would send requests past the question.
	_, _ = chromedp.Call(ctx, network.SetBypassServiceWorker, network.SetBypassServiceWorkerParams{Bypass: true})
	_, err := chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{Patterns: patterns})
	if err != nil {
		return nil
	}
	return g
}

// maxHeldPresses is how many harmful elements are pressed on one page.
const maxHeldPresses = 8

// holdPage makes the page say yes to its own questions, and closes the ways
// out that do not pass the guard. Every request is stopped by then.
const holdPage = `
(function() {
	window.confirm = function() { return true; };
	window.prompt = function() { return "1"; };
	window.alert = function() {};
	[window.WebSocket, window.Worker].forEach(function(t) {
		if (t) t.prototype.send = t.prototype.postMessage = function() {};
	});
	if (window.ServiceWorker) ServiceWorker.prototype.postMessage = function() {};
	if (window.SharedWorker) window.SharedWorker = function() { return {port: {start: function() {}, postMessage: function() {}, addEventListener: function() {}}}; };
})()
`

// pressHeld presses the page's harmful elements that do not say what they
// send, with every request stopped in the browser. It loads the page anew,
// since the other buttons have changed it, and is the last thing done on it.
func (c *DOMCrawler) pressHeld(tabCtx context.Context, g *clickGuard, pageURL string) {
	loadCtx, cancel := context.WithTimeout(tabCtx, c.cfg.PageTimeout/2)
	err := chromedp.Do(loadCtx,
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			_, err := cdp.Call(ctx, t, page.Navigate, page.NavigateParams{URL: pageURL})
			return err
		}),
		chromedp.WaitReady(chromedp.CSS("body")),
		waitForEval(`document.readyState === "complete"`),
	)
	cancel()
	if err != nil {
		return
	}
	sleep(tabCtx, 500*time.Millisecond) // the scripts connect their buttons
	g.holdAll("button")
	if err := chromedp.Do(tabCtx, chromedp.Evaluate[chromedp.Void](holdPage)); err != nil {
		return
	}
	pressed := 0
	for _, selector := range clickSelectors {
		for idx := range c.countElements(tabCtx, selector) {
			if pressed == maxHeldPresses || tabCtx.Err() != nil {
				break
			}
			raw, err := chromedp.Run(tabCtx, chromedp.Evaluate[string](fmt.Sprintf(describeElement, selector, idx)))
			var el pressable
			if err != nil || json.Unmarshal([]byte(raw), &el) != nil {
				continue
			}
			if !el.risky(func(u string) string { return c.resolveFrom(pageURL, u) }) || el.known() || el.logsOut() || !c.firstPress(el) {
				continue
			}
			g.holdAll(el.label(selector))
			_ = chromedp.Do(tabCtx, chromedp.Evaluate[chromedp.Void](pressElement))
			sleep(tabCtx, 400*time.Millisecond)
			pressed++
		}
	}
	// What the page sends when it is left is stopped as well.
	leaveCtx, cancel := context.WithTimeout(tabCtx, 2*time.Second)
	defer cancel()
	_ = chromedp.Do(leaveCtx, chromedp.Navigate("about:blank"))
	sleep(leaveCtx, 200*time.Millisecond)
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// countElements is how many elements of the page match selector, up to
// maxLooked.
func (c *DOMCrawler) countElements(tabCtx context.Context, selector string) int {
	n, _ := chromedp.Run(tabCtx, chromedp.Evaluate[int](fmt.Sprintf(`document.querySelectorAll(%q).length`, selector)))
	return min(n, maxLooked)
}

// maxLooked is how many elements per selector are looked at on a page.
const maxLooked = 40

// logsOut reports whether the element ends the session.
func (p pressable) logsOut() bool {
	return sitemapper.LogoutText(p.Text) || slices.ContainsFunc(p.Names, sitemapper.LogoutText)
}

// firstPress reports whether no element like this one was pressed in this
// crawl: a list has the same Delete button in every row.
func (c *DOMCrawler) firstPress(p pressable) bool {
	_, seen := c.heldPresses.LoadOrStore(strings.Join([]string{p.Text, strings.Join(p.Names, " ")}, "|"), true)
	return !seen
}

// mustHold returns why a request set off by a click must not be sent, or "".
func (g *clickGuard) mustHold(ev fetch.EventRequestPaused) string {
	c, u := g.c, ev.Request.URL
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") {
		return ""
	}
	ours := c.inScope(u) || sitemapper.RelatedHost(c.baseURL.Hostname(), p.Hostname())
	record := func(why string) {
		if !c.isCapturableRequest(u) {
			return
		}
		ep := capturedEndpoint(ev.Request)
		ep.NotOpened = why
		c.result.addEndpoint(ep)
	}
	if label := g.holding(); label != "" {
		if ours {
			record(label)
		}
		return fmt.Sprintf("%q may delete or pay. The address is known now and can be tested", label)
	}
	switch ev.Request.Method {
	case "GET", "HEAD", "OPTIONS":
		if !ours {
			if ev.ResourceType == network.ResourceTypeDocument {
				return "it leads to another site"
			}
			return ""
		}
		if sitemapper.RiskyLink(u) {
			record("a button")
			return "it may delete something or log out"
		}
		return ""
	}
	if sitemapper.RiskyURL(u) || ev.Request.Method == "DELETE" {
		record("a button")
		return "it may delete, pay or log out"
	}
	if c.cfg.AllowWrites && ours {
		return ""
	}
	if body := postData(ev.Request); ev.Request.Method == "POST" && sitemapper.LookupURL(u) && !isMutation(body) {
		return ""
	}
	record(sitemapper.HeldClick)
	return "it may store something, and checks that write are not allowed"
}

// isMutation reports whether a GraphQL body changes something.
func isMutation(body string) bool {
	var q struct {
		Query string `json:"query"`
	}
	return json.Unmarshal([]byte(body), &q) == nil && strings.HasPrefix(strings.TrimSpace(q.Query), "mutation")
}

func postData(r *network.Request) string {
	var b []byte
	for _, e := range r.PostDataEntries {
		b = append(b, e.Bytes...)
	}
	return string(b)
}

// capturedEndpoint is a request of the page as an endpoint for the site map.
func capturedEndpoint(r *network.Request) sitemapper.Endpoint {
	ep := sitemapper.Endpoint{URL: r.URL, Method: r.Method, Source: "dom_xhr"}
	if r.Method == "GET" {
		ep.Params = queryNames(r.URL)
	}
	if r.HasPostData {
		ep.Body = jsonBody(r.PostDataEntries)
		// A form's fields by name; of anything else only that there is a body.
		if body := postData(r); ep.Body == "" && len(body) < 16<<10 && strings.Contains(body, "=") && !strings.ContainsAny(body, "\r\n{<") {
			if v, err := url.ParseQuery(body); err == nil {
				ep.Params = slices.Sorted(maps.Keys(v))
			}
		}
		if len(ep.Params) == 0 {
			ep.Params = []string{"raw_payload"}
		}
	}
	return ep
}
