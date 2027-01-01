package dom

import (
	"DORM/sitemapper"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// ==============================================================================
// DOM-Crawler Engine — SPA-Aware BFS Browser Crawler
// ==============================================================================
//
// Design Contract (Race-Free):
//   - DOMCrawler NEVER writes to sitemapper.SiteMap during execution.
//   - All output goes to an isolated DOMResult (its own memory region).
//   - MergeInto(sm) is called AFTER both crawlers finish (in handlers.go),
//     under a single mutex — zero concurrent writes to shared state.
//
// Concurrency Model:
//   - BFS queue is processed sequentially (one page at a time) to keep a single
//     browser tab alive per page — chromedp tabs are not goroutine-safe.
//   - XHR interception and DOM snapshot happen inside the same tab context.
//   - DOMResult fields are protected by DOMResult.mu for future goroutine use.
// ==============================================================================

// spaRouteInjectScript is injected into every page to intercept client-side
// navigation events from React Router, Vue Router, Angular Router, etc.
const spaRouteInjectScript = `
(function() {
  if (window.__dormRoutesInstalled) return;
  window.__dormRoutesInstalled = true;
  window.__dormRoutes = [];
  window.__dormXHR = [];

  // Intercept history.pushState
  var _push = history.pushState.bind(history);
  history.pushState = function(state, title, url) {
    _push(state, title, url);
    if (url) window.__dormRoutes.push(String(url));
  };

  // Intercept history.replaceState
  var _replace = history.replaceState.bind(history);
  history.replaceState = function(state, title, url) {
    _replace(state, title, url);
    if (url) window.__dormRoutes.push(String(url));
  };

  // Intercept hash changes
  window.addEventListener('hashchange', function() {
    window.__dormRoutes.push(window.location.href);
  });
})();
`

// clickSelectors defines the ordered priority list of CSS selectors for
// interactive elements the crawler will click. Most-significant-first.
var clickSelectors = []string{
	"nav a[href]",            // navigation links
	"[role='navigation'] a",  // ARIA navigation
	"button:not([disabled])", // active buttons
	"[role='button']",        // ARIA buttons
	"[data-action]",          // data attribute actions
	"[data-route]",           // data route attributes
	"[aria-expanded='false']",// collapsed accordions / dropdowns
	".tab:not(.active)",      // tab components
	".nav-item a",            // Bootstrap-style nav items
	"[data-toggle]",          // Bootstrap toggles
}

// DOMCrawler performs SPA-aware BFS crawling using a real browser (chromedp).
type DOMCrawler struct {
	baseURL *url.URL
	cfg     DOMConfig
	session *Session
	visited sync.Map // map[string]bool — visited URLs/routes

	heldPresses sync.Map // harmful elements already pressed (pressHeld)
	result  *DOMResult

	scopeMu    sync.RWMutex
	extraHosts map[string]bool // hosts the site root redirected to

}

// queueItem is a BFS work unit.
type queueItem struct {
	rawURL string
	depth  int
}

// Crawl runs the full DOM-Crawler pipeline and returns an isolated DOMResult.
// It is safe to call concurrently with sitemapper.Run() because it writes
// only to DOMResult, never to a shared SiteMap.
//
// ctx should carry a deadline matching DOMConfig.BrowserTimeout.
func Crawl(ctx context.Context, targetURL string, cfg DOMConfig) (*DOMResult, error) {
	result := &DOMResult{}

	// Normalise URL
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "http://" + targetURL
	}
	base, err := url.Parse(targetURL)
	if err != nil {
		return result, fmt.Errorf("dom.Crawl: invalid URL %q: %w", targetURL, err)
	}

	// Apply BrowserTimeout as the outer deadline
	crawlCtx, crawlCancel := context.WithTimeout(ctx, cfg.BrowserTimeout)
	defer crawlCancel()

	// Start browser session — graceful fallback if Chrome not available
	session, err := NewSession(crawlCtx, cfg)
	if err != nil {
		return result, fmt.Errorf("dom.Crawl: browser unavailable: %w", err)
	}
	defer session.Close()

	c := &DOMCrawler{
		baseURL: base,
		cfg:     cfg,
		session: session,
		result:  result,
	}

	// Seed BFS queue
	queue := []queueItem{{rawURL: targetURL, depth: 0}}

	fmt.Printf("[DOM-Crawler] Starting BFS for %s (maxDepth=%d, maxPages=%d)\n",
		targetURL, cfg.MaxDepth, cfg.MaxPages)

	for len(queue) > 0 {
		// Respect context cancellation (outer scan stop signal)
		select {
		case <-crawlCtx.Done():
			fmt.Printf("[DOM-Crawler] Context cancelled — stopping early\n")
			return result, nil
		default:
		}

		// Page cap
		if cfg.MaxPages > 0 && result.pageCount() >= cfg.MaxPages {
			fmt.Printf("[DOM-Crawler] Page cap (%d) reached\n", cfg.MaxPages)
			break
		}

		// Dequeue
		item := queue[0]
		queue = queue[1:]

		// Depth check
		if item.depth >= cfg.MaxDepth {
			continue
		}

		// Visited check (atomic LoadOrStore)
		normalized := normalizeURL(item.rawURL)
		if _, loaded := c.visited.LoadOrStore(normalized, true); loaded {
			continue
		}

		// Opening a logout or delete link is enough to do it.
		if sitemapper.RiskyLink(item.rawURL) {
			c.result.addEndpoint(sitemapper.Endpoint{URL: item.rawURL, Method: "GET", Params: queryNames(item.rawURL), Source: "html_link", NotOpened: "link"})
			c.emit(EventSkipped, item.rawURL, "", "", "not opened: the link may delete something or log out. The address is tested", item.depth)
			continue
		}

		// Crawl the page and collect new links
		newLinks, err := c.visitPage(crawlCtx, item.rawURL, item.depth)
		if err != nil && crawlCtx.Err() != nil {
			// The crawl budget ran out mid-page: that's the end of the crawl,
			// not an error on the page.
			fmt.Printf("[DOM-Crawler] Budget reached — stopping\n")
			break
		}
		if err != nil {
			c.emit(EventError, item.rawURL, "", "", err.Error(), item.depth)
			result.logError(fmt.Sprintf("[DOM-Crawler] %s: %v", item.rawURL, err))
			continue
		}

		// Enqueue discovered links
		for _, link := range newLinks {
			if c.inScope(link) {
				queue = append(queue, queueItem{rawURL: link, depth: item.depth + 1})
			}
		}
	}

	fmt.Printf("[DOM-Crawler] Done — pages=%d endpoints=%d xhr=%d routes=%d\n",
		len(result.Pages), len(result.Endpoints), len(result.XHREndpoints), len(result.JSRoutes))

	c.emit(EventDone, "", "", "", "Crawl completed", 0)
	return result, nil
}

// spaRenderWait caps how long a loaded page may take to render its first
// link or button (client-rendered apps).
const spaRenderWait = 6 * time.Second

// waitForEval polls a boolean JS expression until it is true or ctx ends.
func waitForEval(expr string) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		for {
			if ok, err := chromedp.Evaluate[bool](expr)(ctx, t); err == nil && ok {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
	})
}

// pageWorkBudget is the time a page gets after navigation for the network-idle
// wait, the DOM snapshot and up to MaxClicksPerPage clicks (~0.5-0.8s each).
const pageWorkBudget = 18 * time.Second // incl. spaRenderWait

// visitPage navigates to a single URL, injects monitoring scripts, waits for
// the SPA to render, clicks interactive elements, and extracts all discovered data.
// Returns a deduplicated list of new in-scope URLs to enqueue.
func (c *DOMCrawler) visitPage(ctx context.Context, rawURL string, depth int) ([]string, error) {
	// PageTimeout bounds the navigation; the snapshot, network-idle wait and
	// clicks get their own budget on top. Sharing one 12s deadline meant a page
	// slow to load left nothing for the rest.
	pageCtx, pageCancel := context.WithTimeout(c.session.AllocContext(), c.cfg.PageTimeout+pageWorkBudget)
	defer pageCancel()

	tabCtx, tabCancel := c.session.NewTab(pageCtx)
	defer tabCancel()

	// chromedp ties a tab to the context of the first Run on it: open it on
	// tabCtx, or cancelling the listener or navigation context below closes
	// the tab.
	if err := chromedp.Do(tabCtx); err != nil {
		return nil, fmt.Errorf("open tab for %s: %w", rawURL, err)
	}

	// ── XHR / Network Interception ────────────────────────────────────────────
	// Subscribe to network requests initiated by the page BEFORE navigation.
	// The reader is stopped and awaited before visitPage returns, so no event
	// lands in the result after the page is done.
	listenCtx, listenStop := context.WithCancel(tabCtx)
	requests := chromedp.Events(listenCtx, network.RequestWillBeSent)
	listenDone := make(chan struct{})
	defer func() {
		listenStop()
		<-listenDone
	}()
	go func() {
		defer close(listenDone)
		for req, err := range requests {
			if err != nil {
				return
			}
			reqURL := req.Request.URL
			// The start page's document request after a redirect shows where
			// the site lives (puma.com → tr.puma.com): adopt it now, before
			// that page's own XHRs arrive and get judged out of scope.
			if depth == 0 && req.Type == network.ResourceTypeDocument {
				if u, err := url.Parse(reqURL); err == nil {
					c.adoptRedirectHost(u.Hostname())
				}
			}
			if c.isCapturableRequest(reqURL) {
				// A full Endpoint, so engine plugins get the method and the
				// parameters the page used.
				c.result.addEndpoint(capturedEndpoint(req.Request))

				// Emit for the live feed (label = Method, detail = network intercept)
				c.emit(EventXHR, reqURL, "", req.Request.Method, fmt.Sprintf("network intercept (%s)", req.Request.Method), depth)
			}
		}
	}()

	// ── Navigate ────────────────────────────────────────────────────────────
	c.emit(EventNavigate, rawURL, "", "", fmt.Sprintf("depth=%d", depth), depth)
	// Wait for the load event, but only up to PageTimeout: chromedp.Navigate
	// waits for it unbounded within the page deadline, and real storefronts
	// (third-party tags, long-polling) often never fire it in time — the page
	// was then dropped with no HTML, no links and no clicks, ending the crawl
	// at the first page. On timeout, use whatever has rendered so far.
	var navErrText string
	navCtx, navCancel := context.WithTimeout(tabCtx, c.cfg.PageTimeout)
	navErr := chromedp.Do(navCtx,
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			_, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{})
			return err
		}),
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			_, err := cdp.Call(ctx, t, page.AddScriptToEvaluateOnNewDocument,
				page.AddScriptToEvaluateOnNewDocumentParams{Source: spaRouteInjectScript})
			return err
		}),
		chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
			res, err := cdp.Call(ctx, t, page.Navigate, page.NavigateParams{URL: rawURL})
			navErrText = res.ErrorText
			return err
		}),
		chromedp.WaitReady(chromedp.CSS("body")),
		waitForEval(`document.readyState === "complete"`),
	)
	navCancel()
	if navErrText != "" { // DNS failure, connection refused, blocked...
		return nil, fmt.Errorf("navigate %s: %s", rawURL, navErrText)
	}
	if navErr != nil {
		probeCtx, probeCancel := context.WithTimeout(tabCtx, 3*time.Second)
		hasBody, probeErr := chromedp.Run(probeCtx, chromedp.Evaluate[bool](`!!document.body && document.body.children.length > 0`))
		probeCancel()
		if probeErr != nil || !hasBody {
			return nil, fmt.Errorf("navigate %s: %w", rawURL, navErr)
		}
		c.emit(EventNavigate, rawURL, "", "", "slow page: continuing with partially loaded DOM", depth)
	}

	// Client-rendered apps (React/Vue <div id="root">) serve an empty shell:
	// give them a moment to draw something clickable before the snapshot.
	renderCtx, renderCancel := context.WithTimeout(tabCtx, spaRenderWait)
	_ = chromedp.Do(renderCtx, waitForEval(`document.querySelectorAll("a[href],button,[role='button']").length > 0`))
	renderCancel()

	// Wait for network to settle (SPA data fetches)
	if c.cfg.WaitForNetworkIdle {
		// Simple heuristic: wait a fixed interval for XHR activity
		select {
		case <-time.After(c.cfg.NetworkIdleTimeout):
		case <-tabCtx.Done():
		}
	}

	// ── Inject Extra Headers (reflected in future tab requests) ──────────────
	// (Headers set via CDP apply to the current navigation context)

	// ── DOM Snapshot ──────────────────────────────────────────────────────────
	outerHTML, err := chromedp.Run(tabCtx, chromedp.OuterHTML(chromedp.CSS("html")))
	if err != nil {
		outerHTML = ""
	}

	// Get final URL (may differ from rawURL after SPA redirects)
	currentURL, err := chromedp.Run(tabCtx, chromedp.Location())
	if err != nil {
		currentURL = rawURL
	}

	// ── Collect SPA Routes from injected script ───────────────────────────────
	routesJSON, _ := chromedp.Run(tabCtx,
		chromedp.Evaluate[string](`JSON.stringify(window.__dormRoutes || [])`),
	)
	if routesJSON != "" {
		var routes []string
		if err := json.Unmarshal([]byte(routesJSON), &routes); err == nil {
			for _, r := range routes {
				if abs := c.resolveFrom(currentURL, r); abs != "" {
					c.result.addJSRoute(r)
					c.emit(EventSPARoute, abs, "", r, "history.pushState", depth)
				}
			}
		}
	}

	// A redirect or a script may have led to another site (a login provider, a
	// payment page). It is not the target: nothing there is read or pressed.
	if u, err := url.Parse(currentURL); err == nil && depth == 0 {
		c.adoptRedirectHost(u.Hostname())
	}
	if !c.inScope(currentURL) {
		c.emit(EventSkipped, currentURL, "", "", "another site, not crawled", depth)
		return nil, nil
	}

	// ── Click Interactive Elements ───────────────────────────────────────────────
	var clickDiscoveredLinks []string
	afterClicks := ""
	var guard *clickGuard
	if c.cfg.ClickInteractiveElements {
		guard = c.guardClicks(tabCtx)
	}
	if guard != nil {
		var unknown int
		clickDiscoveredLinks, unknown = c.clickAndCollect(tabCtx, currentURL)
		// Buttons open dialogs with forms of their own.
		if at, err := chromedp.Run(tabCtx, chromedp.Location()); err == nil && normalizeURL(at) == normalizeURL(currentURL) {
			afterClicks, _ = chromedp.Run(tabCtx, chromedp.OuterHTML(chromedp.CSS("html")))
		}
		if unknown > 0 {
			c.pressHeld(tabCtx, guard, currentURL)
		}
	}

	// ── Parse DOM via existing sitemapper HTML parser ─────────────────────────
	// Reuse the battle-tested sitemapper parseHTML logic by creating a temporary
	// Crawler instance — this avoids duplicating HTML parsing logic.
	var discoveredLinks []string
	for _, pageHTML := range []string{outerHTML, afterClicks} {
		if pageHTML == "" {
			continue
		}
		// Build a minimal sitemapper Crawler just for HTML parsing (no HTTP calls)
		tmpCrawler := sitemapper.NewCrawlerForDOM(c.baseURL, pageHTML, currentURL)
		if tmpCrawler != nil {
			links, forms, endpoints := tmpCrawler.ExtractAll()
			discoveredLinks = append(discoveredLinks, links...)
			for _, f := range forms {
				if !c.result.addForm(f) {
					continue
				}
				c.emit(EventFormFound, f.Action, "", f.Method, "form discovered", depth)
			}
			for _, e := range endpoints {
				c.result.addEndpoint(e)
			}
		}
	}

	// ── Record Page ───────────────────────────────────────────────────────────
	c.result.addPage(sitemapper.Page{
		URL:          currentURL,
		StatusCode:   200, // chromedp doesn't expose status codes directly; assume 200 for navigated pages
		ContentType:  "text/html",
		Depth:        depth,
		Links:        discoveredLinks,
		DiscoveredAt: time.Now(),
		Tech:         []string{"dom_crawled"},
	})

	// Merge all link sources
	allLinks := append(discoveredLinks, clickDiscoveredLinks...)
	return deduplicateStrings(allLinks), nil
}

// clickAndCollect iterates through clickSelectors and clicks each matching
// element, collecting any new URLs or route changes that result.
func (c *DOMCrawler) clickAndCollect(tabCtx context.Context, pageURL string) (links []string, unknown int) {
	var discovered []string
	clickCount := 0

	for _, selector := range clickSelectors {
		if clickCount >= c.cfg.MaxClicksPerPage {
			break
		}

		select {
		case <-tabCtx.Done():
			return discovered, unknown
		default:
		}

		// The first eight harmless elements per selector. Harmful ones do not
		// count: a page that starts with eight Delete buttons has others, too.
		pressed := 0
		for idx := range c.countElements(tabCtx, selector) {
			if clickCount >= c.cfg.MaxClicksPerPage || pressed == 8 {
				break
			}

			// Record URL before click
			urlBefore, _ := chromedp.Run(tabCtx, chromedp.Location())
			if !c.inScope(urlBefore) {
				return deduplicateStrings(discovered), unknown // someone else's page: nothing is pressed here
			}

			// Look before clicking: "Delete", "Log out" or "Pay" would do just
			// that, with the scan's login.
			raw, err := chromedp.Run(tabCtx, chromedp.Evaluate[string](fmt.Sprintf(describeElement, selector, idx)))
			var el pressable
			if err != nil || json.Unmarshal([]byte(raw), &el) != nil {
				continue
			}
			if el.risky(func(u string) string { return c.resolveFrom(urlBefore, u) }) {
				c.notPressed(el, selector, urlBefore)
				if !el.known() && !el.logsOut() {
					unknown++
				}
				continue
			}
			pressed++
			if clickErr := chromedp.Do(tabCtx, chromedp.Evaluate[chromedp.Void](pressElement)); clickErr != nil {
				continue
			}

			// Brief wait for DOM/navigation to settle
			select {
			case <-time.After(500 * time.Millisecond):
			case <-tabCtx.Done():
				return discovered, unknown
			}

			// Collect URL after click
			urlAfter, _ := chromedp.Run(tabCtx, chromedp.Location())

			// Collect newly pushed routes
			routesJSON, _ := chromedp.Run(tabCtx,
				chromedp.Evaluate[string](`JSON.stringify(window.__dormRoutes || [])`),
			)
			var newRoutes []string
			if routesJSON != "" {
				_ = json.Unmarshal([]byte(routesJSON), &newRoutes)
			}

			c.result.addClickEvent(ClickEvent{
				Selector:  selector,
				PageURL:   pageURL,
				NewURL:    urlAfter,
				NewRoutes: newRoutes,
				ClickedAt: time.Now(),
			})
			c.emit(EventClick, urlAfter, selector, "", fmt.Sprintf("→ %s", urlAfter), 0)
			clickCount++

			if urlAfter != urlBefore && c.inScope(urlAfter) {
				discovered = append(discovered, urlAfter)
			}
			for _, r := range newRoutes {
				if abs := c.resolveFrom(urlAfter, r); abs != "" && c.inScope(abs) {
					discovered = append(discovered, abs)
					c.result.addJSRoute(r)
					c.emit(EventSPARoute, abs, "", r, "click-triggered route", 0)
				}
			}
		}
	}

	return deduplicateStrings(discovered), unknown
}

// isCapturableRequest returns true if the URL is a dynamic endpoint we should 
// pass to the engine (AJAX, forms, unknown paths), ignoring only static assets.
func (c *DOMCrawler) isCapturableRequest(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}

	// Must be same host (or the host the site root redirected to)
	if !c.hostInScope(u.Hostname()) {
		return false
	}

	path := strings.ToLower(u.Path)

	// Ignore purely static assets
	for _, ext := range []string{
		".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".woff", ".woff2", ".ttf", ".map", ".webp",
		".mp4", ".mp3", ".webm",
	} {
		if strings.HasSuffix(path, ext) {
			return false
		}
	}

	// If it's not a static asset, it's a potential target (PHP, AJAX, custom path)
	return true
}

// inScope returns true if the URL belongs to the same hostname as the base URL,
// or to a host the site root redirected to.
func (c *DOMCrawler) inScope(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return c.hostInScope(u.Hostname())
}

func (c *DOMCrawler) hostInScope(host string) bool {
	if strings.EqualFold(host, c.baseURL.Hostname()) {
		return true
	}
	c.scopeMu.RLock()
	defer c.scopeMu.RUnlock()
	return c.extraHosts[strings.ToLower(host)]
}

// adoptRedirectHost widens the scope to the host the start page redirected
// to, when it is the same site (sitemapper.RelatedHost) — never a foreign one.
func (c *DOMCrawler) adoptRedirectHost(host string) {
	if strings.EqualFold(host, c.baseURL.Hostname()) || !sitemapper.RelatedHost(c.baseURL.Hostname(), host) {
		return
	}
	c.scopeMu.Lock()
	if c.extraHosts == nil {
		c.extraHosts = map[string]bool{}
	}
	c.extraHosts[strings.ToLower(host)] = true
	c.scopeMu.Unlock()
}

// resolveURL resolves href/route strings against the base URL.
func (c *DOMCrawler) resolveURL(href string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "javascript") ||
		strings.HasPrefix(href, "mailto:") || strings.HasPrefix(href, "data:") {
		return ""
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return c.baseURL.ResolveReference(u).String()
}

// resolveFrom resolves a route/href against the page it came from (after a
// redirect that is another host than baseURL), falling back to baseURL.
func (c *DOMCrawler) resolveFrom(pageURL, href string) string {
	abs := c.resolveURL(href)
	if abs == "" {
		return ""
	}
	base, err := url.Parse(pageURL)
	if err != nil || base.Host == "" {
		return abs
	}
	u, err := url.Parse(strings.TrimSpace(href))
	if err != nil {
		return abs
	}
	return base.ResolveReference(u).String()
}

// normalizeURL strips query params and fragments for visited deduplication.
func normalizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// deduplicateStrings returns a deduplicated copy of the input slice.
func deduplicateStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// jsonBody returns the body of a request the page sent when it is a JSON
// object of a size worth replaying, else "".
func jsonBody(entries []*network.PostDataEntry) string {
	var b []byte
	for _, e := range entries {
		b = append(b, e.Bytes...)
	}
	var obj map[string]any
	if len(b) > 16<<10 || json.Unmarshal(b, &obj) != nil {
		return ""
	}
	return string(b)
}
