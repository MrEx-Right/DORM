package sitemapper

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

// newTimeoutContext creates a context with a deadline.
// The cancel function is stored internally and called after the deadline fires
// (Go's runtime cleans it up). Callers should not need to cancel manually
// because the timeout is the only lifecycle event we care about.
func newTimeoutContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// titleRegex extracts the page <title> as a fallback if HTML parsing is unavailable.
var titleRegex = regexp.MustCompile(`(?i)<title[^>]*>([^<]{1,200})</title>`)

// inlineJSPathRegex extracts short path strings from inline <script> blocks (fast pass).
var inlineJSPathRegex = regexp.MustCompile(`(?i)['"]([/][a-zA-Z0-9_\-/]{2,}(?:\.[a-zA-Z]{2,4})?)['"]`)

// crawlResult is the structured output of crawling a single URL.
type crawlResult struct {
	page      Page
	links     []string
	jsFileURLs []string
	forms     []Form
	endpoints []Endpoint
}

// Crawler performs HTTP crawling within the scope of a single host.
type Crawler struct {
	BaseURL   *url.URL
	Config    Config
	Client    *http.Client
	visited   sync.Map
	sm        *SiteMap

	seeds      []string        // extra start URLs (sitemap.xml), crawled at depth 1
	scopeMu    sync.RWMutex
	extraHosts map[string]bool // hosts the site root redirected to (see adoptRedirectHost)
	ctx        context.Context // ends the crawl (nil = never)
}

// Seed queues an extra URL (e.g. from sitemap.xml) to crawl after the start
// URL. Seeding used to store the URL in `visited` ("mark as to visit"), which
// made the crawler treat it as already crawled: every URL listed in
// sitemap.xml was skipped, even when a page linked to it.
func (c *Crawler) Seed(u string) {
	c.seeds = append(c.seeds, u)
}

// adoptRedirectHost puts the host the site root redirected to into scope —
// puma.com → tr.puma.com, example.com → www.example.com. Without it every
// link on the real site was out of scope and the crawl ended at the first
// page. Only the same domain or a subdomain of it is adopted, never a foreign
// host (an SSO or parking redirect).
func (c *Crawler) adoptRedirectHost(host string) {
	host = strings.ToLower(host)
	if strings.EqualFold(host, c.BaseURL.Hostname()) || !RelatedHost(c.BaseURL.Hostname(), host) {
		return
	}
	c.scopeMu.Lock()
	if c.extraHosts == nil {
		c.extraHosts = map[string]bool{}
	}
	c.extraHosts[host] = true
	c.scopeMu.Unlock()
}

// NewCrawler creates a Crawler for the given base URL and config.
func NewCrawler(baseURL *url.URL, cfg Config, client *http.Client, sm *SiteMap) *Crawler {
	return &Crawler{
		BaseURL: baseURL,
		Config:  cfg,
		Client:  client,
		sm:      sm,
	}
}


// Run starts the BFS crawl and returns collected jsURLs. SiteMap is updated live.
// Uses a slice-based queue (no channel) to avoid send-on-closed-channel panics.
// HTTP fetches are concurrent (bounded by semaphore), but queue mutations are mutex-protected.
func (c *Crawler) Run() (jsURLs []string) {
	type queueItem struct {
		u     string
		depth int
	}

	var queue []queueItem
	var wg sync.WaitGroup
	var mu sync.Mutex // protects queue and c.pages/forms/etc inside goroutines

	// process fetches one URL and records its results; safe for concurrent use.
	process := func(u string, depth int) {
		result := c.fetchAndParse(u, depth)
		if result == nil {
			return
		}

		mu.Lock()
		c.sm.Pages = append(c.sm.Pages, result.page)
		c.sm.Forms = append(c.sm.Forms, result.forms...)
		c.sm.Endpoints = append(c.sm.Endpoints, result.endpoints...)
		jsURLs = append(jsURLs, result.jsFileURLs...)

		// Live Stats Update
		c.sm.Stats.TotalPages = len(c.sm.Pages)
		c.sm.Stats.TotalForms = len(c.sm.Forms)
		c.sm.Stats.TotalEndpoints = len(c.sm.Endpoints)
		if result.page.Depth > c.sm.Stats.MaxDepth {
			c.sm.Stats.MaxDepth = result.page.Depth
		}
		for _, tech := range result.page.Tech {
			c.sm.Stats.Technologies[tech]++
		}

		// Enqueue newly discovered links (safe: mu is held)
		for _, link := range result.links {
			queue = append(queue, queueItem{link, depth + 1})
		}

		// Live DB / Memory Sync
		StoreSiteMap(c.sm)
		mu.Unlock()
	}

	// The start URL is fetched first and on its own: where the site root
	// redirects decides the crawl scope (adoptRedirectHost), and the seeds
	// and links below are scope-checked against it. "http://host" and the
	// "/" every page links to are the same page, so it is crawled as "/".
	start := *c.BaseURL
	if start.Path == "" {
		start.Path = "/"
	}
	c.visited.Store(start.String(), true)
	process(start.String(), 0)

	// sitemap.xml URLs, after the start page's links.
	mu.Lock()
	for _, u := range c.seeds {
		queue = append(queue, queueItem{u, 1})
	}
	mu.Unlock()

	// Semaphore limits concurrent HTTP in-flight requests
	sem := make(chan struct{}, c.Config.Concurrency)

	for {
		mu.Lock()
		if len(queue) == 0 {
			mu.Unlock()
			// Wait for all in-flight requests to finish, then check queue again
			wg.Wait()
			mu.Lock()
			if len(queue) == 0 {
				mu.Unlock()
				break // truly empty — done
			}
		}

		// Check page cap
		if c.Config.MaxPages > 0 && len(c.sm.Pages) >= c.Config.MaxPages {
			mu.Unlock()
			break
		}

		// Dequeue next item
		item := queue[0]
		queue = queue[1:]
		mu.Unlock()

		if item.depth >= c.Config.MaxDepth {
			continue
		}

		if c.ctx != nil && c.ctx.Err() != nil {
			break
		}

		// Seeds are queued without a scope check: do it here.
		if !c.inScope(item.u) {
			continue
		}

		// Skip already visited (atomic compare-and-store)
		if _, loaded := c.visited.LoadOrStore(item.u, true); loaded {
			continue
		}

		// Opening a logout or delete link is enough to do it, with the scan's
		// login. The address goes into the map unopened.
		if RiskyLink(item.u) {
			mu.Lock()
			c.sm.Endpoints = append(c.sm.Endpoints, leftAlone(item.u, "link"))
			mu.Unlock()
			continue
		}

		if c.Config.RateLimit > 0 {
			time.Sleep(c.Config.RateLimit)
		}

		// Fetch concurrently
		wg.Add(1)
		sem <- struct{}{}
		go func(u string, depth int) {
			defer wg.Done()
			defer func() { <-sem }()
			process(u, depth)
		}(item.u, item.depth)
	}

	// Final wait to ensure all goroutines finish writing
	wg.Wait()

	return jsURLs
}

// fetchAndParse performs an HTTP GET on a URL and extracts all page data.
func (c *Crawler) fetchAndParse(rawURL string, depth int) *crawlResult {
	ctx, cancel := newTimeoutContext(c.Config.ReqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil
	}

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	// The URL the page was actually served from, after redirects: links on it
	// resolve against it, and the site root's redirect target joins the scope.
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
		if depth == 0 {
			c.adoptRedirectHost(resp.Request.URL.Hostname())
		}
	}

	// Collect headers (subset only)
	headers := map[string]string{}
	for _, h := range []string{"Server", "X-Powered-By", "X-Generator", "Content-Type",
		"X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options",
		"Access-Control-Allow-Origin", "Set-Cookie"} {
		if v := resp.Header.Get(h); v != "" {
			headers[h] = v
		}
	}

	contentType := resp.Header.Get("Content-Type")

	// Track 403/401/400 for forbidden paths (backward compat with existing plugins)
	page := Page{
		URL:          rawURL,
		StatusCode:   resp.StatusCode,
		ContentType:  contentType,
		Depth:        depth,
		Headers:      headers,
		DiscoveredAt: time.Now(),
	}

	// Only parse HTML bodies
	if !strings.Contains(strings.ToLower(contentType), "html") {
		return &crawlResult{page: page}
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return &crawlResult{page: page}
	}
	body := string(bodyBytes)

	// Fingerprint technologies
	page.Tech = FingerprintPage(resp, body)

	// Parse HTML
	result := c.parseHTML(body, finalURL, &page)
	result.page = page

	return result
}

// leftAlone is the endpoint of a link or button that the crawler does not
// open, because its text or address says that it deletes, pays or logs out.
func leftAlone(u, text string) Endpoint {
	ep := Endpoint{URL: u, Method: "GET", Params: []string{}, Source: "html_link", NotOpened: text}
	if p, err := url.Parse(u); err == nil {
		ep.Params = append(ep.Params, slices.Sorted(maps.Keys(p.Query()))...)
	}
	return ep
}

// elementText is what a visitor reads on an element, or hears about it.
func elementText(n *html.Node) string {
	var sb strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			sb.WriteString(n.Data + " ")
		}
		for c := n.FirstChild; c != nil && sb.Len() < 200; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	if text := strings.Join(strings.Fields(sb.String()), " "); text != "" {
		return text
	}
	for _, key := range []string{"aria-label", "title"} {
		for _, a := range n.Attr {
			if a.Key == key && strings.TrimSpace(a.Val) != "" {
				return strings.TrimSpace(a.Val)
			}
		}
	}
	return ""
}

// parseHTML walks the HTML DOM to extract links, forms, JS files, and inline JS paths.
func (c *Crawler) parseHTML(body, currentURL string, page *Page) *crawlResult {
	result := &crawlResult{}

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		// Fallback: extract inline JS paths via regex
		for _, path := range inlineJSPathRegex.FindAllStringSubmatch(body, -1) {
			if len(path) > 1 {
				if abs := c.resolveAgainst(currentURL, path[1]); abs != "" {
					result.links = append(result.links, abs)
				}
			}
		}
		// Try to grab title via regex
		if m := titleRegex.FindStringSubmatch(body); len(m) > 1 {
			page.Title = strings.TrimSpace(m[1])
		}
		return result
	}

	var currentForm *Form
	seenLinks := make(map[string]bool)

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "title":
				if n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
					page.Title = strings.TrimSpace(n.FirstChild.Data)
				}

			case "a":
				for _, attr := range n.Attr {
					if attr.Key == "href" && attr.Val != "" {
						if abs := c.resolveAgainst(currentURL, attr.Val); abs != "" && !seenLinks[abs] {
							seenLinks[abs] = true
							// A link to another host (a video, a payment page) is
							// neither crawled nor an endpoint: every injection
							// plugin fuzzes the endpoint list, so registering it
							// sent attack payloads to a site that is not the target.
							if !c.inScope(abs) {
								continue
							}
							if text := elementText(n); RiskyLinkText(text) {
								result.endpoints = append(result.endpoints, leftAlone(abs, text))
								continue
							}
							result.links = append(result.links, abs)
							page.Links = append(page.Links, abs)
							// Register as GET endpoint if it has query params
							if u, err := url.Parse(abs); err == nil && len(u.Query()) > 0 {
								var params []string
								for k := range u.Query() {
									params = append(params, k)
								}
								result.endpoints = append(result.endpoints, Endpoint{
									URL:    abs,
									Method: "GET",
									Params: params,
									Source: "html_link",
								})
							}
						}
					}
				}

			case "form":
				f := Form{
					PageURL: currentURL,
					Action:  currentURL,
					Method:  "GET",
				}
				for _, attr := range n.Attr {
					switch attr.Key {
					case "action":
						if attr.Val != "" {
							if abs := c.resolveAgainst(currentURL, attr.Val); abs != "" {
								f.Action = abs
							} else if !strings.HasPrefix(strings.TrimSpace(attr.Val), "#") {
								// "javascript:..." and the like: no URL to submit to.
								// A "#..." action submits to the current page, the default.
								f.Action = attr.Val
							}
						}
					case "method":
						f.Method = strings.ToUpper(attr.Val)
						if f.Method == "" {
							f.Method = "GET"
						}
					case "enctype":
						f.Enctype = strings.ToLower(strings.TrimSpace(attr.Val))
					}
				}
				// A form that submits to another host (payment provider,
				// SSO, newsletter service) is not part of the target. Its
				// inputs must not leak into the previous form either.
				if !c.inScope(f.Action) {
					currentForm = nil
					break
				}
				result.forms = append(result.forms, f)
				currentForm = &result.forms[len(result.forms)-1]

			case "input", "select", "textarea", "button":
				if currentForm != nil {
					fi := FormInput{}
					for _, attr := range n.Attr {
						switch attr.Key {
						case "name":
							fi.Name = attr.Val
						case "type":
							fi.Type = attr.Val
						case "required":
							fi.Required = true
						case "checked":
							fi.Checked = true
						case "disabled":
							fi.Disabled = true
						case "value":
							fi.Value = attr.Val
						}
					}
					switch n.Data {
					case "select":
						fi.Type = "select"
						fi.Value, fi.Selected = selectedOptions(n)
					case "textarea":
						fi.Type, fi.Value = "textarea", nodeText(n)
					case "button":
						if fi.Type == "" {
							fi.Type = "submit"
						}
					}
					if fi.Type = strings.ToLower(fi.Type); fi.Type == "" {
						fi.Type = "text"
					}
					if fi.Type == "submit" || fi.Type == "image" {
						b := FormSubmit{Name: fi.Name, Value: fi.Value, Label: fi.Value + " " + nodeText(n)}
						for _, attr := range n.Attr {
							switch attr.Key {
							case "formaction":
								b.Action = attr.Val
							case "title", "alt", "aria-label":
								b.Label += " " + attr.Val
							}
						}
						currentForm.Submits = append(currentForm.Submits, b)
					}
					if fi.Name != "" {
						currentForm.Inputs = append(currentForm.Inputs, fi)
					}
				}

			case "script":
				// Collect external JS file references
				src := ""
				for _, attr := range n.Attr {
					if attr.Key == "src" {
						src = attr.Val
					}
				}
				if src != "" {
					if abs := c.resolveAgainst(currentURL, src); abs != "" && c.sameHost(abs) {
						result.jsFileURLs = append(result.jsFileURLs, abs)
						page.JSFiles = append(page.JSFiles, abs)
					}
				} else if n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
					// Inline script: extract paths
					paths := ExtractPathsFromJS(n.FirstChild.Data)
					for _, p := range paths {
						if abs := c.resolveAgainst(currentURL, p); abs != "" && c.inScope(abs) && !seenLinks[abs] {
							seenLinks[abs] = true
							result.links = append(result.links, abs)
						}
					}
				}

			case "meta":
				// Check generator meta
				var name, content string
				for _, attr := range n.Attr {
					if attr.Key == "name" {
						name = strings.ToLower(attr.Val)
					}
					if attr.Key == "content" {
						content = attr.Val
					}
				}
				if name == "generator" && content != "" {
					page.Tech = append(page.Tech, "CMS: "+content)
				}

			// Non-standard link attributes used by some frameworks
			case "link":
				// Skip <link> stylesheets — not navigation targets
			}

			// Also check data-href, data-url on any element
			for _, attr := range n.Attr {
				if (attr.Key == "data-href" || attr.Key == "data-url") && attr.Val != "" {
					if abs := c.resolveAgainst(currentURL, attr.Val); abs != "" && c.inScope(abs) && !seenLinks[abs] {
						seenLinks[abs] = true
						if text := elementText(n); len(words(text)) <= 6 && RiskyText(text) {
							result.endpoints = append(result.endpoints, leftAlone(abs, text))
							continue
						}
						result.links = append(result.links, abs)
					}
				}
			}
		}

		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
		// Fields after </form> are not the form's. A form without any is left
		// open: the parser empties <table><form><tr>, and its fields follow.
		if n.Type == html.ElementNode && n.Data == "form" && currentForm != nil && len(currentForm.Inputs) > 0 {
			currentForm = nil
		}
	}

	walk(doc)

	// Register forms as endpoints
	for i := range result.forms {
		f := &result.forms[i]
		if f.Action != "" {
			var params []string
			for _, inp := range f.Inputs {
				if inp.Name != "" {
					params = append(params, inp.Name)
				}
			}
			result.endpoints = append(result.endpoints, Endpoint{
				URL:    f.Action,
				Method: f.Method,
				Params: params,
				Source: "html_form",
			})
		}
	}

	return result
}

// nodeText returns the text inside n.
func nodeText(n *html.Node) string {
	var sb strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode {
			sb.WriteString(c.Data)
		} else {
			sb.WriteString(nodeText(c))
		}
	}
	return sb.String()
}

// selectedOptions returns what a <select> submits when left alone, and the
// value to fill in: the selected one, or the first that is not empty, since
// "-- please choose --" is what a form rejects.
func selectedOptions(sel *html.Node) (value string, selected []string) {
	first, top, options := "", "", 0
	multiple := slices.ContainsFunc(sel.Attr, func(a html.Attribute) bool { return a.Key == "multiple" })
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "option" {
			val, hasValue, isSelected := "", false, false
			for _, a := range n.Attr {
				switch a.Key {
				case "value":
					val, hasValue = a.Val, true
				case "selected":
					isSelected = true
				}
			}
			if !hasValue {
				val = strings.TrimSpace(nodeText(n))
			}
			if options++; options == 1 {
				top = val
			}
			if first == "" {
				first = val
			}
			if isSelected {
				if !multiple { // the last one counts
					selected = nil
				}
				selected = append(selected, val)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(sel)
	if len(selected) == 0 && !multiple && options > 0 {
		selected = []string{top}
	}
	for _, s := range selected {
		if s != "" {
			return s, selected
		}
	}
	return first, selected
}

// resolveURL resolves a potentially relative URL against the base URL.
func (c *Crawler) resolveURL(href string) string {
	href = strings.TrimSpace(href)
	if href == "" ||
		strings.HasPrefix(href, "javascript") ||
		strings.HasPrefix(href, "mailto:") ||
		strings.HasPrefix(href, "tel:") ||
		strings.HasPrefix(href, "#") ||
		strings.HasPrefix(href, "data:") {
		return ""
	}

	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return c.BaseURL.ResolveReference(u).String()
}

// RelatedHost reports whether host is the same site as base for crawl scope:
// the www/non-www twin or a subdomain (puma.com → tr.puma.com). A redirect to
// any other host (SSO, parking, CDN) is not.
func RelatedHost(base, host string) bool {
	base, host = strings.ToLower(base), strings.ToLower(host)
	if host == "" || base == "" {
		return false
	}
	root := strings.TrimPrefix(base, "www.")
	return host == base || strings.TrimPrefix(host, "www.") == root || strings.HasSuffix(host, "."+root)
}

// resolveAgainst resolves href relative to the page it was found on (the
// page's final URL), not the crawl's base URL: `item.html` on /products/ is
// /products/item.html, and links on a page the root redirected to belong to
// that host.
func (c *Crawler) resolveAgainst(pageURL, href string) string {
	abs := c.resolveURL(href)
	if abs == "" {
		return ""
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return abs
	}
	u, err := url.Parse(strings.TrimSpace(href))
	if err != nil {
		return abs
	}
	return base.ResolveReference(u).String()
}

// inScope returns true if the absolute URL belongs to the target host, or to a
// host the site root redirected to (adoptRedirectHost).
func (c *Crawler) inScope(absURL string) bool {
	u, err := url.Parse(absURL)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), c.BaseURL.Hostname()) {
		return true
	}
	c.scopeMu.RLock()
	defer c.scopeMu.RUnlock()
	return c.extraHosts[strings.ToLower(u.Hostname())]
}

// sameHost is an alias for inScope for clarity in JS file filtering.
func (c *Crawler) sameHost(absURL string) bool {
	return c.inScope(absURL)
}

// formatURL ensures a URL has a scheme prefix.
func formatURL(rawURL string) string {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return fmt.Sprintf("http://%s", rawURL)
	}
	return rawURL
}
