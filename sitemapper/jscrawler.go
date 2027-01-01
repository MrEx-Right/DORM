package sitemapper

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"DORM/models"
)

// jsEndpointPatterns is an ordered list of regex patterns to extract API paths from JS source.
// Ordered from most specific (framework-aware) to least specific (generic path string).
var jsEndpointPatterns = []*regexp.Regexp{
	// fetch('/api/...') and axios.get('/api/...')
	regexp.MustCompile(`(?i)(?:fetch|axios\.(?:get|post|put|delete|patch|head))\s*\(\s*['"]([/][^'"?#\s]{2,})['"]`),
	// Express/Koa router: router.get('/path', ...) or app.post('/path', ...)
	regexp.MustCompile(`(?i)(?:router|app)\s*\.\s*(?:get|post|put|delete|patch|use|all)\s*\(\s*['"]([/][^'"?#\s]{2,})['"]`),
	// React Router / Angular: path: '/dashboard'
	regexp.MustCompile(`(?i)(?:path|route)\s*:\s*['"]([/][^'"?#\s]{2,})['"]`),
	// url: '/api/endpoint' or baseURL: '/api'
	regexp.MustCompile(`(?i)(?:url|baseURL|endpoint)\s*(?::|=)\s*['"]([/][^'"?#\s]{2,})['"]`),
	// Generic quoted path strings (minimum 3 chars, starts with /)
	regexp.MustCompile(`['"]([/][a-zA-Z0-9_\-/]{3,}(?:\.[a-zA-Z]{2,4})?)['"]`),
}

// pathBlacklist filters out common non-API paths that generate too much noise.
var pathBlacklist = map[string]bool{
	"/css/":      true,
	"/js/":       true,
	"/images/":   true,
	"/fonts/":    true,
	"/static/":   true,
	"/assets/":   true,
	"/favicon/":  true,
	"/icon/":     true,
}

// isBlacklisted checks if a path should be excluded from extraction.
func isBlacklisted(path string) bool {
	// "//host/x" is another site, not a path. Both used to stand in the prefix
	// list as "/" and "//", and since every path starts with a slash, none was
	// ever found.
	if len(path) < 3 || strings.HasPrefix(path, "//") {
		return true
	}
	// Skip static asset extensions
	lower := strings.ToLower(path)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
		".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3",
		".pdf", ".zip", ".css", ".map"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for prefix := range pathBlacklist {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// ExtractPathsFromJS parses raw JavaScript content and extracts API endpoint paths.
// It uses multiple layered regex patterns, deduplicating results.
func ExtractPathsFromJS(jsContent string) []string {
	seen := make(map[string]bool)
	var paths []string

	for _, pattern := range jsEndpointPatterns {
		matches := pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}
			path := match[1]
			if !seen[path] && !isBlacklisted(path) {
				seen[path] = true
				paths = append(paths, path)
			}
		}
	}

	return paths
}

// FetchAndAnalyzeJS fetches a JavaScript file and extracts endpoint paths from its content.
// Returns a JSFile with the URL and all extracted paths.
func FetchAndAnalyzeJS(client *http.Client, jsURL string, baseURL *url.URL) JSFile {
	jsFile := JSFile{URL: jsURL, Paths: []string{}}

	ctx, cancel := newTimeoutContext(10 * time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
	if err != nil {
		return jsFile
	}

	resp, err := client.Do(req)
	if err != nil {
		return jsFile
	}
	defer func() { _ = resp.Body.Close() }()

	// Limit JS file size to 2MB to avoid memory issues
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return jsFile
	}

	jsFile.Paths = ExtractPathsFromJS(string(body))
	return jsFile
}

// jsPath is a path a script names, on the site the script belongs to.
type jsPath struct{ origin, path string }

func jsOrigin(jsURL string, base *url.URL) string {
	if u, err := url.Parse(jsURL); err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return base.Scheme + "://" + base.Host
}

// maxJSPaths is how many paths from scripts are looked at.
const maxJSPaths = 150

// liveJSPaths returns the paths that lead somewhere, as endpoints. A bundle is
// full of quoted texts with a slash in front, and every check tries every
// endpoint, so each path is asked for once: one that is not there, or that gets
// the page the site gives for any address, is left out. One that may delete
// something is taken over unopened.
func liveJSPaths(ctx context.Context, client *http.Client, paths []jsPath, workers int) []Endpoint {
	paths = paths[:min(len(paths), maxJSPaths)]
	anything := map[string]models.Baseline{}
	for _, p := range paths {
		if _, known := anything[p.origin]; !known {
			anything[p.origin] = models.ProbeSibling(client, p.origin+"/x", http.MethodGet, "", "")
		}
	}
	found := make([]*Endpoint, len(paths))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(workers, 1))
	for i, p := range paths {
		ep := &Endpoint{URL: p.origin + p.path, Method: "GET", Params: []string{}, Source: "js_extract"}
		if RiskyLink(ep.URL) {
			ep.NotOpened = "script"
			found[i] = ep
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.URL, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			size := len(models.ReadBody(resp, 65536))
			if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone || anything[p.origin].SameAs(resp.StatusCode, size) {
				return
			}
			found[i] = ep
		}()
	}
	wg.Wait()
	var out []Endpoint
	for _, ep := range found {
		if ep != nil {
			out = append(out, *ep)
		}
	}
	return out
}
