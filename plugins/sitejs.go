package plugins

import (
	"DORM/models"
	"DORM/sitemapper"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// The start page and the scripts of a site, for checks that read what the
// app is configured with: its backend's address, its public key, the sockets
// it opens.

type siteSource struct {
	URL  string
	Body string
}

const (
	maxSiteScripts   = 40
	maxSiteScript    = 3 << 20
	maxSiteScriptSum = 20 << 20
)

// siteJSCache keeps the current scan's sources: several plugins read them,
// on each web port.
var siteJSCache struct {
	sync.Mutex
	scan string
	m    map[string][]siteSource
}

// chunkRe finds the other files a bundle loads: "./Settings-a1b2.js" next to
// it, "assets/Settings-a1b2.js" from the site's root.
var chunkRe = regexp.MustCompile("[\"'`]((?:\\.{0,2}/)?[\\w@~$./-]{1,120}\\.m?js)[\"'`]")

var scriptOrPreloadRe = regexp.MustCompile(`(?i)<(?:script|link)[^>]+(?:src|href)=["']?([^"'\s>]+\.m?js[^"'\s>]*)`)

// siteSources returns the start page and the site's own scripts, following
// the files a bundle names by itself.
func siteSources(rc *models.RunContext, target models.ScanTarget) []siteSource {
	sm := sitemapper.GetSiteMap(target.IP)
	scan := ""
	if sm != nil {
		scan = sm.ScanID
	}
	home := getURL(target, "/")
	if scan != "" {
		siteJSCache.Lock()
		if siteJSCache.scan != scan {
			siteJSCache.scan, siteJSCache.m = scan, map[string][]siteSource{}
		}
		cached, ok := siteJSCache.m[home]
		siteJSCache.Unlock()
		if ok {
			return cached
		}
	}

	resp, err := rc.Client().Get(home)
	if err != nil {
		return nil
	}
	base := resp.Request.URL
	page := readBody(resp, maxSiteScript)
	out := []siteSource{{base.String(), page}}

	var queue []string
	seen := map[string]bool{}
	add := func(from *url.URL, ref string) {
		u, err := from.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !sitemapper.RelatedHost(target.IP, u.Hostname()) {
			return
		}
		u.Fragment = ""
		if s := u.String(); !seen[s] {
			seen[s] = true
			queue = append(queue, s)
		}
	}
	for _, m := range scriptOrPreloadRe.FindAllStringSubmatch(page, -1) {
		add(base, m[1])
	}
	if sm != nil {
		for _, jf := range sm.JSFiles {
			add(base, jf.URL)
		}
	}

	total := len(page)
	for len(queue) > 0 && len(out) <= maxSiteScripts && total < maxSiteScriptSum && !rc.Done() {
		batch := queue[:min(len(queue), maxSiteScripts+1-len(out))]
		queue = queue[len(batch):]
		bodies := make([]string, len(batch))
		rc.First(len(batch), func(i int) *models.Vulnerability {
			resp, err := rc.Client().Get(batch[i])
			if err != nil {
				return nil
			}
			ok := resp.StatusCode == 200
			body := readBody(resp, maxSiteScript)
			// A site that answers every path sends its page for a missing file.
			if ok && !strings.HasPrefix(strings.TrimSpace(body), "<") {
				bodies[i] = body
			}
			return nil
		})
		for i, body := range bodies {
			if body == "" {
				continue
			}
			total += len(body)
			out = append(out, siteSource{batch[i], body})
			from, err := url.Parse(batch[i])
			if err != nil {
				continue
			}
			for _, m := range chunkRe.FindAllStringSubmatch(body, 200) {
				if strings.HasPrefix(m[1], ".") || strings.HasPrefix(m[1], "/") {
					add(from, m[1])
				} else {
					add(base, "/"+m[1])
				}
			}
		}
	}

	if scan != "" && !rc.Done() {
		siteJSCache.Lock()
		if siteJSCache.scan == scan {
			siteJSCache.m[home] = out
		}
		siteJSCache.Unlock()
	}
	return out
}

// onTarget reports whether u is an address of the target site.
func onTarget(target models.ScanTarget, u string) bool {
	p, err := url.Parse(u)
	return err == nil && sitemapper.RelatedHost(target.IP, p.Hostname())
}
