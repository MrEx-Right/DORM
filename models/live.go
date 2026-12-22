package models

import (
	"net/http"
	"regexp"
	"strings"
)

// volatileRe matches what changes between two loads of one page (CSRF
// tokens, ids, timestamps); masked before two pages are compared.
var volatileRe = regexp.MustCompile(`[0-9a-fA-F-]{8,}|[0-9]+`)

// LiveEndpoints returns the guessed endpoints in eps that the target really
// serves, in their order. The injection engines guess a fixed list of paths
// (/index.php, /search.php, /Default.aspx...) and send every payload to every
// parameter of each, thousands of requests per path. Against a path the
// server does not have, all of them land on its 404 page, or on a site that
// answers every path with its home page, on the same page again and again:
// such a target spent the whole time limit on the first guessed paths, and
// the later phases (and the spider's real endpoints) were never reached.
//
// A path is dropped when it answers 404/410, or when it shows the same page
// as a path that cannot exist (the catch-all or soft-404 page, compared by
// content, not size: a real page with the site's layout has about the same
// size), or the home page itself: "/" is tested anyway, and it is always
// kept. So is a path whose check got no answer.
func LiveEndpoints(rc *RunContext, client *http.Client, target ScanTarget, eps []string) []string {
	if len(eps) == 0 {
		return eps
	}
	type page struct {
		status int
		body   string
		path   string // the path the answer came from, after redirects
		ok     bool
	}
	fetch := func(path string) page {
		resp, err := client.Get(GetURL(target, path))
		if err != nil {
			return page{}
		}
		return page{status: resp.StatusCode, path: resp.Request.URL.Path, body: ReadBody(resp, 65536), ok: true}
	}
	seg := func(path string) string { return path[strings.LastIndex(path, "/")+1:] }
	// same reports whether a and b are one page, apart from the volatile
	// parts and the requested path a soft-404 page names.
	same := func(a, b page, segs ...string) bool {
		x, y := a.body, b.body
		for _, s := range segs {
			if s != "" {
				x, y = strings.ReplaceAll(x, s, ""), strings.ReplaceAll(y, s, "")
			}
		}
		return a.status == b.status && volatileRe.ReplaceAllString(x, "#") == volatileRe.ReplaceAllString(y, "#")
	}

	nxPath := "/dorm-nx-" + RandomToken()
	nx := fetch(nxPath)
	home := fetch("/")
	// Only a home page served at "/" itself: when "/" redirects to
	// /login.php, the parameters sent to "/" never reach that page.
	homeServed := home.ok && home.status == http.StatusOK && (home.path == "/" || home.path == "")

	keep := make([]bool, len(eps))
	rc.First(len(eps), func(i int) *Vulnerability {
		ep := eps[i]
		if ep == "/" || ep == "" {
			keep[i] = true
			return nil
		}
		p := fetch(ep)
		switch {
		case !p.ok:
			keep[i] = true
		case p.status == http.StatusNotFound || p.status == http.StatusGone:
		case nx.ok && same(p, nx, seg(ep), seg(nxPath)):
		case homeServed && same(p, home, seg(ep)):
		default:
			keep[i] = true
		}
		return nil
	})
	if rc.Done() {
		return eps
	}
	out := make([]string, 0, len(eps))
	for i, ep := range eps {
		if keep[i] {
			out = append(out, ep)
		}
	}
	return out
}
