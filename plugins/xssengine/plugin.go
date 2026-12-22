package xssengine

import (
	"DORM/models"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ============================================================
//  XSS ENGINE — v5.0 "Phantom Injector"
//  Reflected · DOM · Context-Aware · WAF-Adaptive
// ============================================================

type XSSPlugin struct{}

func (p *XSSPlugin) Name() string { return "XSS (Next-Gen - Reflected & DOM)" }

func (p *XSSPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}

	client := rc.Client()
	baseURL := models.GetURL(target, "")

	canary := fmt.Sprintf("dormxss%d", time.Now().UnixNano()%99999)

	// Load WAF info from SharedData (set by WAF Engine)
	wafType := models.GetSharedString(fmt.Sprintf("waf_type_%s", target.IP))

	// ================================================================
	// PHASE 1: CHARACTER REFLECTION PROBE
	// ================================================================
	charProbe := fmt.Sprintf(`xss-probe-%s"'<>/&`, canary)

	endpoints := []string{
		"/", "/search", "/search.php", "/results.aspx", "/index.php",
		"/Search.aspx", "/find", "/lookup", "/query", "/filter",
	}
	params := []string{
		"q", "s", "search", "keyword", "query", "lang", "id", "msg",
		"term", "text", "name", "input", "value", "data", "url", "redirect",
		"callback", "next", "return", "page", "file", "path",
	}
	endpoints = models.LiveEndpoints(rc, client, target, endpoints)

	// inert marks the path/parameter pairs whose probe came back normally
	// (no error, no block) without the canary: the page does not echo that
	// parameter, so no payload sent in it can come back either. Phases 2
	// and 2b skip them; every payload carries the canary.
	type pair struct{ ep, param string }
	inert := map[pair]bool{}
	var inertMu sync.Mutex

	var probes []pair
	for _, ep := range endpoints {
		for _, param := range params {
			probes = append(probes, pair{ep, param})
		}
	}
	if v := rc.First(len(probes), func(i int) *models.Vulnerability {
		ep, param := probes[i].ep, probes[i].param
		probeURL := fmt.Sprintf("%s%s?%s=%s", baseURL, ep, param, url.QueryEscape(charProbe))
		resp, err := client.Get(probeURL)
		if err != nil {
			return nil
		}
		probeBody := models.ReadBody(resp, 32768)
		if resp.StatusCode < 400 && !strings.Contains(probeBody, canary) {
			// The probe's < > " ' can get a WAF's block page, and some
			// answer 200: the parameter is inert only if the bare
			// canary is not echoed either.
			plain, err := client.Get(fmt.Sprintf("%s%s?%s=%s", baseURL, ep, param, canary))
			if err == nil {
				plainBody := models.ReadBody(plain, 32768)
				if plain.StatusCode < 400 && !strings.Contains(plainBody, canary) {
					inertMu.Lock()
					inert[probes[i]] = true
					inertMu.Unlock()
				}
			}
			return nil
		}

		// The probe's own " ' < > must come back right after the
		// canary, unencoded: any HTML page has a " and a < somewhere.
		if !reflectedUnencoded(resp, probeBody, canary+`"'<>`) {
			return nil
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        "Reflected XSS (Character Probe — Unfiltered)",
			Severity:    "HIGH",
			CVSS:        8.0,
			Description: fmt.Sprintf("Dangerous characters (< > \" ' /) are reflected unencoded in response body.\nThis confirms a strong XSS vulnerability without encoding protection.\nURL: %s?%s=%s\nParam: %s", baseURL+ep, param, charProbe, param),
			Solution:    "Apply context-aware output encoding. Use HTML entity encoding for HTML contexts, JS encoding for script contexts. Adopt a Content Security Policy (CSP).",
			Reference:   "https://owasp.org/www-community/attacks/xss/",
		}
	}); v != nil {
		return v
	}

	// ================================================================
	// PHASE 2: REFLECTED XSS — WAF-Adaptive Payload Arsenal
	// ================================================================
	payloads := GetPayloads(canary, wafType) // also the spider phase's payloads
	type job struct{ url, param, payload string }
	var jobs []job
	for _, ep := range endpoints {
		for _, param := range params {
			if inert[pair{ep, param}] {
				continue
			}
			for _, payload := range payloads {
				jobs = append(jobs, job{fmt.Sprintf("%s%s?%s=%s", baseURL, ep, param, url.QueryEscape(payload)), param, payload})
			}
		}
	}
	if v := rc.First(len(jobs), func(i int) *models.Vulnerability {
		targetURL, param, payload := jobs[i].url, jobs[i].param, jobs[i].payload
		resp, err := client.Get(targetURL)
		if err != nil {
			return nil
		}
		body := models.ReadBody(resp, 32768)
		if !reflectedUnencoded(resp, body, payload) {
			return nil
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        "Reflected XSS (Verified — Payload Executed)",
			Severity:    "HIGH",
			CVSS:        7.5,
			Description: fmt.Sprintf("XSS payload reflected and unencoded in response body.\nURL: %s\nParameter: %s\nPayload: %s", targetURL, param, payload),
			Solution:    "Implement context-aware output encoding. Deploy strict Content-Security-Policy headers.",
			Reference:   "https://owasp.org/www-community/attacks/xss/",
		}
	}); v != nil {
		return v
	}

	// ================================================================
	// PHASE 2b: ENCODING-BYPASS VARIANTS (double URL, unicode, HTML
	// entity, mixed, null-byte encodings of a small core payload set —
	// catches filters that block raw payloads but decode/normalize
	// encoded input before rendering it back unescaped)
	// ================================================================
	encodedPayloads := GenerateEncodedPayloads(canary, rc.ScanPolicy())
	bases := EncodingBasePayloads(canary)

	type encJob struct{ url, param, payload string }
	var encJobs []encJob
	for _, ep := range endpoints {
		for _, param := range params {
			if inert[pair{ep, param}] {
				continue
			}
			for _, payload := range encodedPayloads {
				encJobs = append(encJobs, encJob{fmt.Sprintf("%s%s?%s=%s", baseURL, ep, param, url.QueryEscape(payload)), param, payload})
			}
		}
	}
	if v := rc.First(len(encJobs), func(i int) *models.Vulnerability {
		targetURL, param, payload := encJobs[i].url, encJobs[i].param, encJobs[i].payload
		resp, err := client.Get(targetURL)
		if err != nil {
			return nil
		}
		body := models.ReadBody(resp, 32768)
		if !reflectedAnyUnencoded(resp, body, bases) {
			return nil
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        "Reflected XSS (Encoding-Bypass Variant)",
			Severity:    "HIGH",
			CVSS:        7.5,
			Description: fmt.Sprintf("An encoding-transformed XSS payload (double URL / unicode / HTML entity / null-byte) reflected and executed unencoded in the response body.\nURL: %s\nParameter: %s\nPayload: %s", targetURL, param, payload),
			Solution:    "Normalize and validate all input encodings before output. Apply context-aware output encoding after full decoding, not before. Deploy strict Content-Security-Policy headers.",
			Reference:   "https://owasp.org/www-community/attacks/xss/",
		}
	}); v != nil {
		return v
	}

	// ================================================================
	// PHASE 3: SPIDER ENDPOINT INTEGRATION — GET & POST
	// ================================================================
	key := "endpoints_" + target.IP
	if existing, ok := models.SharedData.Load(key); ok {
		type job struct {
			ep             models.Endpoint
			param, payload string
		}
		var jobs []job
		for _, ep := range existing.([]models.Endpoint) {
			if len(ep.Params) == 0 {
				continue
			}
			for _, param := range ep.Params {
				for _, payload := range payloads[:min(len(payloads), 20)] { // limit to first 20 payloads for spider
					jobs = append(jobs, job{ep, param, payload})
				}
			}
		}
		if v := rc.First(len(jobs), func(i int) *models.Vulnerability {
			ep, param, payload := jobs[i].ep, jobs[i].param, jobs[i].payload
			var resp *http.Response
			var err error
			switch ep.Method {
			case "GET":
				u, e := url.Parse(ep.URL)
				if e != nil {
					return nil
				}
				q := u.Query()
				q.Set(param, payload)
				u.RawQuery = q.Encode()
				resp, err = client.Get(u.String())
			case "POST":
				formData := url.Values{}
				formData.Set(param, payload)
				resp, err = client.PostForm(ep.URL, formData)
			}
			if err != nil || resp == nil {
				return nil
			}
			body := models.ReadBody(resp, 32768)
			if !reflectedUnencoded(resp, body, payload) {
				return nil
			}
			return &models.Vulnerability{
				Target:      target,
				Name:        fmt.Sprintf("Reflected XSS (Spider-Discovered — %s)", ep.Method),
				Severity:    "HIGH",
				CVSS:        7.5,
				Description: fmt.Sprintf("XSS payload reflected on a %s parameter discovered by Spider.\nURL: %s\nParameter: %s\nPayload: %s", ep.Method, ep.URL, param, payload),
				Solution:    "Apply context-aware output encoding. Sanitize all user-controlled inputs server-side.",
				Reference:   "https://owasp.org/www-community/attacks/xss/",
			}
		}); v != nil {
			return v
		}
	}

	// ================================================================
	// PHASE 4: DOM XSS — Static JavaScript Bundle Analysis
	// ================================================================
	domResult := ScanDOMXSS(client, baseURL, target)
	if domResult != nil {
		return domResult
	}

	// ================================================================
	// PHASE 5: CONTEXT-AWARE INJECTION
	// ================================================================
	contextResult := RunContextAwareInjection(rc, client, baseURL, target, canary, endpoints, params,
		func(ep, param string) bool { return inert[pair{ep, param}] })
	if contextResult != nil {
		return contextResult
	}

	return nil
}

// reflectedUnencoded reports whether body shows payload back exactly as
// sent — every <, >, " and ' in it unencoded — in a response a browser
// renders as HTML. Finding only the canary somewhere in the page plus a
// "<script" or "<body" anywhere else on it (every HTML page has one)
// flagged any site that echoes a parameter, even HTML-encoded, as
// reflected XSS.
func reflectedUnencoded(resp *http.Response, body, payload string) bool {
	if payload == "" || !strings.Contains(body, payload) {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}

// reflectedAnyUnencoded is reflectedUnencoded for any of payloads.
func reflectedAnyUnencoded(resp *http.Response, body string, payloads []string) bool {
	for _, p := range payloads {
		if reflectedUnencoded(resp, body, p) {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
