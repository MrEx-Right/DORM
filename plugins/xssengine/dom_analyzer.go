package xssengine

import (
	"DORM/models"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// ============================================================
//  DOM XSS ANALYZER — Static JavaScript Bundle Analysis
//  A source counts only inside the expression a sink receives
// ============================================================
//
// Built bundles put a whole application on one or two lines, so "a source
// and a sink on the same line" (or within five lines) is true of almost every
// modern site: a React bundle that reads a token from localStorage and ships
// react-helmet (which uses dangerouslySetInnerHTML for <script> tags) matched.
// The analyzer therefore reads the expression each sink receives — up to the
// end of that argument or statement — and reports only when an
// attacker-controlled source is part of that expression, directly or through
// a variable assigned from it shortly before.

var (
	// Sources an attacker sets directly: the page URL, the referrer and the
	// window name. Storage, cookies and postMessage data are left out: what
	// reaches them is decided by the site's own code, which a regex cannot see.
	domXSSSourcePattern = regexp.MustCompile(
		`\b(?:(?:window|document|self|top)\.)?location\.(?:hash|search|href)\b|` +
			`\bdocument\.(?:URL|documentURI|baseURI|referrer)\b|\bwindow\.name\b`)

	// A source used only as a condition or measured is not data in the sink.
	domSourceUsedAsTest = regexp.MustCompile(
		`^\)*\s*(?:===?|!==?)|^\)*\.length\b|^\)*\.(?:includes|startsWith|endsWith|indexOf|lastIndexOf)\s*\(`)
	domSourceComparedBefore = regexp.MustCompile(`(?:===?|!==?|typeof|\.test\s*\()\s*$`)

	// Browsers percent-encode < > " and space in the URL they hand to script,
	// so URL data becomes markup only once it is decoded. window.name is not
	// encoded.
	domURLDecoder = regexp.MustCompile(
		`\b(?:decodeURIComponent|decodeURI|unescape)\s*\(|\bURLSearchParams\b|\.searchParams\b`)

	// An expression passed through one of these is not raw input any more.
	domSanitizer = regexp.MustCompile(
		`\b(?:DOMPurify|sanitize\w*|escape\w*|encodeURIComponent|encodeURI|htmlEncode\w*|encodeHTML\w*|createTextNode)\b`)

	// A function handed to setTimeout/setInterval is code, not a string.
	domFunctionArg = regexp.MustCompile(`^\s*(?:function\b|async\b|\(?[\w$,\s]*\)?\s*=>)`)

	// JS file detection pattern
	jsFilePattern = regexp.MustCompile(`(?i)href=["']([^"']+\.js[^"']*?)["']|src=["']([^"']+\.js[^"']*?)["']`)

	// name = <expr>, with or without var/let/const; a property (a.b =) is not
	// a local variable.
	domAssignPattern = regexp.MustCompile(`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*=[^=>]`)
)

const (
	sinkHTML = iota // the expression is parsed as markup
	sinkJS          // the expression is run as code
)

type domSink struct {
	name string
	re   *regexp.Regexp // matches up to the first character of the expression
	kind int
}

var domSinks = []domSink{
	{"innerHTML/outerHTML", regexp.MustCompile(`\.(?:inner|outer)HTML\s*\+?=\s*`), sinkHTML},
	{"document.write", regexp.MustCompile(`\bdocument\.write(?:ln)?\s*\(`), sinkHTML},
	{"insertAdjacentHTML", regexp.MustCompile("\\.insertAdjacentHTML\\s*\\(\\s*(?:\"[^\"]*\"|'[^']*'|`[^`]*`|[\\w$.]+)\\s*,\\s*"), sinkHTML},
	{"dangerouslySetInnerHTML", regexp.MustCompile(`\b__html\s*:\s*`), sinkHTML},
	{"jQuery .html()", regexp.MustCompile(`\.html\s*\(`), sinkHTML},
	{"eval", regexp.MustCompile(`(?:^|[^\w$.])eval\s*\(`), sinkJS},
	{"new Function", regexp.MustCompile(`\bnew\s+Function\s*\(`), sinkJS},
	{"setTimeout/setInterval (string)", regexp.MustCompile(`\bset(?:Timeout|Interval)\s*\(`), sinkJS},
	{"inline event handler", regexp.MustCompile("\\.setAttribute\\s*\\(\\s*[\"'`]on\\w+[\"'`]\\s*,\\s*"), sinkJS},
}

// ScanDOMXSS fetches the target page, discovers JS files, and statically
// analyses them for unsafe source-to-sink data flows.
func ScanDOMXSS(client *http.Client, baseURL string, target models.ScanTarget) *models.Vulnerability {
	// Step 1: Fetch root page to discover linked JS files
	resp, err := client.Get(baseURL + "/")
	if err != nil {
		return nil
	}
	rootHTML := models.ReadBody(resp, 102400) // 100KB

	// Collect JS file URLs from the page
	jsURLs := extractJSURLs(rootHTML, baseURL)
	if len(jsURLs) == 0 {
		return nil
	}

	// Limit to first 15 JS files
	if len(jsURLs) > 15 {
		jsURLs = jsURLs[:15]
	}

	for _, jsURL := range jsURLs {
		resp2, err2 := client.Get(jsURL)
		if err2 != nil {
			continue
		}
		jsSource := models.ReadBody(resp2, 524288) // 512KB

		finding := analyzeJSForDOMXSS(jsSource, jsURL, target)
		if finding != nil {
			return finding
		}
	}

	return nil
}

// analyzeJSForDOMXSS reports the first sink whose expression carries an
// attacker-controlled source, directly or through a variable.
func analyzeJSForDOMXSS(source, jsURL string, target models.ScanTarget) *models.Vulnerability {
	type tainted struct {
		name       string
		end        int  // offset just past the assigned expression
		decoded    bool // the assignment already decoded URL data
		rawWinName bool
		srcText    string
	}

	// Phase 1: a source inside the sink's own expression.
	for _, s := range domSinks {
		for _, loc := range s.re.FindAllStringIndex(source, -1) {
			expr := captureJSExpr(source, loc[1])
			src, ok := domTaintedExpr(expr, s.kind)
			if !ok {
				continue
			}
			return buildDOMXSSVuln(target, jsURL, src, s.name, lineOf(source, loc[0]), around(source, loc[0], loc[1]+len(expr)))
		}
	}

	// Phase 2: name = <source expr>; ... sink(<expr using name>) within the
	// next 600 characters, with no reassignment of name in between.
	var vars []tainted
	for _, m := range domAssignPattern.FindAllStringSubmatchIndex(source, -1) {
		name := source[m[2]:m[3]]
		if isJSKeyword(name) {
			continue
		}
		exprStart := m[1] - 1 // the pattern consumed one character past '='
		expr := captureJSExpr(source, exprStart)
		src, ok := firstUsableSource(expr)
		if !ok || domSanitizer.MatchString(expr) {
			continue
		}
		vars = append(vars, tainted{
			name: name, end: exprStart + len(expr),
			decoded:    domURLDecoder.MatchString(expr),
			rawWinName: strings.Contains(src, "window.name"),
			srcText:    src,
		})
	}
	for _, v := range vars {
		windowEnd := v.end + 600
		if windowEnd > len(source) {
			windowEnd = len(source)
		}
		region := source[v.end:windowEnd]
		use := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(v.name) + `(?:[^\w$]|$)`)
		reassign := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(v.name) + `\s*=[^=>]`)
		for _, s := range domSinks {
			for _, loc := range s.re.FindAllStringIndex(region, -1) {
				if reassign.MatchString(region[:loc[0]]) {
					continue
				}
				expr := captureJSExpr(region, loc[1])
				if !use.MatchString(expr) || domSanitizer.MatchString(expr) {
					continue
				}
				if s.kind == sinkJS && domFunctionArg.MatchString(expr) {
					continue
				}
				if s.kind == sinkHTML && !v.rawWinName && !v.decoded && !domURLDecoder.MatchString(expr) {
					continue
				}
				at := v.end + loc[0]
				snippet := fmt.Sprintf("Source: %s = %s\n... flows to ...\nSink: %s",
					v.name, clip(strings.TrimSpace(source[v.end-minInt(v.end, 160):v.end]), 160),
					clip(region[loc[0]:loc[1]+len(expr)], 200))
				return &models.Vulnerability{
					Target:   target,
					Name:     "DOM XSS — Multi-Hop Taint Flow (Static Analysis)",
					Severity: "HIGH",
					CVSS:     7.5,
					Description: fmt.Sprintf(
						"Static analysis found attacker-controlled data assigned to variable '%s' and passed to a dangerous sink shortly after.\n\n"+
							"📄 File: %s\n"+
							"📍 Line: ~%d\n"+
							"🔴 Source: %s\n"+
							"🔴 Tainted Variable: %s\n"+
							"🎯 Sink: %s\n\n"+
							"Data Flow:\n%s\n\n"+
							"This is a static finding: confirm it in a browser before treating it as exploitable.",
						v.name, jsURL, lineOf(source, at), v.srcText, v.name, s.name, snippet,
					),
					Solution:  "Never pass user-controlled input through variables to DOM manipulation functions. Use textContent instead of innerHTML.",
					Reference: "https://owasp.org/www-community/attacks/DOM_Based_XSS",
				}
			}
		}
	}

	return nil
}

// domTaintedExpr reports whether expr, the expression a sink receives, carries
// an attacker-controlled source in a form that sink can run.
func domTaintedExpr(expr string, kind int) (string, bool) {
	src, ok := firstUsableSource(expr)
	if !ok || domSanitizer.MatchString(expr) {
		return "", false
	}
	if kind == sinkJS && domFunctionArg.MatchString(expr) {
		return "", false
	}
	if kind == sinkHTML && !strings.Contains(src, "window.name") && !domURLDecoder.MatchString(expr) {
		return "", false
	}
	return src, true
}

// firstUsableSource returns the first source in expr that is used as data,
// not only compared or measured.
func firstUsableSource(expr string) (string, bool) {
	for _, loc := range domXSSSourcePattern.FindAllStringIndex(expr, -1) {
		if domSourceUsedAsTest.MatchString(expr[loc[1]:]) || domSourceComparedBefore.MatchString(expr[:loc[0]]) {
			continue
		}
		return expr[loc[0]:loc[1]], true
	}
	return "", false
}

// captureJSExpr returns the expression starting at start: up to the ';', ',' or end
// of line at its own level, or the ')' ']' '}' that closes its enclosing
// bracket — the end of a call argument, an assignment or a comma-separated
// statement in minified code. Brackets and string literals are skipped as
// units. At most 400 characters.
func captureJSExpr(s string, start int) string {
	depth := 0
	var quote byte
	end := start
	for i := start; i < len(s) && i-start < 400; i++ {
		c := s[i]
		end = i + 1
		if quote != 0 {
			if c == '\\' {
				i++
				end = i + 1
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return s[start:i]
			}
			depth--
		case ';', '\n':
			if depth == 0 {
				return s[start:i]
			}
		case ',':
			if depth == 0 {
				return s[start:i]
			}
		}
	}
	if end > len(s) {
		end = len(s)
	}
	return s[start:end]
}

var jsKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "return": true, "var": true, "let": true,
	"const": true, "new": true, "typeof": true, "case": true, "in": true, "of": true,
}

func isJSKeyword(s string) bool { return jsKeywords[s] }

func lineOf(s string, off int) int { return strings.Count(s[:off], "\n") + 1 }

func around(s string, from, to int) string {
	if to > len(s) {
		to = len(s)
	}
	return clip(strings.TrimSpace(s[from:to]), 300)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func buildDOMXSSVuln(target models.ScanTarget, jsURL, source, sink string, lineNum int, snippet string) *models.Vulnerability {
	return &models.Vulnerability{
		Target:   target,
		Name:     "DOM XSS — Unsafe Source-to-Sink Data Flow (Static Analysis)",
		Severity: "HIGH",
		CVSS:     8.0,
		Description: fmt.Sprintf(
			"Static analysis of a JavaScript file found an attacker-controlled source inside the expression a dangerous sink receives.\n\n"+
				"📄 File: %s\n"+
				"📍 Line: ~%d\n"+
				"🔴 Source (tainted input): %s\n"+
				"🎯 Sink (execution point): %s\n\n"+
				"Sink Expression:\n%s\n\n"+
				"This is a static finding: confirm it in a browser before treating it as exploitable.",
			jsURL, lineNum, source, sink, snippet,
		),
		Solution:  "Never pass user-controlled input (location.hash, location.search, etc.) directly to dangerous DOM manipulation functions. Use textContent instead of innerHTML. Implement a strict Content-Security-Policy.",
		Reference: "https://owasp.org/www-community/attacks/DOM_Based_XSS",
	}
}

// extractJSURLs parses an HTML body and returns absolute URLs of linked JS files.
func extractJSURLs(html, baseURL string) []string {
	matches := jsFilePattern.FindAllStringSubmatch(html, -1)
	seen := make(map[string]bool)
	var result []string
	for _, m := range matches {
		for _, g := range m[1:] {
			if g == "" {
				continue
			}
			g = strings.TrimSpace(g)
			if strings.HasPrefix(g, "//") {
				g = "https:" + g
			} else if strings.HasPrefix(g, "/") {
				g = baseURL + g
			} else if !strings.HasPrefix(g, "http") {
				g = baseURL + "/" + g
			}
			if strings.Contains(g, strings.TrimRight(baseURL, "/")) {
				if !seen[g] {
					seen[g] = true
					result = append(result, g)
				}
			}
		}
	}
	return result
}
