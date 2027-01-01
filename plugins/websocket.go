package plugins

import (
	"DORM/models"
	"DORM/sitemapper"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// 81. WEBSOCKET HIJACKING (CSWSH)
//
// A browser opens a WebSocket to any site and sends that site's cookies
// along, so a server that logs the socket in by cookie has to check the
// Origin header. Accepting a foreign Origin alone is no hole: a price ticker
// open to everyone does that too, and so does a socket that asks for a token
// after it opened. The finding is HIGH only when the scan's cookie makes the
// difference: with it the foreign page gets in, without it nobody does.
type WebSocketPlugin struct{}

func (p *WebSocketPlugin) Name() string { return "WebSocket Hijacking" }

const (
	foreignOrigin  = "https://dorm-origin-check.example"
	maxWebSocketEP = 25
)

var (
	wsURLRe = regexp.MustCompile("[\"'`](wss?://[^\"'`\\s$]{4,200})[\"'`]")
	// The path in new WebSocket("wss://" + location.host + "/live") and in
	// new WebSocket(`wss://${location.host}/live`).
	wsCallRe = regexp.MustCompile(`new\s+(?:\w+\.)?WebSocket\s*\(([^;\n]{1,300})`)
	wsArgRe  = regexp.MustCompile("[\"'`}](/[\\w.-][\\w./?=&-]*)")
	wsPathRe = regexp.MustCompile("[\"'`](/[\\w./-]{0,80}(?:ws|wss|socket|websocket|sockjs|cable|realtime|livefeed|stream|hub)(?:/[\\w./-]{0,60})?)[\"'`]")
)

// webSocketCandidates are the addresses the site's scripts name, then the
// usual ones, as http(s) URLs.
func webSocketCandidates(rc *models.RunContext, target models.ScanTarget) []string {
	base, err := url.Parse(getURL(target, "/"))
	if err != nil {
		return nil
	}
	var out []string
	add := func(ref string) {
		u, err := base.Parse(ref)
		if err != nil {
			return
		}
		switch u.Scheme {
		case "ws":
			u.Scheme = "http"
		case "wss":
			u.Scheme = "https"
		}
		if !sitemapper.RelatedHost(target.IP, u.Hostname()) || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.Fragment = ""
		if s := u.String(); !slices.Contains(out, s) && len(out) < maxWebSocketEP {
			out = append(out, s)
		}
	}
	for _, src := range siteSources(rc, target) {
		for _, m := range wsURLRe.FindAllStringSubmatch(src.Body, 20) {
			add(m[1])
		}
		for _, call := range wsCallRe.FindAllStringSubmatch(src.Body, 20) {
			for _, m := range wsArgRe.FindAllStringSubmatch(call[1], 3) {
				add(m[1])
			}
		}
		for _, m := range wsPathRe.FindAllStringSubmatch(src.Body, 20) {
			add(m[1])
		}
	}
	for _, p := range []string{
		"/ws", "/websocket", "/socket", "/chat", "/ws/chat", "/api/ws", "/live", "/cable", "/notifications",
		"/socket.io/?EIO=4&transport=websocket", "/graphql", "/",
	} {
		add(p)
	}
	return out
}

// wsHandshake reports whether the server opens a WebSocket at u for a page
// of the given origin. The answer has to prove it speaks the protocol: the
// accept value is computed from the key.
func wsHandshake(client *http.Client, u, origin string) bool {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	key := base64.StdEncoding.EncodeToString(nonce)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return resp.StatusCode == http.StatusSwitchingProtocols && resp.Header.Get("Sec-WebSocket-Accept") == base64.StdEncoding.EncodeToString(sum[:])
}

// loginCookies are the cookies of the scan's first account, if it logs in
// with cookies at all.
func loginCookies(rc *models.RunContext) []*http.Cookie {
	req := &http.Request{Header: http.Header{}}
	models.SetAccount(req, rc.Account(0))
	return req.Cookies()
}

func (p *WebSocketPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	cookies := loginCookies(rc)
	loggedIn := rc.NoRedirectClient()
	anon := rc.AccountClient(false)

	eps := webSocketCandidates(rc, target)
	open := make([]bool, len(eps))
	if v := rc.First(len(eps), func(i int) *models.Vulnerability {
		if !wsHandshake(loggedIn, eps[i], foreignOrigin) {
			return nil
		}
		// Twice each way: one refused connection is not an access rule.
		if len(cookies) == 0 || wsHandshake(anon, eps[i], foreignOrigin) || wsHandshake(anon, eps[i], foreignOrigin) || !wsHandshake(loggedIn, eps[i], foreignOrigin) {
			open[i] = true
			return nil
		}
		severity, cvss, note := "HIGH", 8.1, "The browser must send the session cookie to another site's request for this; a cookie with SameSite=Lax or Strict is held back."
		if restricted := sameSiteCookies(rc, target, cookies); restricted != "" {
			severity, cvss = "MEDIUM", 5.4
			note = "The site sets the cookie " + restricted + " with SameSite, so only pages on the site's own subdomains can use this."
		}
		return &models.Vulnerability{
			Target: target, Name: "Cross-Site WebSocket Hijacking", Severity: severity, CVSS: cvss,
			Description: fmt.Sprintf("The WebSocket logs its user in by cookie and accepts connections from any website.\nEndpoint: %s\nOrigin %s with the session cookie: accepted\nThe same without the cookie: refused\n\nA page a logged-in user visits can open the socket in that user's name, and read and send messages.\n%s", eps[i], foreignOrigin, note),
			Solution:    "Compare the Origin header with a list of allowed origins during the handshake and refuse the rest. Set the session cookie with SameSite=Lax or Strict, and ask for a CSRF token in the handshake.",
			Reference:   "CWE-1385: Missing Origin Validation in WebSockets",
		}
	}); v != nil {
		return v
	}

	var list []string
	for i, ok := range open {
		if ok {
			list = append(list, eps[i])
		}
	}
	if len(list) == 0 {
		return nil
	}
	why := "The scan had no session cookie, so DORM cannot tell whether the socket uses one. Scan again with a cookie under Auth Options to find out."
	if len(cookies) > 0 {
		why = "The socket opens without the session cookie as well, so the cookie does not guard it. It matters only if the messages differ for a logged-in user."
	}
	return &models.Vulnerability{
		Target: target, Name: "WebSocket Accepts Any Origin", Severity: "INFO", CVSS: 0.0,
		Description: fmt.Sprintf("The server opens a WebSocket for a page of another website (Origin %s):\n%s\n\n%s", foreignOrigin, strings.Join(list, "\n"), why),
		Solution:    "If the socket relies on cookies, compare the Origin header with a list of allowed origins during the handshake.",
		Reference:   "CWE-1385: Missing Origin Validation in WebSockets",
	}
}

// sameSiteCookies names a login cookie the site itself sets with
// SameSite=Lax or Strict, or "".
func sameSiteCookies(rc *models.RunContext, target models.ScanTarget, login []*http.Cookie) string {
	resp, err := rc.AccountClient(false).Get(getURL(target, "/"))
	if err != nil {
		return ""
	}
	_ = resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
			continue
		}
		if slices.ContainsFunc(login, func(l *http.Cookie) bool { return l.Name == c.Name }) {
			return c.Name
		}
	}
	return ""
}
