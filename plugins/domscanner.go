package plugins

import (
	"DORM/dom"
	"DORM/models"
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/chromedp/chromedp"
)

// 71. DOM XSS & SPA SCANNER (HEADLESS CHROME)
//
// The page is opened with a markup payload in its fragment, and a finding
// needs that payload to have run: its onerror handler writes a random number
// into <html data-dormxss>, which only executed script can do. The payload
// text merely appearing in the rendered DOM is not XSS — an SPA that puts its
// own URL into a canonical link, an og:url meta tag or a share button shows
// it on every page, and browsers percent-encode < > " in the URL they hand to
// script, so a page that writes location.hash unencoded still renders text.
type DOMScannerPlugin struct{}

func (p *DOMScannerPlugin) Name() string { return "DOM XSS & SPA Scanner (Chrome)" }

func (p *DOMScannerPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}

	pageURL, ok := domXSSExecutes(rc.UserAgent(), getURL(target, "/"))
	if !ok {
		return nil
	}
	return &models.Vulnerability{
		Target:   target,
		Name:     "DOM Based XSS (Confirmed in Chrome)",
		Severity: "HIGH",
		CVSS:     7.2,
		Description: fmt.Sprintf(
			"A markup payload placed in the URL fragment was executed by the page's own JavaScript in headless Chrome: "+
				"its onerror handler ran and set a random marker on the document.\n\n"+
				"URL: %s\n\n"+
				"The fragment never reaches the server, so the page's client-side code inserts it into the DOM as HTML.",
			pageURL),
		Solution:  "Do not insert location.hash, location.search or other URL data into the page with innerHTML, document.write or similar sinks. Use textContent, or sanitize with a vetted library such as DOMPurify.",
		Reference: "https://owasp.org/www-community/attacks/DOM_Based_XSS",
	}
}

// domXSSExecutes opens pageURL in headless Chrome with an executing payload in
// its fragment and reports whether the payload ran, with the URL it used.
func domXSSExecutes(ua, pageURL string) (string, bool) {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
	)
	opts = append(opts, dom.RouteOptionsUA(ua)...) // scan route + Traffic Morph persona UA, not a direct HeadlessChrome

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancel()

	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	n, err := strconv.ParseUint(models.RandomToken(), 16, 64)
	if err != nil {
		return "", false
	}
	token := strconv.FormatUint(n, 10) // digits only: no quotes for the URL to encode
	payload := "<img src=x onerror=document.documentElement.dataset.dormxss=" + token + ">"
	probeURL := pageURL + "#" + payload

	if err := chromedp.Do(ctx,
		chromedp.Navigate(probeURL),
		chromedp.WaitVisible(chromedp.CSS("body")),
	); err != nil {
		return "", false
	}

	// Client-rendered pages insert their content after load; give the
	// payload a few seconds to be inserted and fail to load its image.
	check := `document.documentElement.dataset.dormxss === "` + token + `"`
	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	for {
		if ran, err := chromedp.Run(waitCtx, chromedp.Evaluate[bool](check)); err == nil && ran {
			return probeURL, true
		}
		select {
		case <-waitCtx.Done():
			return "", false
		case <-time.After(250 * time.Millisecond):
		}
	}
}
