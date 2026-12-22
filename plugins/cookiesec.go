package plugins

import "DORM/models"

// 26. COOKIE SECURITY FLAGS
type CookieSecPlugin struct{}

func (p *CookieSecPlugin) Name() string { return "Cookie Security" }

func (p *CookieSecPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, ""))
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	for _, cookie := range resp.Cookies() {
		if !cookie.HttpOnly || !cookie.Secure {
			return &models.Vulnerability{Target: target, Name: "Insecure Cookie", Severity: "INFO", CVSS: 0.0, Description: "HttpOnly or Secure flag missing.", Solution: "Harden cookie settings.", Reference: ""}
		}
	}
	return nil
}
