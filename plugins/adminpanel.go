package plugins

import (
	"DORM/models"
	"strings"
)

// 22. ADMIN PANEL (V2 - BROAD SCOPE)
type AdminPanelPlugin struct{}

func (p *AdminPanelPlugin) Name() string { return "Admin Panel Finder (Pro)" }

// adminPanelSignatures are login/panel-specific markers checked in the body
// of a 200 response. A bare 200 is not enough on its own — SPA frameworks
// (React/Vue/Next.js) very commonly serve their index.html with a 200 for
// ANY unmatched path, which would otherwise flag every single scan target
// running one as having 15 different "admin panels".
var adminPanelSignatures = []string{
	"login", "log in", "sign in", "signin", "password", "username",
	"admin panel", "control panel", "dashboard", "administration",
}

func (p *AdminPanelPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}

	panels := []string{
		"/admin/", "/administrator/", "/cp/", "/controlpanel/",
		"/wp-admin/", "/vhost/", "/magento/admin/", "/backend/",
		"/directadmin/", "/plesk/", "/cpanel/", "/webmin/",
		"/monitor/", "/manager/html", "/server-manager/",
	}

	for _, path := range panels {
		vuln := checkAdminPanelPath(rc, target, path)
		if vuln != nil {
			return vuln
		}
	}
	return nil
}

func checkAdminPanelPath(rc *models.RunContext, target models.ScanTarget, path string) *models.Vulnerability {
	u := getURL(target, path)
	resp, err := rc.Client().Get(u)
	if err != nil {
		return nil
	}
	// Read as much as ProbeSibling does, so the two sizes compare.
	body := models.ReadBody(resp, 65536)

	// A server that answers a random sibling path the same way (a site
	// that sends its home page for every path, or puts everything behind
	// one login) has no panel at this path: the hit would be its catch-all
	// page. Only probed for a candidate hit, so a clean path costs nothing.
	catchAll := func() bool {
		return models.ProbeSibling(rc.Client(), u, "GET", "", "").SameAs(resp.StatusCode, len(body))
	}

	// 401 on this exact path, but not on a random one next to it, means
	// something is gating it — signal enough without a content check.
	if resp.StatusCode == 401 {
		if catchAll() {
			return nil
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        "Admin Panel Detection",
			Severity:    "MEDIUM",
			CVSS:        5.0,
			Description: "Potential panel found (authentication required): " + path,
			Solution:    "Restrict public access or use IP whitelisting.",
			Reference:   "",
		}
	}

	if resp.StatusCode != 200 {
		return nil
	}

	bodyLow := strings.ToLower(body)
	for _, sig := range adminPanelSignatures {
		if strings.Contains(bodyLow, sig) {
			if catchAll() {
				return nil
			}
			return &models.Vulnerability{
				Target:      target,
				Name:        "Admin Panel Detection",
				Severity:    "MEDIUM",
				CVSS:        5.0,
				Description: "Potential panel found: " + path,
				Solution:    "Restrict public access or use IP whitelisting.",
				Reference:   "",
			}
		}
	}
	return nil
}
