package plugins

import (
	"DORM/models"
	"io"
	"regexp"
	"strings"
)

// securityTxtContact is RFC 9116's required field, at the start of a line
// (field names are case-insensitive).
var securityTxtContact = regexp.MustCompile(`(?im)^contact:[ \t]*\S`)

// 27. SECURITY.TXT CHECK
type SecurityTxtPlugin struct{}

func (p *SecurityTxtPlugin) Name() string { return "Security.txt File" }

func (p *SecurityTxtPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, "/.well-known/security.txt"))
	if err != nil {
		return nil
	}
	if resp.StatusCode != 200 {
		_ = resp.Body.Close()
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	// RFC 9116 requires a "Contact:" field — a bare 200 alone (e.g. a SPA
	// catch-all router) doesn't confirm this is a real security.txt. The
	// file is plain text with the field at the start of a line: a site that
	// answers every path with its HTML home page matched on a footer reading
	// "Contact: info@...".
	bodyStr := string(body)
	isHTML := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(bodyStr)), "<")
	if !isHTML && securityTxtContact.MatchString(bodyStr) {
		return &models.Vulnerability{Target: target, Name: "Security.txt Found", Severity: "INFO", CVSS: 0.0, Description: "Security contact info available.", Solution: "Informational.", Reference: ""}
	}
	return nil
}
