package plugins

import (
	"DORM/models"
	"io"
	"strings"
)

// 17. APACHE STATUS
type ApacheStatusPlugin struct{}

func (p *ApacheStatusPlugin) Name() string { return "Apache Server Status" }

func (p *ApacheStatusPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, "/server-status"))
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 && strings.Contains(string(body), "Apache Server Status") {
		return &models.Vulnerability{Target: target, Name: "Apache Status Page", Severity: "INFO", CVSS: 0.0, Description: "Server status is accessible.", Solution: "Disable it.", Reference: ""}
	}
	return nil
}
