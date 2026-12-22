package plugins

import (
	"DORM/models"
	"strings"
)

// 56. JENKINS SCRIPT CONSOLE
type JenkinsPlugin struct{}

func (p *JenkinsPlugin) Name() string { return "Jenkins Script Console" }

func (p *JenkinsPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, "/script"))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		buf := make([]byte, 1024)
		_, _ = resp.Body.Read(buf)
		if strings.Contains(string(buf), "println") || strings.Contains(string(buf), "Groovy") {
			return &models.Vulnerability{
				Target: target, Name: "Jenkins Script Console Open", Severity: "CRITICAL", CVSS: 9.8,
				Description: "Unauthenticated RCE panel found.",
				Solution:    "Secure Jenkins with password.",
				Reference:   "",
			}
		}
	}
	return nil
}
