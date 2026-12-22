package plugins

import (
	"DORM/models"
	"strings"
)

// 53. DOCKER REGISTRY CATALOG
type DockerRegistryPlugin struct{}

func (p *DockerRegistryPlugin) Name() string { return "Docker Registry Exposure" }

func (p *DockerRegistryPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, "/v2/_catalog"))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		buf := make([]byte, 1024)
		_, _ = resp.Body.Read(buf)
		if strings.Contains(string(buf), "repositories") {
			return &models.Vulnerability{
				Target: target, Name: "Open Docker Registry", Severity: "HIGH", CVSS: 7.5,
				Description: "Docker image list is public.",
				Solution:    "Enable Authentication.",
				Reference:   "",
			}
		}
	}
	return nil
}
