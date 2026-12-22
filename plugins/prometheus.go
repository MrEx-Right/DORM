package plugins

import (
	"DORM/models"
	"strings"
)

// 35. PROMETHEUS METRICS
type PrometheusPlugin struct{}

func (p *PrometheusPlugin) Name() string { return "Prometheus Metrics Exposure" }

func (p *PrometheusPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	resp, err := rc.Client().Get(getURL(target, "/metrics"))
	if err != nil {
		return nil
	}
	if resp.StatusCode != 200 {
		_ = resp.Body.Close()
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	buf := make([]byte, 500)
	_, _ = resp.Body.Read(buf)
	if strings.Contains(string(buf), "go_goroutines") || strings.Contains(string(buf), "process_cpu_seconds") {
		return &models.Vulnerability{
			Target: target, Name: "System Metrics Exposure", Severity: "MEDIUM", CVSS: 5.0,
			Description: "/metrics endpoint is open.",
			Solution:    "Restrict access.",
			Reference:   "",
		}
	}
	return nil
}
