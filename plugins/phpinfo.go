package plugins

import (
	"DORM/models"
	"strings"
)

// 8. PHP INFO
type PHPInfoPlugin struct{}

func (p *PHPInfoPlugin) Name() string { return "PHP Info Check" }

func (p *PHPInfoPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	files := []string{"/phpinfo.php", "/info.php"}
	for _, f := range files {
		resp, err := rc.Client().Get(getURL(target, f))
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 {
			_ = resp.Body.Close()
			continue
		}
		buf := make([]byte, 500)
		_, _ = resp.Body.Read(buf)
		_ = resp.Body.Close()
		if strings.Contains(string(buf), "PHP Version") {
			return &models.Vulnerability{Target: target, Name: "PHP Info File", Severity: "HIGH", CVSS: 7.5, Description: f + " is accessible.", Solution: "Delete it.", Reference: ""}
		}
	}
	return nil
}
