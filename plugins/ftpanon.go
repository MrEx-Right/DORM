package plugins

import (
	"DORM/models"
	"fmt"
	"strings"
	"time"
)

// 61. ANONYMOUS FTP
type FTPAnonPlugin struct{}

func (p *FTPAnonPlugin) Name() string { return "Anonymous FTP" }

func (p *FTPAnonPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if target.Port != 21 {
		return nil
	}
	conn, err := rc.DialTimeout("tcp", fmt.Sprintf("%s:%d", target.IP, target.Port), 3*time.Second)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	buf := make([]byte, 1024)
	_, _ = conn.Read(buf)

	_, _ = conn.Write([]byte("USER anonymous\r\n"))
	_, _ = conn.Read(buf)
	_, _ = conn.Write([]byte("PASS anonymous@dorm.com\r\n"))
	n, _ := conn.Read(buf)

	if strings.Contains(string(buf[:n]), "230") {
		return &models.Vulnerability{
			Target: target, Name: "FTP Anonymous Login", Severity: "HIGH", CVSS: 7.5,
			Description: "FTP login allowed without password.",
			Solution:    "Disable anonymous access.",
			Reference:   "",
		}
	}
	return nil
}
