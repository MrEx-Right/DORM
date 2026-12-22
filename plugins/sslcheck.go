package plugins

import (
	"DORM/models"
	"crypto/tls"
	"fmt"
	"time"
)

// 4. SSL CHECK
type SSLCheckPlugin struct{}

func (p *SSLCheckPlugin) Name() string { return "SSL Certificate Check" }

func (p *SSLCheckPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if target.Port != 443 {
		return nil
	}
	conn, err := rc.DialTLS("tcp", fmt.Sprintf("%s:%d", target.IP, target.Port), 4*time.Second, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	if time.Now().After(conn.ConnectionState().PeerCertificates[0].NotAfter) {
		return &models.Vulnerability{Target: target, Name: "Expired SSL Certificate", Severity: "MEDIUM", CVSS: 5.0, Description: "Certificate has expired.", Solution: "Renew certificate.", Reference: ""}
	}
	return nil
}
