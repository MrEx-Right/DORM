package plugins

import (
	"DORM/models"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type EDBPlugin struct{}

func (p *EDBPlugin) Name() string { return "Exploit-DB Scanner" }

func (p *EDBPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {

	portStr := strconv.Itoa(target.Port)
	address := net.JoinHostPort(target.IP, portStr)

	conn, err := rc.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	if target.Port == 80 || target.Port == 443 || target.Port == 8080 {
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nUser-Agent: %s\r\n\r\n", rc.UserAgent())
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)

	if n == 0 {
		return nil
	}
	banner := string(buf[:n])

	lines := strings.Split(banner, "\n")
	cleanBanner := ""

	for _, line := range lines {

		if strings.Contains(line, "Server:") || strings.Contains(line, "SSH") || strings.Contains(line, "FTP") {
			cleanBanner = line
			break
		}
	}

	if cleanBanner == "" && len(lines) > 0 {
		cleanBanner = lines[0]
	}

	cleanBanner = strings.ReplaceAll(cleanBanner, "Server:", "")
	cleanBanner = strings.TrimSpace(cleanBanner)

	cleanBanner = strings.Map(func(r rune) rune {
		if r >= 32 && r != 127 {
			return r
		}
		return -1
	}, cleanBanner)

	if len(cleanBanner) < 4 {
		return nil
	}

	results := models.SearchExploitDB(cleanBanner)

	if len(results) > 0 {
		// By the worst the exploits do. The version is what the service says
		// of itself: distributions fix a hole without changing it.
		name, severity, cvss := "Known Exploit for Service Version (EDB)", "MEDIUM", 5.3
		var list []string
		for _, e := range results {
			switch {
			case models.ExploitRunsCode(e):
				name, severity, cvss = "Critical Exploit Detection (EDB)", "CRITICAL", 9.8
			case e.Type != "dos" && severity == "MEDIUM":
				severity, cvss = "HIGH", 7.5
			}
			list = append(list, fmt.Sprintf("FOUND: %s\n   Link: https://www.exploit-db.com/exploits/%s", e.Title, e.ID))
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        name,
			Severity:    severity,
			CVSS:        cvss,
			Description: fmt.Sprintf("Exploit-DB records found for service version (%s):\n\n%s\n\nThis rests on the version in the banner. A distribution package can carry the fix under the old number.", cleanBanner, strings.Join(list, "\n\n")),
			Solution:    "Update the service version or apply security patches immediately.",
			Reference:   "https://www.exploit-db.com/",
		}
	}

	return nil
}
