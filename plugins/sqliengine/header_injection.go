package sqliengine

import (
	"DORM/models"
	"fmt"
	"net/http"
	"strings"
)

// ============================================================
//  HEADER INJECTION SQLi
//  User-Agent · X-Forwarded-For · Referer · Cookie · Custom
// ============================================================

// RunHeaderInjection tests SQL injection via HTTP headers, on the run's
// workers. A DB error counts only if the same page without the header does
// not show it.
func RunHeaderInjection(rc *models.RunContext, client *http.Client, baseURL string, target models.ScanTarget) *models.Vulnerability {
	headerPayloads := []string{
		"'",
		"' OR '1'='1'--",
		"1' AND SLEEP(0)--",
		`" OR "1"="1"--`,
		"' UNION SELECT NULL--",
	}

	headerNames := []string{
		"User-Agent",
		"X-Forwarded-For",
		"Referer",
		"X-Real-IP",
		"X-Custom-IP-Authorization",
		"X-Originating-IP",
		"X-Client-IP",
		"X-Forwarded-Host",
		"Cookie",
	}

	testEndpoints := []string{"/", "/index.php", "/login", "/search", "/api/v1/"}

	type job struct{ url, hdr, payload string }
	var jobs []job
	for _, ep := range testEndpoints {
		for _, hdr := range headerNames {
			for _, payload := range headerPayloads {
				jobs = append(jobs, job{baseURL + ep, hdr, payload})
			}
		}
	}

	return rc.First(len(jobs), func(i int) *models.Vulnerability {
		targetURL, hdr, payload := jobs[i].url, jobs[i].hdr, jobs[i].payload
		req, err := http.NewRequest("GET", targetURL, nil)
		if err != nil {
			return nil
		}
		if hdr == "Cookie" {
			req.Header.Set("Cookie", fmt.Sprintf("session=%s; id=%s", payload, payload))
		} else {
			req.Header.Set(hdr, payload)
		}
		if hdr == "User-Agent" {
			// The payload is the User-Agent: keep the scan transport
			// from swapping in the persona (it used to be overwritten
			// here and again by the transport, so this was never sent).
			req = models.KeepUserAgent(req)
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		bodyStr := models.ReadBody(resp, 65536)
		errMsg := firstDBError(bodyStr)
		if errMsg == "" {
			return nil
		}
		if control, ok := fetchBody(client, targetURL); !ok || strings.Contains(control, errMsg) {
			return nil
		}
		db := FingerprintDB(bodyStr)
		return &models.Vulnerability{
			Target:   target,
			Name:     "SQL Injection (Header Injection)",
			Severity: "HIGH",
			CVSS:     8.5,
			Description: fmt.Sprintf(
				"SQL injection successfully triggered via HTTP header.\n"+
					"Endpoint: %s\nHeader: %s\nPayload: %s\nError: %s  DB: %s",
				targetURL, hdr, payload, errMsg, db,
			),
			Solution:  "Treat all HTTP header values as untrusted user inputs and use parameterized queries.",
			Reference: "CWE-89: SQL Injection via HTTP Headers",
		}
	})
}
