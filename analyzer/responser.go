package analyzer

import (
	"DORM/models"
	"bytes"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Regex patterns for Information Leakage. A private key needs its body after
// the header line: JavaScript crypto libraries (jsencrypt, forge) carry the
// bare header as a string constant.
var (
	awsKeyRegex     = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	privateKeyRegex = regexp.MustCompile(`-----BEGIN (?:(?:RSA|OPENSSH|DSA|EC|ENCRYPTED) PRIVATE KEY|PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----` +
		`(?:\s|\\[rn]|(?:Proc-Type|DEK-Info|Version|Comment):[^\r\n\\]{0,100})+[A-Za-z0-9+/]{40}`)
)

// Finding is a passive finding. Key names what was found, so that a secret in
// a site's footer can be reported once and not for every page.
type Finding struct {
	*models.Vulnerability
	Key string
}

// AnalyzeResponse parses the HTTP response to detect passive vulnerabilities
func AnalyzeResponse(req *http.Request, resp *http.Response, bodyBytes []byte) {
	if OnVulnFound == nil {
		return
	}
	for _, f := range Inspect(req, bodyBytes) {
		OnVulnFound(f.Vulnerability)
	}
}

// Inspect looks for leaked secrets in the body of the answer to req.
// Missing security headers and server versions are left out on purpose: as
// passive findings they were noise.
func Inspect(req *http.Request, body []byte) []Finding {
	var out []Finding
	report := func(key, name string, cvss float64, desc, solution string) {
		out = append(out, Finding{Key: key, Vulnerability: &models.Vulnerability{
			Target:      getTarget(req),
			Name:        "Analyzer: " + name,
			Severity:    "CRITICAL",
			CVSS:        cvss,
			Description: desc,
			Solution:    solution,
			Reference:   "Native Passive Analyzer",
			Status:      "Open",
		}})
	}
	// Every answer of a scan comes through here: most stop at these two.
	if bytes.Contains(body, []byte("AKIA")) {
		bodyStr := string(body)
		for _, loc := range awsKeyRegex.FindAllStringIndex(bodyStr, -1) {
			key := bodyStr[loc[0]:loc[1]]
			// AWS's own documentation key is nobody's credential.
			if strings.HasSuffix(key, "EXAMPLE") {
				continue
			}
			// Plesk's own telemetry key on its login page is not the site's
			// credential; the API key plugin reports it as INFO.
			if _, vendor := models.PleskUATKey(bodyStr, loc[0]); vendor {
				continue
			}
			report(key, "AWS Access Key Leakage", 9.0, "An AWS Access Key was found exposed in the response body. URL: "+req.URL.String(), "Remove the key and rotate it immediately.")
			break
		}
	}
	if bytes.Contains(body, []byte("PRIVATE KEY")) {
		if m := privateKeyRegex.Find(body); m != nil {
			report(string(m), "Private Key Disclosure", 9.5, "A cryptographic private key was found exposed in the response body. URL: "+req.URL.String(), "Remove the key and regenerate a new pair immediately.")
		}
	}
	return out
}

func getTarget(req *http.Request) models.ScanTarget {
	host := req.URL.Hostname()
	portStr := req.URL.Port()
	port := 80
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err == nil {
			port = p
		}
	} else if req.URL.Scheme == "https" {
		port = 443
	}

	return models.ScanTarget{
		IP:   host,
		Port: port,
	}
}
