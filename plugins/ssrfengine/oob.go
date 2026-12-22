package ssrfengine

import (
	"DORM/models"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// oobWait is how long the check polls the OOB server after its last probe:
// a fetch the target makes asynchronously can trail the response.
const oobWait = 12 * time.Second

// RunOOBCheck sends each of the first parameters a URL on a host unique to
// that parameter (on the scan's interactsh server) and reports a parameter
// whose host the server was contacted on. It runs only when the scan has
// an OOB server (Auth Options); before v2.0.0 it read a collaborator URL
// nothing ever set and never ran.
func RunOOBCheck(ctx context.Context, client *http.Client, baseURL string, target models.ScanTarget, params []string) *models.Vulnerability {
	s := ActiveOAST()
	if s == nil {
		return nil
	}

	type probe struct{ param, attackURL string }
	sent := map[string]probe{} // unique id -> probe
	for _, param := range params[:min(5, len(params))] {
		id, host := s.NewHost()
		attackURL := fmt.Sprintf("%s/?%s=%s", baseURL, param, url.QueryEscape("http://"+host+"/"))
		req, err := http.NewRequestWithContext(ctx, "GET", attackURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		sent[id] = probe{param, attackURL}
	}
	if len(sent) == 0 {
		return nil
	}

	deadline := time.Now().Add(oobWait)
	for {
		_ = s.Poll(ctx)
		for id, p := range sent {
			hits := s.Hits(id)
			if len(hits) == 0 {
				continue
			}
			return oobFinding(target, p.param, p.attackURL, hits)
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return nil
		}
	}
}

func oobFinding(target models.ScanTarget, param, attackURL string, hits []Interaction) *models.Vulnerability {
	var lines []string
	httpHit := false
	for _, h := range hits {
		if strings.EqualFold(h.Protocol, "http") || strings.EqualFold(h.Protocol, "https") {
			httpHit = true
		}
		lines = append(lines, fmt.Sprintf("%s from %s at %s", strings.ToUpper(h.Protocol), h.RemoteAddress, h.Timestamp))
	}
	v := &models.Vulnerability{
		Target:    target,
		Reference: "CWE-918: Server-Side Request Forgery",
		Solution:  "Do not fetch URLs taken from user input, or allow only an explicit list of destinations. Block requests to internal and cloud-metadata addresses.",
	}
	if httpHit {
		v.Name, v.Severity, v.CVSS = "SSRF: Out-of-Band HTTP Callback", "CRITICAL", 9.1
		v.Description = "The target fetched a URL injected into a parameter: the OOB server received an HTTP request on a host used only for this probe."
	} else {
		v.Name, v.Severity, v.CVSS = "SSRF: Out-of-Band DNS Lookup", "MEDIUM", 5.3
		v.Description = "The target resolved a host injected into a parameter (DNS only, no HTTP request reached the OOB server). Its back end processes the URL; whether it can be made to fetch one needs a manual check."
	}
	v.Description += fmt.Sprintf("\nParameter: %s\nRequest: %s\nInteractions:\n  %s", param, attackURL, strings.Join(lines, "\n  "))
	return v
}
