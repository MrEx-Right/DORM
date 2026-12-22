// ==================================================
// SSRF ENGINE — v2.1 "Cloud Phantom" (PEP 2.2)
// Cloud Metadata · Gopher/Dict · Internal Probe
// DNS Rebinding · Alt IP Formats · OOB Collaborator
// Spider Integration
// ==================================================
package ssrfengine

import "DORM/models"

type SSRFMetadataPlugin struct{}

func (p *SSRFMetadataPlugin) Name() string { return "SSRF Omni-Hunter v2 (Cloud/Gopher/OOB)" }

func (p *SSRFMetadataPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}

	client := rc.Client()
	baseURL := models.GetURL(target, "")

	// One job per parameter and payload, on the run's workers.
	type job struct {
		param string
		pl    SSRFPayload
	}
	var jobs []job
	for _, param := range Params {
		for _, group := range AllGroups() {
			for _, pl := range group {
				jobs = append(jobs, job{param, pl})
			}
		}
	}
	if vuln := rc.First(len(jobs), func(i int) *models.Vulnerability {
		j := jobs[i]
		return Probe(client, RootParam(baseURL, j.param), target, j.param, j.pl.URL, j.pl.Sig, j.pl.Desc, j.pl.CVSS)
	}); vuln != nil {
		return vuln
	}

	if vuln := RunLocalhostBypass(client, baseURL, target, Params); vuln != nil {
		return vuln
	}

	if vuln := RunOOBCheck(rc.Context(), client, baseURL, target, Params); vuln != nil {
		return vuln
	}

	if vuln := RunSpiderIntegration(client, target); vuln != nil {
		return vuln
	}

	return nil
}
