// ==============================================================
// BLIND RCE ENGINE — v3.1 (PEP 2.2)
// ==============================================================
package blindrceengine

import "DORM/models"

type BlindRCEPlugin struct{}

func (p *BlindRCEPlugin) Name() string { return "Blind Command Injection (Phantom Strike v3)" }

func (p *BlindRCEPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}

	client := models.Unqueued(rc.Client()) // timing
	baseURL := models.GetURL(target, "")

	// Pre-generate both probe sets (2s and 7s)
	probes2 := GenerateRCEPayloads(2)
	probes7 := GenerateRCEPayloads(7)

	// The spider's pages first: they are real, and the sequential timing
	// probes of the guessed grid can take the whole time limit on a slow
	// target.
	if vuln := RunSpiderFuzz(client, target, probes2, probes7); vuln != nil {
		return vuln
	}

	endpoints := models.LiveEndpoints(rc, client, target, StaticEndpoints)
	if vuln := RunStaticFuzz(client, baseURL, target, endpoints, probes2, probes7); vuln != nil {
		return vuln
	}

	return nil
}
