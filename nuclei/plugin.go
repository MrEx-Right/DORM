package nuclei

import "DORM/models"

// TemplatePlugin runs one nuclei template as one engine plugin: each
// template is its own job, so it gets the engine's time limit, panic
// recovery and live streaming of its finding, and a slow template never
// holds back the others.
type TemplatePlugin struct {
	T    *Template
	Vars map[string]string // the scan's template variables (nuclei -var)
}

// NamePrefix marks nuclei template plugins in the engine and its timeouts.
const NamePrefix = "Nuclei: "

func (p *TemplatePlugin) Name() string { return NamePrefix + p.T.ID }

// heavyRequests is how many requests per target make a template heavy:
// past it the template gets the Settings page's heavy engine time limit, as
// DORM's own wordlist engines do (CVE-2021-43798's 325-plugin wordlist
// sends 1300 requests, which does not fit the normal limit).
const heavyRequests = 200

// Heavy reports whether the template sends more than heavyRequests requests.
func (p *TemplatePlugin) Heavy() bool { return p.T.requestCount() > heavyRequests }

func (p *TemplatePlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}
	return p.T.Execute(rc, target, p.Vars)
}

// PoolName is the plugin catalog's entry for every loaded template.
const PoolName = "Nuclei Templates"

// PoolPlugin is the catalog entry that stands for all loaded templates on
// the Plugins page and in the plugins= filter. The scan handler queues one
// TemplatePlugin per template in its place; it never runs itself.
type PoolPlugin struct{}

func (PoolPlugin) Name() string { return PoolName }

func (PoolPlugin) Run(*models.RunContext, models.ScanTarget) *models.Vulnerability { return nil }
