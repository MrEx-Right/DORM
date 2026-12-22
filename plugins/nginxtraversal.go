package plugins

import "DORM/models"

// 70. NGINX ALIAS TRAVERSAL (Off-by-slash)
type NginxTraversalPlugin struct{}

func (p *NginxTraversalPlugin) Name() string { return "Nginx Alias Traversal" }

func (p *NginxTraversalPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}

	resp, err := rc.Client().Get(getURL(target, "/static../"))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode == 200 || resp.StatusCode == 403 {

			return nil
		}
	}
	return nil
}
