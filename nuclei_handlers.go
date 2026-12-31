package main

import (
	"DORM/nuclei"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// csvParam splits a comma-separated query value.
func csvParam(q url.Values, key string) []string {
	var out []string
	for _, p := range strings.Split(q.Get(key), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseNucleiVars reads the scan's nucleiVars template variables: one
// name=value per line (a value may hold commas, = and spaces).
func parseNucleiVars(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		k, v, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

// addNucleiTemplates queues one engine job per loaded nuclei template when
// the Nuclei Templates entry of the plugin pool is selected (or no plugin
// filter is set). Optional API parameters narrow the set: nucleiSeverity,
// nucleiTags, nucleiExcludeTags (absent = the default exclusions, empty =
// none) and nucleiIds; nucleiVars gives template variables (name=value per
// line). Out-of-band templates run only when the scan has an OOB server.
func addNucleiTemplates(engine *Engine, q url.Values) {
	filtered := len(engine.AllowedPlugins) > 0
	if filtered && !engine.AllowedPlugins[nuclei.PoolName] {
		return
	}
	f := nuclei.Filter{
		Severities:  csvParam(q, "nucleiSeverity"),
		Tags:        csvParam(q, "nucleiTags"),
		ExcludeTags: csvParam(q, "nucleiExcludeTags"),
		IDs:         csvParam(q, "nucleiIds"),
		OAST:        strings.TrimSpace(q.Get("oast")) != "",
	}
	if _, set := q["nucleiExcludeTags"]; !set {
		f.ExcludeTags = nuclei.DefaultExcludeTags
	}
	userVars := parseNucleiVars(q.Get("nucleiVars"))
	selected := nuclei.Select(f)
	for _, t := range selected {
		p := &nuclei.TemplatePlugin{T: t, Vars: userVars}
		engine.AddPlugin(p)
		if filtered {
			engine.AllowedPlugins[p.Name()] = true
		}
	}
	fmt.Printf("[Nuclei] %d templates queued for this scan\n", len(selected))
}

// GET /api/nuclei/status
func handleNucleiStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		nuclei.Status
		DefaultExcludeTags []string `json:"defaultExcludeTags"`
	}{nuclei.GetStatus(), nuclei.DefaultExcludeTags})
}

// POST /api/nuclei/sync starts a template update in the background.
func handleNucleiSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if nuclei.GetStatus().Syncing {
		http.Error(w, nuclei.ErrSyncRunning.Error(), http.StatusConflict)
		return
	}
	go func() {
		if err := nuclei.Sync(context.Background()); err != nil && !errors.Is(err, nuclei.ErrSyncRunning) {
			fmt.Printf("[Nuclei] Template sync failed: %v\n", err)
		}
	}()
	w.WriteHeader(http.StatusAccepted)
}

// POST /api/nuclei/reload re-reads the templates folder (after adding
// files to nuclei-templates/custom by hand).
func handleNucleiReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	nuclei.Reload()
	handleNucleiStatus(w, r)
}
