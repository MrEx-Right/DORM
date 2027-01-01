package models

// PluginDescriptor is one plugin's entry in the plugin catalog: the single
// list the scan engine and the Plugins page are both built from.
type PluginDescriptor struct {
	ID       string `json:"id"`   // stable key for the plugins= filter
	Name     string `json:"name"` // the plugin's Name()
	Category string `json:"category"`
	OptIn    bool   `json:"optIn,omitempty"` // left out of a scan unless asked for (Passive CVE)

	// Heavy marks an engine that sends thousands of requests per target: it
	// gets the Settings page's heavy engine time limit.
	Heavy bool `json:"heavy,omitempty"`

	// Writes marks a check that leaves something behind on the target. It
	// runs only when the user allows that for the scan (writeTests=true).
	Writes bool `json:"writes,omitempty"`

	// Pool marks an entry that stands for many engine jobs (Nuclei
	// Templates: one job per template). The scan handler queues those
	// jobs when the entry is selected; the entry's own plugin never runs.
	Pool bool `json:"pool,omitempty"`

	New func() ScannerPlugin `json:"-"`
}
