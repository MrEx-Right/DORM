// Package nuclei runs ProjectDiscovery nuclei-templates (HTTP protocol) with
// DORM's own engine: every request goes through the plugin run's RunContext,
// so the scan's route, auth header, proxy, delay and Traffic Morph apply to
// templates exactly as they do to built-in plugins.
//
// Only what DORM can run faithfully is loaded. A template is skipped, with
// the reason counted in /api/nuclei/status, when it uses another protocol
// (dns, network, headless, code, file, javascript...), a flow, a workflow,
// a self-contained request to a third-party host, DAST fuzzing, or a DSL
// function this engine does not implement. A skipped template never runs
// half-understood: a matcher this engine cannot evaluate would turn into
// either a false positive or a silent miss.
package nuclei

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// StringList is a YAML value written either as one string or a list
// (tags: "cve,rce" and tags: [cve, rce] both appear in nuclei-templates).
type StringList []string

func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value == "" {
			*s = nil
			return nil
		}
		*s = StringList{n.Value}
	case yaml.SequenceNode:
		out := make(StringList, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				out = append(out, c.Value)
			}
		}
		*s = out
	}
	return nil
}

// CSV splits every entry on commas (tags: "a,b" and tags: [a, b] both mean a, b).
func (s StringList) CSV() []string {
	var out []string
	for _, v := range s {
		for _, p := range strings.Split(v, ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// IntList is a list of ints that may also be written as one int.
type IntList []int

func (l *IntList) UnmarshalYAML(n *yaml.Node) error {
	add := func(v string) error {
		i, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("not an int: %q", v)
		}
		*l = append(*l, i)
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return add(n.Value)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := add(c.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

// Template is one nuclei-templates YAML file.
type Template struct {
	ID   string `yaml:"id"`
	Info Info   `yaml:"info"`

	HTTP     []*Request `yaml:"http"`
	Requests []*Request `yaml:"requests"` // pre-v3 spelling of http

	Variables yaml.Node `yaml:"variables"` // ordered: later variables may use earlier ones

	// Present only to detect what is not supported.
	Flow          string    `yaml:"flow"`
	SelfContained bool      `yaml:"self-contained"`
	DNS           yaml.Node `yaml:"dns"`
	Network       yaml.Node `yaml:"network"`
	TCP           yaml.Node `yaml:"tcp"`
	Headless      yaml.Node `yaml:"headless"`
	File          yaml.Node `yaml:"file"`
	Code          yaml.Node `yaml:"code"`
	JavaScript    yaml.Node `yaml:"javascript"`
	SSL           yaml.Node `yaml:"ssl"`
	Websocket     yaml.Node `yaml:"websocket"`
	Whois         yaml.Node `yaml:"whois"`
	Workflows     yaml.Node `yaml:"workflows"`

	// Filled by the loader.
	Path     string     `yaml:"-"` // relative to the templates root, forward slashes
	Tags     []string   `yaml:"-"`
	Severity string     `yaml:"-"` // info | low | medium | high | critical
	vars     []kv       `yaml:"-"`
	reqs     []*Request `yaml:"-"`
	needOAST bool       `yaml:"-"`
	flow     []*expr    `yaml:"-"`
}

type kv struct{ k, v string }

// Info is the template's info block.
type Info struct {
	Name           string         `yaml:"name"`
	Author         StringList     `yaml:"author"`
	Severity       string         `yaml:"severity"`
	Description    string         `yaml:"description"`
	Impact         string         `yaml:"impact"`
	Remediation    string         `yaml:"remediation"`
	Reference      StringList     `yaml:"reference"`
	Tags           StringList     `yaml:"tags"`
	Classification Classification `yaml:"classification"`
}

// Classification is info.classification.
type Classification struct {
	CVEID       StringList `yaml:"cve-id"`
	CWEID       StringList `yaml:"cwe-id"`
	CVSSScore   float64    `yaml:"cvss-score"`
	CVSSMetrics string     `yaml:"cvss-metrics"`
	EPSSScore   float64    `yaml:"epss-score"`
}

// Request is one entry of the http block.
type Request struct {
	ID      string            `yaml:"id"` // the name a flow calls it by: http('login')
	Method  string            `yaml:"method"`
	Path    StringList        `yaml:"path"`
	Raw     StringList        `yaml:"raw"`
	Headers map[string]string `yaml:"headers"`
	Body    string            `yaml:"body"`

	Payloads map[string]yaml.Node `yaml:"payloads"`
	Attack   string               `yaml:"attack"`

	MatchersCondition string       `yaml:"matchers-condition"`
	Matchers          []*Matcher   `yaml:"matchers"`
	Extractors        []*Extractor `yaml:"extractors"`

	StopAtFirstMatch   bool `yaml:"stop-at-first-match"`
	ReqCondition       bool `yaml:"req-condition"`
	Redirects          bool `yaml:"redirects"`
	HostRedirects      bool `yaml:"host-redirects"`
	MaxRedirects       int  `yaml:"max-redirects"`
	DisableCookie      bool `yaml:"disable-cookie"`
	CookieReuse        bool `yaml:"cookie-reuse"`
	MaxSize            int  `yaml:"max-size"`
	Unsafe             bool `yaml:"unsafe"`
	SkipVariablesCheck bool `yaml:"skip-variables-check"`

	// Present only to detect what is not supported.
	Race      bool      `yaml:"race"`
	Pipeline  bool      `yaml:"pipeline"`
	Signature yaml.Node `yaml:"signature"`
	Fuzzing   yaml.Node `yaml:"fuzzing"`
	Analyzer  yaml.Node `yaml:"analyzer"`

	payloads map[string][]string // resolved by the loader
}

// Matcher is one matchers entry.
type Matcher struct {
	Type            string     `yaml:"type"`
	Part            string     `yaml:"part"`
	Condition       string     `yaml:"condition"`
	Negative        bool       `yaml:"negative"`
	Name            string     `yaml:"name"`
	Words           StringList `yaml:"words"`
	Regex           StringList `yaml:"regex"`
	Status          IntList    `yaml:"status"`
	Size            IntList    `yaml:"size"`
	Binary          StringList `yaml:"binary"`
	DSL             StringList `yaml:"dsl"`
	XPath           StringList `yaml:"xpath"`
	Encoding        string     `yaml:"encoding"`
	CaseInsensitive bool       `yaml:"case-insensitive"`
	MatchAll        bool       `yaml:"match-all"`
	Internal        bool       `yaml:"internal"`

	res []*regexpCache
	dsl []*expr
}

// Extractor is one extractors entry.
type Extractor struct {
	Type            string     `yaml:"type"`
	Name            string     `yaml:"name"`
	Part            string     `yaml:"part"`
	Internal        bool       `yaml:"internal"`
	Regex           StringList `yaml:"regex"`
	Group           int        `yaml:"group"`
	KVal            StringList `yaml:"kval"`
	JSON            StringList `yaml:"json"`
	XPath           StringList `yaml:"xpath"`
	Attribute       string     `yaml:"attribute"`
	DSL             StringList `yaml:"dsl"`
	CaseInsensitive bool       `yaml:"case-insensitive"`

	res []*regexpCache
	dsl []*expr
	jq  []jqPath
}
