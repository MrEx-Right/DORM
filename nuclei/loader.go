package nuclei

import (
	"archive/zip"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Skip reasons, as /api/nuclei/status counts them.
const (
	skipParse     = "unparsable YAML"
	skipProtocol  = "non-HTTP protocol (dns, network, headless, code, file, js...)"
	skipFlow      = "flow / workflow"
	skipSelf      = "self-contained (requests a third-party host)"
	skipFuzz      = "DAST fuzzing"
	skipDSL       = "unsupported DSL function or expression"
	skipMatcher   = "unsupported matcher or extractor (xpath, internal jq)"
	skipRaw       = "unsafe raw request (smuggling / race / pipeline)"
	skipPayload   = "payload file missing"
	skipDuplicate = "duplicate template id"
	skipEmpty     = "no requests"
)

// maxPayloadLines bounds one payload wordlist file.
const maxPayloadLines = 5000

// LoadResult is one load of the template library.
type LoadResult struct {
	Templates []*Template
	Skipped   map[string]int
}

// readFunc reads a library file by its slash-separated path (payload
// wordlists under helpers/, for templates that name one).
type readFunc func(rel string) ([]byte, error)

// loadable reports whether rel is a template this engine reads: a .yaml
// under http/ or custom/, outside DAST fuzzing and hidden folders.
func loadable(rel string) bool {
	if !strings.HasPrefix(rel, "http/") && !strings.HasPrefix(rel, "custom/") {
		return false
	}
	ext := strings.ToLower(path.Ext(rel))
	if ext != ".yaml" && ext != ".yml" {
		return false
	}
	parts := strings.Split(rel, "/")
	for _, d := range parts[1 : len(parts)-1] {
		d = strings.ToLower(d)
		if d == "fuzzing" || d == "dast" || strings.HasPrefix(d, ".") {
			return false
		}
	}
	return true
}

// LoadLibrary reads the templates from the release archive at zipPath
// (kept as one file: opening twelve thousand exploit templates one by one
// is slow under an on-access virus scanner) and from the user's own
// customDir. A missing archive or folder is skipped.
func LoadLibrary(zipPath, customDir string) LoadResult {
	res := LoadResult{Skipped: map[string]int{}}
	seen := map[string]bool{}
	add := func(read readFunc, data []byte, rel string) {
		t, reason := ParseTemplate(read, data, rel)
		if reason != "" {
			res.Skipped[reason]++
			return
		}
		if seen[t.ID] {
			res.Skipped[skipDuplicate]++
			return
		}
		seen[t.ID] = true
		res.Templates = append(res.Templates, t)
	}

	files := map[string]*zip.File{}
	var zr *zip.ReadCloser
	if zipPath != "" {
		if r, err := zip.OpenReader(zipPath); err == nil {
			zr = r
			defer func() { _ = zr.Close() }()
			for _, f := range zr.File {
				if !f.FileInfo().IsDir() {
					files[archivePath(f.Name)] = f
				}
			}
		}
	}
	readZip := func(rel string) ([]byte, error) {
		f, ok := files[rel]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return readZipFile(f)
	}
	readCustom := func(rel string) ([]byte, error) {
		if b, err := readZip(rel); err == nil {
			return b, nil
		}
		return readUnder(filepath.Dir(customDir), rel)
	}

	names := make([]string, 0, len(files))
	for rel := range files {
		if loadable(rel) && strings.HasPrefix(rel, "http/") {
			names = append(names, rel)
		}
	}
	sort.Strings(names)
	for _, rel := range names {
		data, err := readZip(rel)
		if err != nil {
			res.Skipped[skipParse]++
			continue
		}
		add(readZip, data, rel)
	}

	if customDir != "" {
		root := filepath.Dir(customDir)
		_ = filepath.WalkDir(customDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if !loadable(rel) {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				res.Skipped[skipParse]++
				return nil
			}
			add(readCustom, data, rel)
			return nil
		})
	}

	sort.Slice(res.Templates, func(i, j int) bool {
		a, b := res.Templates[i], res.Templates[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		return a.ID < b.ID
	})
	return res
}

// archivePath drops a release archive's top folder (owner-repo-sha/).
func archivePath(name string) string {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}

func readZipFile(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > 64<<20 {
		return nil, errors.New("archive entry too large")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, 64<<20))
}

// readUnder reads rel inside root, never outside it.
func readUnder(root, rel string) ([]byte, error) {
	rel = filepath.FromSlash(rel)
	if filepath.IsAbs(rel) {
		return nil, errors.New("absolute path")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	full := filepath.Join(absRoot, rel)
	if !strings.HasPrefix(full, absRoot+string(filepath.Separator)) {
		return nil, fmt.Errorf("%q leaves the templates folder", rel)
	}
	return os.ReadFile(full)
}

var sevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}

// ParseTemplate parses and checks one template's YAML; read resolves
// payload files. The reason is "" when the template can run.
func ParseTemplate(read readFunc, data []byte, rel string) (*Template, string) {
	var t Template
	if err := yaml.Unmarshal(data, &t); err != nil || t.ID == "" {
		return nil, skipParse
	}
	t.Path = rel
	if reason := t.prepare(read, string(data)); reason != "" {
		return nil, reason
	}
	return &t, ""
}

func nodeSet(n yaml.Node) bool { return n.Kind != 0 }

// prepare checks that every part of t is something this engine runs and
// precompiles its regexes and DSL.
func (t *Template) prepare(read readFunc, src string) string {
	for _, n := range []yaml.Node{t.DNS, t.Network, t.TCP, t.Headless, t.File, t.Code, t.JavaScript, t.SSL, t.Websocket, t.Whois} {
		if nodeSet(n) {
			return skipProtocol
		}
	}
	if nodeSet(t.Workflows) {
		return skipFlow
	}
	if t.Flow != "" {
		// Plain http(N) && / || chains run here; a JavaScript flow (loops,
		// template[...] variables, other protocols) does not.
		f, err := compileFlow(strings.TrimSpace(t.Flow))
		if err != nil {
			return skipFlow
		}
		t.flow = f
	}
	if t.SelfContained {
		return skipSelf
	}
	t.reqs = append(t.HTTP, t.Requests...)
	if len(t.reqs) == 0 {
		return skipEmpty
	}
	if t.flow != nil && !t.flowTargetsExist(t.flow) {
		return skipFlow
	}

	t.Severity = strings.ToLower(strings.TrimSpace(t.Info.Severity))
	if _, ok := sevRank[t.Severity]; !ok {
		t.Severity = "info"
	}
	if t.Severity == "unknown" {
		t.Severity = "info"
	}
	t.Tags = t.Info.Tags.CSV()
	t.needOAST = strings.Contains(src, "interactsh")

	// Template variables, in file order.
	if t.Variables.Kind == yaml.MappingNode {
		c := t.Variables.Content
		for i := 0; i+1 < len(c); i += 2 {
			if c[i+1].Kind != yaml.ScalarNode {
				return skipDSL
			}
			t.vars = append(t.vars, kv{c[i].Value, c[i+1].Value})
			if !checkPlaceholders(c[i+1].Value) {
				return skipDSL
			}
		}
	}

	for _, r := range t.reqs {
		if r == nil {
			return skipEmpty
		}
		if r.Race || r.Pipeline || nodeSet(r.Signature) {
			return skipRaw
		}
		if nodeSet(r.Fuzzing) || nodeSet(r.Analyzer) {
			return skipFuzz
		}
		if len(r.Path) == 0 && len(r.Raw) == 0 {
			return skipEmpty
		}
		for _, raw := range r.Raw {
			if r.Unsafe && strings.Contains(strings.ToLower(raw), "transfer-encoding") {
				return skipRaw
			}
			if strings.Contains(raw, "@Host:") || strings.Contains(raw, "@tls-sni") {
				return skipRaw
			}
		}
		texts := append(append([]string{r.Body}, r.Path...), r.Raw...)
		for _, h := range r.Headers {
			texts = append(texts, h)
		}
		for _, s := range texts {
			if !checkPlaceholders(s) {
				return skipDSL
			}
		}
		if reason := r.loadPayloads(read); reason != "" {
			return reason
		}
		for _, m := range r.Matchers {
			if m == nil {
				return skipMatcher
			}
			if reason := m.prepare(); reason != "" {
				return reason
			}
		}
		var kept []*Extractor
		for _, e := range r.Extractors {
			if e == nil {
				continue
			}
			drop, reason := e.prepare()
			if reason != "" {
				return reason
			}
			if !drop {
				kept = append(kept, e)
			}
		}
		r.Extractors = kept
	}
	return ""
}

// checkPlaceholders reports whether every {{...}} in s is a variable name
// or an expression this engine can evaluate.
func checkPlaceholders(s string) bool {
	for _, p := range placeholders(s) {
		if identLike.MatchString(p) {
			continue
		}
		if _, err := compileExpr(p); err != nil {
			// A literal "{{...}}" that is not an expression in nuclei either
			// (an SSTI probe such as {{7*'7'}}) is fine: it is sent as is.
			if errors.Is(err, errFuncUnsupported) {
				return false
			}
		}
	}
	return true
}

func (m *Matcher) prepare() string {
	m.Type = strings.ToLower(strings.TrimSpace(m.Type))
	m.Part = strings.ToLower(strings.TrimSpace(m.Part))
	switch m.Type {
	case "word":
		for _, w := range m.Words {
			if !checkPlaceholders(w) {
				return skipDSL
			}
		}
	case "status", "size", "binary":
	case "regex":
		m.res = make([]*regexpCache, len(m.Regex))
		for i, p := range m.Regex {
			if strings.Contains(p, "{{") {
				if !checkPlaceholders(p) {
					return skipDSL
				}
				continue // compiled after interpolation
			}
			re, err := cachedRegexp(p)
			if err != nil {
				return skipMatcher
			}
			m.res[i] = re
		}
	case "dsl":
		m.dsl = make([]*expr, len(m.DSL))
		for i, d := range m.DSL {
			if strings.Contains(d, "{{") {
				if !checkPlaceholders(d) {
					return skipDSL
				}
				continue
			}
			e, err := compileExpr(d)
			if err != nil {
				return skipDSL
			}
			m.dsl[i] = e
		}
	default: // xpath and anything newer
		return skipMatcher
	}
	return ""
}

// prepare compiles the extractor. drop means it cannot run here but only
// adds detail to a finding (a non-internal xpath extractor), so the
// template still runs without it.
func (e *Extractor) prepare() (drop bool, reason string) {
	e.Type = strings.ToLower(strings.TrimSpace(e.Type))
	e.Part = strings.ToLower(strings.TrimSpace(e.Part))
	fail := func() (bool, string) {
		if e.Internal || e.Name != "" {
			return false, skipMatcher // a later request depends on it
		}
		return true, ""
	}
	switch e.Type {
	case "regex":
		for _, p := range e.Regex {
			re, err := cachedRegexp(p)
			if err != nil {
				return fail()
			}
			e.res = append(e.res, re)
		}
	case "kval":
	case "json":
		for _, j := range e.JSON {
			p, err := compileJQ(j)
			if err != nil {
				return fail()
			}
			e.jq = append(e.jq, p)
		}
	case "dsl":
		for _, d := range e.DSL {
			x, err := compileExpr(d)
			if err != nil {
				return fail()
			}
			e.dsl = append(e.dsl, x)
		}
	default:
		return fail()
	}
	return false, ""
}

// loadPayloads resolves the payloads block: inline lists, or a wordlist
// file path relative to the templates root (never outside it).
func (r *Request) loadPayloads(read readFunc) string {
	if len(r.Payloads) == 0 {
		return ""
	}
	r.payloads = map[string][]string{}
	for k, n := range r.Payloads {
		switch n.Kind {
		case yaml.SequenceNode:
			for _, c := range n.Content {
				if c.Kind == yaml.ScalarNode {
					r.payloads[k] = append(r.payloads[k], c.Value)
				}
			}
		case yaml.ScalarNode:
			lines, err := readPayloadFile(read, n.Value)
			if err != nil {
				return skipPayload
			}
			r.payloads[k] = lines
		default:
			return skipPayload
		}
	}
	return ""
}

func readPayloadFile(read readFunc, rel string) ([]string, error) {
	if read == nil {
		return nil, fs.ErrNotExist
	}
	rel = path.Clean(strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/"))
	if path.IsAbs(rel) || strings.HasPrefix(rel, "../") || rel == ".." {
		return nil, fmt.Errorf("payload path %q leaves the template library", rel)
	}
	data, err := read(rel)
	if err != nil {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() && len(out) < maxPayloadLines {
		if l := strings.TrimRight(sc.Text(), "\r"); l != "" {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

// flowTargetsExist checks that every http(...) in the flow names a block.
func (t *Template) flowTargetsExist(f []*expr) bool {
	var walk func(e *expr) bool
	walk = func(e *expr) bool {
		if e.kind == eCall && (len(e.args) != 1 || e.args[0].kind != eLit || t.flowRequest(e.args[0].val) == nil) {
			return false
		}
		for _, a := range e.args {
			if !walk(a) {
				return false
			}
		}
		return true
	}
	for _, e := range f {
		if !walk(e) {
			return false
		}
	}
	return true
}
