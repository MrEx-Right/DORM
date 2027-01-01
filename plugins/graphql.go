package plugins

import (
	"DORM/models"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// 32. GRAPHQL
//
// Finds the endpoint, then asks what it gives away (the schema, by
// introspection or by "did you mean") and what it lets one request do:
// mutations a foreign page can send, many operations at once, queries nested
// without end. None of the questions reads or changes data, and none is
// expensive to answer.
type GraphQLPlugin struct{}

func (p *GraphQLPlugin) Name() string { return "GraphQL Security (Schema / Batching / CSRF)" }

const (
	gqlBatch   = 10
	gqlAliases = 100
	gqlDepth   = 30
)

var gqlPathRe = regexp.MustCompile(`(?i)graphql|/gql\b`)

// gqlAnswer is a GraphQL response.
type gqlAnswer struct {
	Data   map[string]json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func (a gqlAnswer) typename() string {
	var s string
	_ = json.Unmarshal(a.Data["__typename"], &s)
	return s
}

type gqlClient struct {
	rc *models.RunContext
	c  *http.Client
	u  string
}

func (g gqlClient) send(method, u, contentType, body string) (status int, answer string) {
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		return 0, ""
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := g.c.Do(req)
	if err != nil {
		return 0, ""
	}
	return resp.StatusCode, readBody(resp, 6<<20)
}

func (g gqlClient) query(q string) gqlAnswer {
	b, _ := json.Marshal(map[string]string{"query": q})
	_, body := g.send(http.MethodPost, g.u, "application/json", string(b))
	return parseGQL(body)
}

func parseGQL(body string) gqlAnswer {
	var a gqlAnswer
	_ = json.Unmarshal([]byte(body), &a)
	return a
}

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

func (r *gqlTypeRef) named() *gqlTypeRef {
	for r != nil && r.OfType != nil {
		r = r.OfType
	}
	return r
}

type gqlField struct {
	Name string `json:"name"`
	Args []struct {
		DefaultValue *string    `json:"defaultValue"`
		Type         gqlTypeRef `json:"type"`
	} `json:"args"`
	Type gqlTypeRef `json:"type"`
}

type gqlSchema struct {
	QueryType    *struct{ Name string } `json:"queryType"`
	MutationType *struct{ Name string } `json:"mutationType"`
	Types        []struct {
		Name   string     `json:"name"`
		Fields []gqlField `json:"fields"`
	} `json:"types"`
}

func (g gqlClient) schema() *gqlSchema {
	const full = `{__schema{queryType{name} mutationType{name} types{name fields{name args{defaultValue type{kind}} type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}`
	for _, q := range []string{full, `{__schema{types{name}}}`} {
		var s gqlSchema
		if raw := g.query(q).Data["__schema"]; json.Unmarshal(raw, &s) == nil && len(s.Types) > 0 {
			return &s
		}
	}
	return nil
}

func (p *GraphQLPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}
	var eps []string
	add := func(u string) {
		if !slices.Contains(eps, u) && len(eps) < 20 {
			eps = append(eps, u)
		}
	}
	if known, ok := models.SharedData.Load(models.KeyPrefixEndpoints + target.IP); ok {
		for _, ep := range known.([]models.Endpoint) {
			if u, err := url.Parse(ep.URL); err == nil && gqlPathRe.MatchString(u.Path) {
				u.RawQuery = ""
				add(u.String())
			}
		}
	}
	for _, path := range []string{"/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/api/v1/graphql", "/query", "/gql", "/api/gql", "/graphql/console", "/api"} {
		add(getURL(target, path))
	}
	return rc.First(len(eps), func(i int) *models.Vulnerability {
		return checkGraphQL(gqlClient{rc, models.AsksOnlyClient(rc.NoRedirectClient()), eps[i]}, target)
	})
}

// checkGraphQL runs every question against one address; nil when it is not
// GraphQL or has nothing to report.
func checkGraphQL(g gqlClient, target models.ScanTarget) *models.Vulnerability {
	speaks := g.query("{__typename}").typename() != ""
	schema := g.schema()
	if !speaks && schema == nil {
		return nil
	}

	type issue struct {
		severity, name string
		cvss           float64
		text, fix      string
	}
	var issues []issue

	if schema != nil {
		var names []string
		for _, t := range schema.Types {
			if !strings.HasPrefix(t.Name, "__") {
				names = append(names, t.Name)
			}
		}
		issues = append(issues, issue{"MEDIUM", "GraphQL Introspection Enabled", 5.0,
			fmt.Sprintf("Introspection is on: anyone can download the schema (%d types: %s).", len(names), strings.Join(names[:min(len(names), 20)], ", ")),
			"Turn introspection off in production."})
	}

	if speaks {
		if how := g.crossSiteMutation(); how != "" {
			issues = append(issues, issue{"MEDIUM", "GraphQL Mutations Open to CSRF", 5.4,
				"The endpoint runs a mutation sent as " + how + ". A page on another site can send such a request without the browser asking first, so if the API logs users in by cookie, that page can act in their name.",
				"Accept mutations as POST with Content-Type application/json only, or ask for a custom header."})
		}
		if schema == nil {
			if names := g.suggestions(); len(names) > 0 {
				issues = append(issues, issue{"LOW", "GraphQL Field Suggestions Reveal the Schema", 3.1,
					"Introspection is off, but errors suggest real field names (\"did you mean\"): " + strings.Join(names, ", ") + ". With a word list the schema can be put together from them.",
					"Turn field suggestions off in production."})
			}
		}
		if g.batches() {
			issues = append(issues, issue{"LOW", "GraphQL Has No Request Limits", 3.7,
				fmt.Sprintf("One HTTP request can carry many operations (a list of %d was answered in full). A limit on requests, such as the one on login attempts, counts them as one.", gqlBatch),
				"Limit or turn off batching."})
		}
		if g.aliases() {
			issues = append(issues, issue{"LOW", "GraphQL Has No Request Limits", 3.7,
				fmt.Sprintf("One query can ask for the same field %d times under different names (aliases). A login or code check can be tried that often per request.", gqlAliases),
				"Limit the aliases or the cost of a query."})
		}
		if path := g.deepQuery(schema); path != "" {
			issues = append(issues, issue{"LOW", "GraphQL Has No Request Limits", 3.7,
				fmt.Sprintf("A query nested %d levels deep is accepted (%s ...). The test skipped the fields, but a real one multiplies the work at every level and can bring the server down.", gqlDepth, path),
				"Set a limit on query depth or cost."})
		}
	}
	if len(issues) == 0 {
		return nil
	}

	top := issues[0]
	var text, fixes []string
	for _, is := range issues {
		if is.cvss > top.cvss {
			top = is
		}
		text = append(text, "• "+is.text)
		fixes = append(fixes, is.fix)
	}
	if schema != nil {
		top.name = issues[0].name // the best-known name for the finding as a whole
	}
	return &models.Vulnerability{
		Target: target, Name: top.name, Severity: top.severity, CVSS: top.cvss,
		Description: "Endpoint: " + g.u + "\n\n" + strings.Join(text, "\n"),
		Solution:    strings.Join(fixes, " "),
		Reference:   "OWASP GraphQL Cheat Sheet / CWE-770 / CWE-352",
	}
}

// crossSiteMutation sends "mutation{__typename}", which changes nothing, in
// the ways a foreign page may use without a preflight request, and returns
// the first one the server runs.
func (g gqlClient) crossSiteMutation() string {
	const q = "mutation{__typename}"
	isMutation := func(status int, body string) bool {
		name := parseGQL(body).typename()
		// The name of the root type tells that the mutation ran, not a
		// default query.
		return status == http.StatusOK && name != "" && name != g.query("{__typename}").typename()
	}
	sep := "?"
	if strings.Contains(g.u, "?") {
		sep = "&"
	}
	if isMutation(g.send(http.MethodGet, g.u+sep+"query="+url.QueryEscape(q), "", "")) {
		return "a GET request"
	}
	if isMutation(g.send(http.MethodPost, g.u, "application/x-www-form-urlencoded", "query="+url.QueryEscape(q))) {
		return "an HTML form (application/x-www-form-urlencoded)"
	}
	if isMutation(g.send(http.MethodPost, g.u, "text/plain", `{"query":"`+q+`"}`)) {
		return "text/plain"
	}
	return ""
}

var didYouMeanRe = regexp.MustCompile(`(?i)did you mean ([^?]+)\?`)
var quotedNameRe = regexp.MustCompile(`["'` + "`" + `](\w+)["'` + "`" + `]`)

// suggestions asks for misspelt common fields and returns the real names the
// errors give away.
func (g gqlClient) suggestions() []string {
	var out []string
	for _, e := range g.query("{usr usres prodct prodcts ordr ordrs accont custmer serch curentUser viewr nod}").Errors {
		for _, m := range didYouMeanRe.FindAllStringSubmatch(e.Message, -1) {
			for _, n := range quotedNameRe.FindAllStringSubmatch(m[1], -1) {
				if !slices.Contains(out, n[1]) {
					out = append(out, n[1])
				}
			}
		}
	}
	return out
}

func (g gqlClient) batches() bool {
	ops := make([]map[string]string, gqlBatch)
	for i := range ops {
		ops[i] = map[string]string{"query": "{__typename}"}
	}
	b, _ := json.Marshal(ops)
	_, body := g.send(http.MethodPost, g.u, "application/json", string(b))
	var answers []gqlAnswer
	if json.Unmarshal([]byte(body), &answers) != nil || len(answers) != gqlBatch {
		return false
	}
	return !slices.ContainsFunc(answers, func(a gqlAnswer) bool { return a.typename() == "" })
}

func (g gqlClient) aliases() bool {
	var q strings.Builder
	for i := range gqlAliases {
		fmt.Fprintf(&q, "a%d:__typename ", i)
	}
	a := g.query("{" + q.String() + "}")
	return len(a.Data) == gqlAliases && len(a.Errors) == 0
}

// deepQuery sends a query nested gqlDepth levels deep and returns its start
// when the server accepts it. @include(if:false) on the first field makes the
// server check the query without running any of it.
func (g gqlClient) deepQuery(s *gqlSchema) string {
	if s == nil || s.QueryType == nil {
		return ""
	}
	fields := map[string][]gqlField{}
	for _, t := range s.Types {
		fields[t.Name] = t.Fields
	}
	needsArg := func(f gqlField) bool {
		for _, a := range f.Args {
			if a.Type.Kind == "NON_NULL" && a.DefaultValue == nil {
				return true
			}
		}
		return false
	}
	// cycle is the shortest way from type t back to itself.
	cycle := func(t string) []string {
		type step struct {
			at   string
			path []string
		}
		queue, seen := []step{{t, nil}}, map[string]bool{}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if len(cur.path) > 6 {
				return nil
			}
			for _, f := range fields[cur.at] {
				to := f.Type.named()
				if needsArg(f) || to == nil || len(fields[to.Name]) == 0 {
					continue
				}
				path := append(slices.Clone(cur.path), f.Name)
				if to.Name == t {
					return path
				}
				if !seen[to.Name] {
					seen[to.Name] = true
					queue = append(queue, step{to.Name, path})
				}
			}
		}
		return nil
	}
	for _, root := range fields[s.QueryType.Name] {
		to := root.Type.named()
		if needsArg(root) || to == nil || len(fields[to.Name]) == 0 {
			continue
		}
		loop := cycle(to.Name)
		if len(loop) == 0 {
			continue
		}
		nested := func(depth int) string {
			depth = max(1, depth/len(loop)) * len(loop)
			var q strings.Builder
			q.WriteString("{__typename " + root.Name + " @include(if:false)")
			for i := range depth {
				q.WriteString("{" + loop[i%len(loop)])
			}
			q.WriteString("{__typename}" + strings.Repeat("}", depth) + "}")
			return q.String()
		}
		accepted := func(q string) bool {
			a := g.query(q)
			return a.typename() != "" && len(a.Errors) == 0
		}
		if accepted(nested(1)) && accepted(nested(gqlDepth)) {
			return root.Name + " > " + strings.Join(append(slices.Clone(loop), loop[0]), " > ")
		}
		return ""
	}
	return ""
}
