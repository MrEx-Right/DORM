package nuclei

import (
	"errors"
	"regexp"
	"strings"
)

// ==========================================
// {{...}} PLACEHOLDERS
// ==========================================
//
// nuclei replaces {{name}} with a variable and evaluates any other
// {{...}} as a DSL expression, innermost first, so
// {{base64("{{username}}:{{password}}")}} works. A placeholder that still
// names an unknown variable leaves the request unsendable: nuclei skips
// such a request instead of sending the literal braces, and so does DORM.

var errUnresolved = errors.New("unresolved template variable")

// identLike is a bare variable name, including nuclei's hyphenated
// built-ins such as interactsh-url.
var identLike = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_\-]*$`)

// vars is one interpolation scope: names to values.
type vars map[string]string

func (v vars) env() env {
	return func(name string) (any, bool) {
		s, ok := v[name]
		if !ok {
			return nil, false
		}
		return s, true
	}
}

// clone copies v so a payload combination does not leak into the next.
func (v vars) clone() vars {
	out := make(vars, len(v)+8)
	for k, x := range v {
		out[k] = x
	}
	return out
}

// interpolate resolves every {{...}} in s against v.
func interpolate(s string, v vars) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	e := v.env()
	unresolved := false
	// Innermost first: each pass resolves the placeholders that contain no
	// other placeholder. A value that itself holds {{...}} (a payload such
	// as "{{randstr}}") is resolved on a later pass. Bounded so a value
	// that expands to itself cannot loop.
	for pass := 0; pass < 8 && strings.Contains(s, "{{"); pass++ {
		var sb strings.Builder
		changed := false
		rest := s
		for {
			end := strings.Index(rest, "}}")
			if end < 0 {
				sb.WriteString(rest)
				break
			}
			start := strings.LastIndex(rest[:end], "{{")
			if start < 0 {
				sb.WriteString(rest[:end+2])
				rest = rest[end+2:]
				continue
			}
			inner := rest[start+2 : end]
			sb.WriteString(rest[:start])
			rest = rest[end+2:]

			name := strings.TrimSpace(inner)
			if val, ok := v[name]; ok && identLike.MatchString(name) {
				sb.WriteString(val)
				changed = true
				continue
			}
			if identLike.MatchString(name) {
				// An unknown bare name: nuclei leaves the request unsent.
				unresolved = true
				sb.WriteString("{{" + inner + "}}")
				continue
			}
			ex, err := compileExpr(name)
			if err != nil {
				// Not an expression at all (a literal "{{" in a payload such
				// as an Angular/Jinja template string): kept as written.
				sb.WriteString("{{" + inner + "}}")
				continue
			}
			out, err := ex.eval(e)
			if err != nil {
				if errors.Is(err, errUnknownVar) {
					unresolved = true
				}
				sb.WriteString("{{" + inner + "}}")
				continue
			}
			sb.WriteString(toString(out))
			changed = true
		}
		s = sb.String()
		if !changed {
			break
		}
	}
	if unresolved {
		return s, errUnresolved
	}
	return s, nil
}

// placeholders returns the contents of every {{...}} in s, innermost
// first, for load-time checks.
func placeholders(s string) []string {
	var out []string
	for strings.Contains(s, "{{") {
		end := strings.Index(s, "}}")
		if end < 0 {
			break
		}
		start := strings.LastIndex(s[:end], "{{")
		if start < 0 {
			s = s[end+2:]
			continue
		}
		out = append(out, strings.TrimSpace(s[start+2:end]))
		s = s[:start] + "x" + s[end+2:]
	}
	return out
}
