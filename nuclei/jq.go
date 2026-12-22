package nuclei

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// jqPath is the subset of jq nuclei-templates' json extractors use:
// .a.b, .a[0], .a[], .[], ."quoted key" and pipes of those (.a | .b).
// Anything else (select, map, functions) fails to compile.
type jqPath []jqStep

type jqStep struct {
	key   string
	index int
	kind  int // 0 key, 1 index, 2 iterate
}

func compileJQ(src string) (jqPath, error) {
	src = strings.TrimSpace(src)
	var path jqPath
	for _, seg := range strings.Split(src, "|") {
		seg = strings.TrimSpace(seg)
		if seg == "." {
			continue
		}
		if !strings.HasPrefix(seg, ".") {
			return nil, fmt.Errorf("unsupported jq %q", src)
		}
		i := 0
		for i < len(seg) {
			switch seg[i] {
			case '.':
				i++
				if i < len(seg) && seg[i] == '"' {
					end := strings.IndexByte(seg[i+1:], '"')
					if end < 0 {
						return nil, fmt.Errorf("unsupported jq %q", src)
					}
					path = append(path, jqStep{key: seg[i+1 : i+1+end]})
					i += end + 2
					continue
				}
				j := i
				for j < len(seg) && (seg[j] == '_' || seg[j] == '-' || seg[j] == '$' || seg[j] >= 'a' && seg[j] <= 'z' || seg[j] >= 'A' && seg[j] <= 'Z' || seg[j] >= '0' && seg[j] <= '9') {
					j++
				}
				if j > i {
					path = append(path, jqStep{key: seg[i:j]})
				}
				i = j
			case '[':
				end := strings.IndexByte(seg[i:], ']')
				if end < 0 {
					return nil, fmt.Errorf("unsupported jq %q", src)
				}
				inner := strings.TrimSpace(seg[i+1 : i+end])
				switch {
				case inner == "":
					path = append(path, jqStep{kind: 2})
				case strings.HasPrefix(inner, "\"") && strings.HasSuffix(inner, "\"") && len(inner) >= 2:
					path = append(path, jqStep{key: inner[1 : len(inner)-1]})
				default:
					n, err := strconv.Atoi(inner)
					if err != nil {
						return nil, fmt.Errorf("unsupported jq %q", src)
					}
					path = append(path, jqStep{kind: 1, index: n})
				}
				i += end + 1
			default:
				return nil, fmt.Errorf("unsupported jq %q", src)
			}
		}
	}
	return path, nil
}

// run applies the path to v and returns every result as a string
// (objects and arrays as compact JSON, as jq -c prints them).
func (p jqPath) run(v any) []string {
	cur := []any{v}
	for _, st := range p {
		var next []any
		for _, c := range cur {
			switch st.kind {
			case 0:
				if m, ok := c.(map[string]any); ok {
					if x, ok := m[st.key]; ok {
						next = append(next, x)
					}
				}
			case 1:
				if a, ok := c.([]any); ok {
					i := st.index
					if i < 0 {
						i += len(a)
					}
					if i >= 0 && i < len(a) {
						next = append(next, a[i])
					}
				}
			case 2:
				switch x := c.(type) {
				case []any:
					next = append(next, x...)
				case map[string]any:
					for _, y := range x {
						next = append(next, y)
					}
				}
			}
		}
		cur = next
	}
	out := make([]string, 0, len(cur))
	for _, c := range cur {
		switch x := c.(type) {
		case nil:
			continue
		case string:
			out = append(out, x)
		case float64:
			out = append(out, toString(x))
		case bool:
			out = append(out, strconv.FormatBool(x))
		default:
			b, _ := json.Marshal(x)
			out = append(out, string(b))
		}
	}
	return out
}
