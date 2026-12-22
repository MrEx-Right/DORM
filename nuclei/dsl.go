package nuclei

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// ==========================================
// DSL: nuclei's expression language
// ==========================================
//
// nuclei evaluates dsl matchers, dsl extractors, variables and {{...}}
// placeholders with govaluate plus its own helper functions. This is the
// subset nuclei-templates actually uses: literals, variables, function
// calls, ! - unary, * / %, + -, comparisons, =~ !~, && ||, ?: and
// parentheses. A template that calls a function not in dslFuncs is not
// loaded (see compileExpr's error), so an expression never half-runs.

var (
	errUnknownVar      = errors.New("unknown variable")
	errFuncUnsupported = errors.New("unsupported DSL function")
)

type exprKind int

const (
	eLit exprKind = iota
	eVar
	eUnary
	eBinary
	eCall
	eTernary
)

type expr struct {
	kind exprKind
	val  any    // eLit
	name string // eVar, eCall; operator for eUnary/eBinary
	args []*expr
}

// ---- tokenizer ----

type tokKind int

const (
	tEOF tokKind = iota
	tNum
	tStr
	tIdent
	tOp
	tLParen
	tRParen
	tComma
)

type token struct {
	kind tokKind
	s    string
	n    float64
}

var twoCharOps = []string{"&&", "||", "==", "!=", "<=", ">=", "=~", "!~"}

func tokenize(src string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, token{kind: tLParen})
			i++
		case c == ')':
			toks = append(toks, token{kind: tRParen})
			i++
		case c == ',':
			toks = append(toks, token{kind: tComma})
			i++
		case c == '"' || c == '\'' || c == '`':
			q := c
			var sb strings.Builder
			i++
			closed := false
			for i < len(src) {
				ch := src[i]
				if ch == '\\' && q != '`' && i+1 < len(src) {
					nx := src[i+1]
					switch nx {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case '\\', '\'', '"':
						sb.WriteByte(nx)
					default:
						// govaluate keeps unknown escapes as written (regex patterns).
						sb.WriteByte('\\')
						sb.WriteByte(nx)
					}
					i += 2
					continue
				}
				if ch == q {
					closed = true
					i++
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string in %q", src)
			}
			toks = append(toks, token{kind: tStr, s: sb.String()})
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9'):
			j := i
			if c == '0' && i+1 < len(src) && (src[i+1] == 'x' || src[i+1] == 'X') {
				j += 2
				for j < len(src) && strings.IndexByte("0123456789abcdefABCDEF", src[j]) >= 0 {
					j++
				}
				v, err := strconv.ParseInt(src[i+2:j], 16, 64)
				if err != nil {
					return nil, err
				}
				toks = append(toks, token{kind: tNum, n: float64(v)})
				i = j
				continue
			}
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.') {
				j++
			}
			v, err := strconv.ParseFloat(src[i:j], 64)
			if err != nil {
				return nil, err
			}
			toks = append(toks, token{kind: tNum, n: v})
			i = j
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			toks = append(toks, token{kind: tIdent, s: src[i:j]})
			i = j
		default:
			if i+1 < len(src) {
				two := src[i : i+2]
				matched := false
				for _, op := range twoCharOps {
					if two == op {
						toks = append(toks, token{kind: tOp, s: op})
						i += 2
						matched = true
						break
					}
				}
				if matched {
					continue
				}
			}
			if strings.IndexByte("+-*/%<>!?:", c) >= 0 {
				toks = append(toks, token{kind: tOp, s: string(c)})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected %q in %q", c, src)
		}
	}
	return append(toks, token{kind: tEOF}), nil
}

// ---- parser (precedence climbing) ----

type parser struct {
	toks []token
	pos  int
	flow bool // a flow: line, where http(N) is the only function
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token { t := p.toks[p.pos]; p.pos++; return t }

func (p *parser) isOp(s string) bool {
	t := p.peek()
	return t.kind == tOp && t.s == s
}

var precedence = map[string]int{
	"||": 1, "&&": 2,
	"==": 3, "!=": 3, "=~": 3, "!~": 3,
	"<": 4, "<=": 4, ">": 4, ">=": 4,
	"+": 5, "-": 5,
	"*": 6, "/": 6, "%": 6,
}

func (p *parser) parseExpr() (*expr, error) {
	cond, err := p.parseBinary(1)
	if err != nil {
		return nil, err
	}
	if p.isOp("?") {
		p.next()
		a, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if !p.isOp(":") {
			return nil, errors.New("expected ':' in ternary")
		}
		p.next()
		b, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return &expr{kind: eTernary, args: []*expr{cond, a, b}}, nil
	}
	return cond, nil
}

func (p *parser) parseBinary(minPrec int) (*expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		if t.kind != tOp {
			return left, nil
		}
		prec, ok := precedence[t.s]
		if !ok || prec < minPrec {
			return left, nil
		}
		p.next()
		right, err := p.parseBinary(prec + 1)
		if err != nil {
			return nil, err
		}
		left = &expr{kind: eBinary, name: t.s, args: []*expr{left, right}}
	}
}

func (p *parser) parseUnary() (*expr, error) {
	if p.isOp("!") || p.isOp("-") {
		op := p.next().s
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &expr{kind: eUnary, name: op, args: []*expr{x}}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (*expr, error) {
	t := p.next()
	switch t.kind {
	case tNum:
		return &expr{kind: eLit, val: t.n}, nil
	case tStr:
		return &expr{kind: eLit, val: t.s}, nil
	case tLParen:
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.next().kind != tRParen {
			return nil, errors.New("expected ')'")
		}
		return e, nil
	case tIdent:
		switch t.s {
		case "true":
			return &expr{kind: eLit, val: true}, nil
		case "false":
			return &expr{kind: eLit, val: false}, nil
		}
		if p.peek().kind == tLParen {
			p.next()
			name := strings.ToLower(t.s)
			if p.flow {
				if name != "http" {
					return nil, fmt.Errorf("%w %s() in flow", errFuncUnsupported, t.s)
				}
			} else if _, ok := dslFuncs[name]; !ok {
				return nil, fmt.Errorf("%w %s()", errFuncUnsupported, t.s)
			}
			var args []*expr
			if p.peek().kind == tRParen {
				p.next()
				return &expr{kind: eCall, name: name}, nil
			}
			for {
				a, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				args = append(args, a)
				nt := p.next()
				if nt.kind == tRParen {
					break
				}
				if nt.kind != tComma {
					return nil, errors.New("expected ',' or ')' in call")
				}
			}
			return &expr{kind: eCall, name: name, args: args}, nil
		}
		return &expr{kind: eVar, name: t.s}, nil
	}
	return nil, fmt.Errorf("unexpected token in expression")
}

var exprCache sync.Map // source -> *expr

// compileExpr parses src once; an error means the template cannot run here.
func compileExpr(src string) (*expr, error) {
	if e, ok := exprCache.Load(src); ok {
		return e.(*expr), nil
	}
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	e, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tEOF {
		return nil, fmt.Errorf("trailing input in %q", src)
	}
	exprCache.Store(src, e)
	return e, nil
}

// compileFlow parses a template's flow: line, statements separated by ';'.
func compileFlow(src string) ([]*expr, error) {
	var out []*expr
	for _, st := range strings.Split(src, ";") {
		if strings.TrimSpace(st) == "" {
			continue
		}
		toks, err := tokenize(st)
		if err != nil {
			return nil, err
		}
		p := &parser{toks: toks, flow: true}
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tEOF {
			return nil, fmt.Errorf("trailing input in flow %q", src)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("empty flow")
	}
	return out, nil
}

// ---- evaluation ----

// env resolves a variable name; ok=false means it does not exist.
type env func(name string) (any, bool)

func (e *expr) eval(vars env) (any, error) {
	switch e.kind {
	case eLit:
		return e.val, nil
	case eVar:
		if v, ok := vars(e.name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("%w %s", errUnknownVar, e.name)
	case eUnary:
		x, err := e.args[0].eval(vars)
		if err != nil {
			return nil, err
		}
		if e.name == "!" {
			return !truthy(x), nil
		}
		n, ok := x.(float64)
		if !ok {
			return nil, fmt.Errorf("cannot negate %v", x)
		}
		return -n, nil
	case eTernary:
		c, err := e.args[0].eval(vars)
		if err != nil {
			return nil, err
		}
		if truthy(c) {
			return e.args[1].eval(vars)
		}
		return e.args[2].eval(vars)
	case eCall:
		args := make([]any, len(e.args))
		for i, a := range e.args {
			v, err := a.eval(vars)
			if err != nil {
				return nil, err
			}
			args[i] = v
		}
		return dslFuncs[e.name](args)
	case eBinary:
		// Short-circuit, as govaluate does.
		if e.name == "&&" || e.name == "||" {
			l, err := e.args[0].eval(vars)
			if err != nil {
				return nil, err
			}
			if e.name == "&&" && !truthy(l) {
				return false, nil
			}
			if e.name == "||" && truthy(l) {
				return true, nil
			}
			r, err := e.args[1].eval(vars)
			if err != nil {
				return nil, err
			}
			return truthy(r), nil
		}
		l, err := e.args[0].eval(vars)
		if err != nil {
			return nil, err
		}
		r, err := e.args[1].eval(vars)
		if err != nil {
			return nil, err
		}
		return binaryOp(e.name, l, r)
	}
	return nil, errors.New("bad expression")
}

func binaryOp(op string, l, r any) (any, error) {
	switch op {
	case "==":
		return equalValues(l, r), nil
	case "!=":
		return !equalValues(l, r), nil
	case "=~", "!~":
		re, err := cachedRegexp(toString(r))
		if err != nil {
			return nil, err
		}
		m := re.MatchString(toString(l))
		if op == "!~" {
			m = !m
		}
		return m, nil
	case "+":
		ln, lok := l.(float64)
		rn, rok := r.(float64)
		if lok && rok {
			return ln + rn, nil
		}
		return toString(l) + toString(r), nil
	case "<", "<=", ">", ">=":
		ln, lok := toNumber(l)
		rn, rok := toNumber(r)
		if lok && rok {
			switch op {
			case "<":
				return ln < rn, nil
			case "<=":
				return ln <= rn, nil
			case ">":
				return ln > rn, nil
			default:
				return ln >= rn, nil
			}
		}
		ls, rs := toString(l), toString(r)
		switch op {
		case "<":
			return ls < rs, nil
		case "<=":
			return ls <= rs, nil
		case ">":
			return ls > rs, nil
		default:
			return ls >= rs, nil
		}
	case "-", "*", "/", "%":
		// As govaluate: arithmetic takes numbers, not numeric strings.
		// {{2288*'9876'}} is a CSTI payload nuclei sends as written, not
		// 22596288 (which any page echoing the query would then "match").
		ln, lok := l.(float64)
		rn, rok := r.(float64)
		if !lok || !rok {
			return nil, fmt.Errorf("non-numeric operand for %s", op)
		}
		switch op {
		case "-":
			return ln - rn, nil
		case "*":
			return ln * rn, nil
		case "/":
			if rn == 0 {
				return nil, errors.New("division by zero")
			}
			return ln / rn, nil
		default:
			if rn == 0 {
				return nil, errors.New("modulo by zero")
			}
			return math.Mod(ln, rn), nil
		}
	}
	return nil, fmt.Errorf("unknown operator %s", op)
}

func equalValues(l, r any) bool {
	if lb, ok := l.(bool); ok {
		if rb, ok := r.(bool); ok {
			return lb == rb
		}
	}
	_, lnum := l.(float64)
	_, rnum := r.(float64)
	if lnum || rnum {
		ln, lok := toNumber(l)
		rn, rok := toNumber(r)
		if lok && rok {
			return ln == rn
		}
	}
	return toString(l) == toString(r)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != "" && x != "false"
	case nil:
		return false
	}
	return true
}

func toNumber(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

// ---- regexp cache ----

type regexpCache = regexp.Regexp

var reCache sync.Map

func cachedRegexp(p string) (*regexp.Regexp, error) {
	if re, ok := reCache.Load(p); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	reCache.Store(p, re)
	return re, nil
}
