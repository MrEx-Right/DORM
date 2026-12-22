package nuclei

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"html"
	"io"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// dslFuncs are nuclei's DSL helper functions DORM implements. Names are
// lower-case; nuclei also spells some with and without an underscore
// (tolower / to_lower), both are listed.
var dslFuncs map[string]func(args []any) (any, error)

func init() {
	dslFuncs = map[string]func([]any) (any, error){
		"contains": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.Contains(toString(a[0]), toString(a[1])), nil
		},
		"contains_any": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			s := toString(a[0])
			for _, x := range a[1:] {
				if strings.Contains(s, toString(x)) {
					return true, nil
				}
			}
			return false, nil
		},
		"contains_all": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			s := toString(a[0])
			for _, x := range a[1:] {
				if !strings.Contains(s, toString(x)) {
					return false, nil
				}
			}
			return true, nil
		},
		"equals_any": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			for _, x := range a[1:] {
				if equalValues(a[0], x) {
					return true, nil
				}
			}
			return false, nil
		},
		"starts_with": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			s := toString(a[0])
			for _, x := range a[1:] {
				if strings.HasPrefix(s, toString(x)) {
					return true, nil
				}
			}
			return false, nil
		},
		"ends_with": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			s := toString(a[0])
			for _, x := range a[1:] {
				if strings.HasSuffix(s, toString(x)) {
					return true, nil
				}
			}
			return false, nil
		},
		"line_starts_with": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			for _, line := range strings.Split(toString(a[0]), "\n") {
				for _, x := range a[1:] {
					if strings.HasPrefix(line, toString(x)) {
						return true, nil
					}
				}
			}
			return false, nil
		},
		"line_ends_with": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			for _, line := range strings.Split(toString(a[0]), "\n") {
				line = strings.TrimRight(line, "\r")
				for _, x := range a[1:] {
					if strings.HasSuffix(line, toString(x)) {
						return true, nil
					}
				}
			}
			return false, nil
		},
		"regex": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			re, err := cachedRegexp(toString(a[0]))
			if err != nil {
				return nil, err
			}
			return re.MatchString(toString(a[1])), nil
		},
		"len": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			return float64(len(toString(a[0]))), nil
		},
		"to_lower":   unary(strings.ToLower),
		"tolower":    unary(strings.ToLower),
		"to_upper":   unary(strings.ToUpper),
		"toupper":    unary(strings.ToUpper),
		"trim_space": unary(strings.TrimSpace),
		"trim": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.Trim(toString(a[0]), toString(a[1])), nil
		},
		"trim_left": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.TrimLeft(toString(a[0]), toString(a[1])), nil
		},
		"trim_right": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.TrimRight(toString(a[0]), toString(a[1])), nil
		},
		"trim_prefix": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.TrimPrefix(toString(a[0]), toString(a[1])), nil
		},
		"trim_suffix": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			return strings.TrimSuffix(toString(a[0]), toString(a[1])), nil
		},
		"replace": func(a []any) (any, error) {
			if err := argc(a, 3); err != nil {
				return nil, err
			}
			return strings.ReplaceAll(toString(a[0]), toString(a[1]), toString(a[2])), nil
		},
		"replace_regex": func(a []any) (any, error) {
			if err := argc(a, 3); err != nil {
				return nil, err
			}
			re, err := cachedRegexp(toString(a[1]))
			if err != nil {
				return nil, err
			}
			return re.ReplaceAllString(toString(a[0]), toString(a[2])), nil
		},
		"reverse": unary(func(s string) string {
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			return string(r)
		}),
		"repeat": func(a []any) (any, error) {
			if err := argc(a, 2); err != nil {
				return nil, err
			}
			n, ok := toNumber(a[1])
			if !ok || n < 0 || n > 100000 {
				return nil, errors.New("repeat: bad count")
			}
			return strings.Repeat(toString(a[0]), int(n)), nil
		},
		"concat": func(a []any) (any, error) {
			var sb strings.Builder
			for _, x := range a {
				sb.WriteString(toString(x))
			}
			return sb.String(), nil
		},
		"join": func(a []any) (any, error) {
			if err := argcMin(a, 1); err != nil {
				return nil, err
			}
			parts := make([]string, 0, len(a)-1)
			for _, x := range a[1:] {
				parts = append(parts, toString(x))
			}
			return strings.Join(parts, toString(a[0])), nil
		},
		"substr": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			s := toString(a[0])
			start, _ := toNumber(a[1])
			end := float64(len(s))
			if len(a) > 2 {
				end, _ = toNumber(a[2])
			}
			st, en := int(start), int(end)
			if en < 0 {
				en = len(s) + en
			}
			if st < 0 || st > len(s) || en > len(s) || st > en {
				return nil, errors.New("substr: out of range")
			}
			return s[st:en], nil
		},
		"to_number": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			n, ok := toNumber(a[0])
			if !ok {
				return nil, errors.New("to_number: not a number")
			}
			return n, nil
		},
		"to_string": unary(func(s string) string { return s }),
		"dec_to_hex": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			n, ok := toNumber(a[0])
			if !ok {
				return nil, errors.New("dec_to_hex: not a number")
			}
			return strconv.FormatInt(int64(n), 16), nil
		},
		"hex_to_dec": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			v, err := strconv.ParseInt(strings.TrimPrefix(toString(a[0]), "0x"), 16, 64)
			if err != nil {
				return nil, err
			}
			return float64(v), nil
		},

		// ---- encodings ----
		"base64": unary(func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }),
		"base64_py": unary(func(s string) string {
			// Python's base64.encodebytes: a newline every 76 characters and
			// at the end — what favicon-hash (mmh3) templates are built on.
			enc := base64.StdEncoding.EncodeToString([]byte(s))
			var sb strings.Builder
			for i := 0; i < len(enc); i += 76 {
				end := i + 76
				if end > len(enc) {
					end = len(enc)
				}
				sb.WriteString(enc[i:end])
				sb.WriteByte('\n')
			}
			return sb.String()
		}),
		"base64_decode": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			s := strings.TrimSpace(toString(a[0]))
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if b, err := enc.DecodeString(s); err == nil {
					return string(b), nil
				}
			}
			return nil, errors.New("base64_decode: invalid input")
		},
		"url_encode": unary(url.QueryEscape),
		"url_decode": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			return url.QueryUnescape(toString(a[0]))
		},
		"hex_encode": unary(func(s string) string { return hex.EncodeToString([]byte(s)) }),
		"hex_decode": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			b, err := hex.DecodeString(toString(a[0]))
			return string(b), err
		},
		"html_escape":   unary(html.EscapeString),
		"html_unescape": unary(html.UnescapeString),
		"gzip": unary(func(s string) string {
			var buf bytes.Buffer
			w := gzip.NewWriter(&buf)
			_, _ = w.Write([]byte(s))
			_ = w.Close()
			return buf.String()
		}),
		"gzip_decode": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			r, err := gzip.NewReader(strings.NewReader(toString(a[0])))
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(r, 10<<20))
			return string(b), err
		},
		"zlib": unary(func(s string) string {
			var buf bytes.Buffer
			w := zlib.NewWriter(&buf)
			_, _ = w.Write([]byte(s))
			_ = w.Close()
			return buf.String()
		}),
		"zlib_decode": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			r, err := zlib.NewReader(strings.NewReader(toString(a[0])))
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(r, 10<<20))
			return string(b), err
		},

		// ---- hashes ----
		"md5":    hashFn(md5.New),
		"sha1":   hashFn(sha1.New),
		"sha256": hashFn(sha256.New),
		"sha512": hashFn(sha512.New),
		"hmac": func(a []any) (any, error) {
			if err := argc(a, 3); err != nil {
				return nil, err
			}
			var h func() hash.Hash
			switch strings.ToLower(toString(a[0])) {
			case "sha1", "sha-1":
				h = sha1.New
			case "sha256", "sha-256":
				h = sha256.New
			case "sha512", "sha-512":
				h = sha512.New
			case "md5":
				h = md5.New
			default:
				return nil, errors.New("hmac: unknown algorithm")
			}
			m := hmac.New(h, []byte(toString(a[2])))
			m.Write([]byte(toString(a[1])))
			return hex.EncodeToString(m.Sum(nil)), nil
		},
		"crc32": unary(func(s string) string { return strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(s))), 10) }),
		"mmh3":  unary(func(s string) string { return strconv.FormatInt(int64(int32(murmur3([]byte(s)))), 10) }),

		// ---- random ----
		"rand_char": func(a []any) (any, error) {
			cs := alnum
			if len(a) > 0 && toString(a[0]) != "" {
				cs = toString(a[0])
			}
			return randFrom(cs, 1), nil
		},
		"rand_base": func(a []any) (any, error) {
			if err := argcMin(a, 1); err != nil {
				return nil, err
			}
			cs := alnum
			if len(a) > 1 && toString(a[1]) != "" {
				cs = toString(a[1])
			}
			return randFrom(cs, randLen(a[0])), nil
		},
		"rand_text_alpha":        randText("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
		"rand_text_alphanumeric": randText(alnum),
		"rand_text_numeric":      randText("0123456789"),
		"rand_int": func(a []any) (any, error) {
			lo, hi := 0.0, float64(1<<31-1)
			if len(a) > 0 {
				lo, _ = toNumber(a[0])
			}
			if len(a) > 1 {
				hi, _ = toNumber(a[1])
			}
			if hi <= lo {
				return lo, nil
			}
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
			return lo + float64(n.Int64()), nil
		},
		"rand_ip": func(a []any) (any, error) {
			b := make([]byte, 4)
			_, _ = rand.Read(b)
			return fmt.Sprintf("%d.%d.%d.%d", b[0]|1, b[1], b[2], b[3]|1), nil
		},
		"unix_time": func(a []any) (any, error) {
			off := 0.0
			if len(a) > 0 {
				off, _ = toNumber(a[0])
			}
			return float64(time.Now().Unix()) + off, nil
		},
		"compare_versions": func(a []any) (any, error) {
			if err := argcMin(a, 2); err != nil {
				return nil, err
			}
			v := toString(a[0])
			for _, c := range a[1:] {
				ok, err := versionSatisfies(v, toString(c))
				if err != nil || !ok {
					return false, err
				}
			}
			return true, nil
		},
		"date_time": func(a []any) (any, error) {
			if err := argcMin(a, 1); err != nil {
				return nil, err
			}
			t := time.Now()
			if len(a) > 1 {
				n, ok := toNumber(a[1])
				if !ok {
					return nil, errors.New("date_time: bad unix time")
				}
				t = time.Unix(int64(n), 0)
			}
			return formatDateTime(toString(a[0]), t), nil
		},
		"to_unix_time": func(a []any) (any, error) {
			if err := argcMin(a, 1); err != nil {
				return nil, err
			}
			s := strings.TrimSpace(toString(a[0]))
			layouts := []string{time.RFC3339, time.RFC1123, time.RFC1123Z, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02"}
			if len(a) > 1 {
				layouts = []string{toString(a[1])}
			}
			for _, l := range layouts {
				if t, err := time.Parse(l, s); err == nil {
					return float64(t.Unix()), nil
				}
			}
			return nil, errors.New("to_unix_time: unknown date format")
		},
		"padding": func(a []any) (any, error) {
			// padding(input, pad, length[, "prefix"|"suffix"]): pad input to
			// length with pad's first byte, at the end unless told otherwise.
			if err := argcMin(a, 3); err != nil {
				return nil, err
			}
			s, pad := toString(a[0]), toString(a[1])
			n, ok := toNumber(a[2])
			if !ok || pad == "" || n > 1<<20 {
				return nil, errors.New("padding: bad arguments")
			}
			if len(s) >= int(n) {
				return s, nil
			}
			fill := strings.Repeat(pad[:1], int(n)-len(s))
			if len(a) > 3 && strings.EqualFold(toString(a[3]), "prefix") {
				return fill + s, nil
			}
			return s + fill, nil
		},
		"json_minify": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			var buf bytes.Buffer
			if err := json.Compact(&buf, []byte(toString(a[0]))); err != nil {
				return nil, err
			}
			return buf.String(), nil
		},
		"print_debug": func(a []any) (any, error) { return true, nil },
		"wait_for": func(a []any) (any, error) {
			if err := argc(a, 1); err != nil {
				return nil, err
			}
			n, _ := toNumber(a[0])
			if n > 0 && n <= 30 {
				time.Sleep(time.Duration(n * float64(time.Second)))
			}
			return true, nil
		},
	}
}

// Older spellings nuclei still accepts.
func init() {
	for alias, name := range map[string]string{
		"startswith": "starts_with", "endswith": "ends_with", "urlencode": "url_encode",
		"urldecode": "url_decode", "randbase": "rand_base", "randint": "rand_int",
		"trimprefix": "trim_prefix", "trimsuffix": "trim_suffix", "trimspace": "trim_space",
		"base64decode": "base64_decode", "hexencode": "hex_encode", "hexdecode": "hex_decode",
		"rand_base_string": "rand_base",
	} {
		dslFuncs[alias] = dslFuncs[name]
	}
}

// formatDateTime renders nuclei's date_time format: %Y %M %D %H %m %s
// (year, month, day, hour, minute, second), or a Go layout when the
// format has no % directive.
func formatDateTime(f string, t time.Time) string {
	if !strings.Contains(f, "%") {
		return t.Format(f)
	}
	return strings.NewReplacer(
		"%Y", t.Format("2006"), "%M", t.Format("01"), "%D", t.Format("02"),
		"%H", t.Format("15"), "%m", t.Format("04"), "%s", t.Format("05"),
	).Replace(f)
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func argc(a []any, n int) error {
	if len(a) != n {
		return fmt.Errorf("expected %d arguments, got %d", n, len(a))
	}
	return nil
}

func argcMin(a []any, n int) error {
	if len(a) < n {
		return fmt.Errorf("expected at least %d arguments, got %d", n, len(a))
	}
	return nil
}

func unary(f func(string) string) func([]any) (any, error) {
	return func(a []any) (any, error) {
		if err := argc(a, 1); err != nil {
			return nil, err
		}
		return f(toString(a[0])), nil
	}
}

func hashFn(h func() hash.Hash) func([]any) (any, error) {
	return unary(func(s string) string {
		x := h()
		x.Write([]byte(s))
		return hex.EncodeToString(x.Sum(nil))
	})
}

func randLen(v any) int {
	n, ok := toNumber(v)
	if !ok || n < 1 {
		return 1
	}
	if n > 4096 {
		return 4096
	}
	return int(n)
}

func randFrom(charset string, n int) string {
	b := make([]byte, n)
	for i := range b {
		k, _ := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		b[i] = charset[k.Int64()]
	}
	return string(b)
}

// randText is rand_text_*(length, optional bad chars).
func randText(charset string) func([]any) (any, error) {
	return func(a []any) (any, error) {
		n := 8
		if len(a) > 0 {
			n = randLen(a[0])
		}
		cs := charset
		if len(a) > 1 {
			for _, bad := range toString(a[1]) {
				cs = strings.ReplaceAll(cs, string(bad), "")
			}
			if cs == "" {
				cs = charset
			}
		}
		return randFrom(cs, n), nil
	}
}

// murmur3 is MurmurHash3 x86 32-bit with seed 0 (Shodan's favicon hash).
func murmur3(data []byte) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	n := len(data) / 4
	for i := 0; i < n; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	tail := data[n*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// versionSatisfies checks v against one constraint such as "< 5.4.2",
// ">=1.0" or "= 2.1" (several comma-separated constraints must all hold).
func versionSatisfies(v, constraint string) (bool, error) {
	for _, c := range strings.Split(constraint, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		op := "="
		for _, o := range []string{"<=", ">=", "!=", "==", "<", ">", "="} {
			if strings.HasPrefix(c, o) {
				op = o
				c = strings.TrimSpace(c[len(o):])
				break
			}
		}
		cmp := compareVersion(v, c)
		ok := false
		switch op {
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "!=":
			ok = cmp != 0
		default:
			ok = cmp == 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// compareVersion compares dotted versions numerically part by part
// ("5.10" > "5.9"); a non-numeric part compares as text.
func compareVersion(a, b string) int {
	a = strings.TrimPrefix(strings.TrimSpace(a), "v")
	b = strings.TrimPrefix(strings.TrimSpace(b), "v")
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		if x == "" {
			xn, xerr = 0, nil
		}
		if y == "" {
			yn, yerr = 0, nil
		}
		if xerr == nil && yerr == nil {
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
