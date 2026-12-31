package subreaper

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"DORM/models"
)

// subdomainWords is SubReaper's list of common subdomain labels.
//
//go:embed subdomains.txt
var subdomainWords string

// wordNames returns the word list as names under base.
func wordNames(base string) []string {
	var out []string
	for _, w := range strings.Split(subdomainWords, "\n") {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" && !strings.HasPrefix(w, "#") {
			out = append(out, w+"."+base)
		}
	}
	return out
}

// certNames returns the names under base that Certificate Transparency logs
// know: crt.sh, or Cert Spotter when crt.sh does not answer, which happens
// often. A dangling record is typically a forgotten one, and a certificate
// issued while it still worked is what is left of it in public.
func certNames(ctx context.Context, rt http.RoundTripper, base string, limit time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	client := models.NewScanClient(rt, limit*2/3, true)

	names, err := crtShNames(ctx, client, base)
	if err == nil || len(names) > 0 {
		return names, nil
	}
	names, err2 := certSpotterNames(ctx, client, base)
	if err2 != nil {
		return nil, errors.Join(err, err2)
	}
	return names, nil
}

func getJSON(ctx context.Context, client *http.Client, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return resp.Body, nil
}

func crtShNames(ctx context.Context, client *http.Client, base string) ([]string, error) {
	body, err := getJSON(ctx, client, "https://crt.sh/?q="+url.QueryEscape("%."+base)+"&output=json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return parseCrtSh(body, base)
}

// parseCrtSh reads crt.sh's answer entry by entry, so one cut off on the way
// (the scan route's size cap, the time limit) still gives the names before it.
func parseCrtSh(r io.Reader, base string) ([]string, error) {
	var names []string
	dec := json.NewDecoder(r)
	if _, err := dec.Token(); err != nil { // the opening [
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	for dec.More() {
		var e struct {
			Names string `json:"name_value"`
		}
		if err := dec.Decode(&e); err != nil {
			return underBase(names, base), fmt.Errorf("crt.sh: %w", err)
		}
		names = append(names, strings.Split(e.Names, "\n")...)
	}
	return underBase(names, base), nil
}

// certSpotterPages caps the paging; anonymous use is limited per hour.
const certSpotterPages = 5

func certSpotterNames(ctx context.Context, client *http.Client, base string) ([]string, error) {
	var names []string
	after := ""
	for page := range certSpotterPages {
		u := "https://api.certspotter.com/v1/issuances?include_subdomains=true&expand=dns_names&domain=" + url.QueryEscape(base)
		if after != "" {
			u += "&after=" + url.QueryEscape(after)
		}
		var entries []struct {
			ID    string   `json:"id"`
			Names []string `json:"dns_names"`
		}
		body, err := getJSON(ctx, client, u)
		if err == nil {
			err = json.NewDecoder(body).Decode(&entries)
			_ = body.Close()
		}
		if err != nil {
			if page > 0 {
				break // keep what the earlier pages gave
			}
			return nil, err
		}
		if len(entries) == 0 {
			break
		}
		for _, e := range entries {
			names = append(names, e.Names...)
		}
		after = entries[len(entries)-1].ID
	}
	return underBase(names, base), nil
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// underBase cleans raw names from an outside source and keeps each host name
// under base once: a certificate also lists other sites' names.
func underBase(raw []string, base string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range raw {
		n = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
		if len(n) > 253 || seen[n] || !strings.HasSuffix(n, "."+base) || !hostRe.MatchString(n) {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
