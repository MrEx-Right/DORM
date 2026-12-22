package plugins

import (
	"DORM/models"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

type WPEnumPlugin struct{}

// wpMarkerRe matches what only WordPress pages carry: the login form's
// field names and the wp-content / wp-includes asset paths.
var wpMarkerRe = regexp.MustCompile(`(?i)(name=["']?wp-submit|id=["']?user_login|/wp-content/|/wp-includes/|wp-login\.php\?action=)`)

// wpReadmeRe matches a WordPress plugin readme.txt.
var wpReadmeRe = regexp.MustCompile(`(?mi)^===.+===\s*$|^(Stable tag|Contributors):`)

func (p *WPEnumPlugin) Name() string { return "WordPress Enumeration & CVE Radar" }

func (p *WPEnumPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}

	client := rc.Client()
	baseURL := getURL(target, "")

	resp, err := client.Get(baseURL + "/wp-login.php")
	if err != nil {
		return nil
	}
	loginBody := models.ReadBody(resp, 65536)

	if resp.StatusCode != 200 && resp.StatusCode != 403 {
		return nil
	}
	// A 200 or 403 is not WordPress by itself: a single-page app answers
	// every path with its shell. The login form must look like WordPress's,
	// or (when the login page is blocked) the home page must load WordPress
	// assets.
	if !wpMarkerRe.MatchString(loginBody) {
		home, err := client.Get(baseURL + "/")
		if err != nil || !wpMarkerRe.MatchString(models.ReadBody(home, 262144)) {
			return nil
		}
	}

	var findings []string
	highestCVSS := 0.0
	var severity string

	checkCVEs := func(product string, version string) {
		if version == "" {
			return
		}

		cves := models.SearchLocalCVEs(product, "Any")
		for _, cve := range cves {

			if isVersionVulnerable(version, cve.Description) {
				if cve.CVSS >= 7.0 {
					titleProduct := product
					if len(product) > 0 {
						titleProduct = strings.ToUpper(product[:1]) + product[1:]
					}
					findings = append(findings, fmt.Sprintf("- [%s] %s v%s (CVSS: %.1f)\n  %s", cve.ID, titleProduct, version, cve.CVSS, cve.Description))
					if cve.CVSS > highestCVSS {
						highestCVSS = cve.CVSS
					}
				}
			}
		}
	}

	wpVersion := ""
	req1, _ := http.NewRequest("GET", baseURL+"/readme.html", nil)
	resp1, err1 := client.Do(req1)

	if err1 == nil && resp1.StatusCode != 200 {
		_ = resp1.Body.Close()
	}
	if err1 == nil && resp1.StatusCode == 200 {

		bodyBytes, _ := io.ReadAll(io.LimitReader(resp1.Body, 2048))
		_ = resp1.Body.Close()

		re := regexp.MustCompile(`(?i)Version\s+([0-9\.]+)`)
		m := re.FindStringSubmatch(string(bodyBytes))

		if len(m) > 1 && strings.Contains(string(bodyBytes), "WordPress") {
			wpVersion = m[1]
			findings = append(findings, fmt.Sprintf("[+] Core: WordPress v%s (Disclosed via readme.html)", wpVersion))
			checkCVEs("wordpress", wpVersion)
		}
	}

	plugins := []string{
		"akismet", "contact-form-7", "woocommerce", "elementor",
		"revslider", "wp-file-manager", "duplicator", "updraftplus",
		"wordfence", "wp-mail-smtp", "jetpack", "yoast-seo",
	}

	// Dynamically load additional plugins if wordlist exists
	extraWp := loadWordlistFile("wordpress.fuzz.txt")
	for _, entry := range extraWp {
		if strings.HasPrefix(entry, "wp-content/plugins/") {
			parts := strings.Split(entry, "/")
			if len(parts) >= 3 && parts[2] != "" {
				plugins = append(plugins, parts[2])
			}
		}
	}

	// Deduplicate plugins
	uniquePlugins := make(map[string]bool)
	var finalPlugins []string
	for _, pl := range plugins {
		if !uniquePlugins[pl] {
			uniquePlugins[pl] = true
			finalPlugins = append(finalPlugins, pl)
		}
	}
	plugins = finalPlugins

	for _, plugin := range plugins {
		pluginURL := fmt.Sprintf("%s/wp-content/plugins/%s/readme.txt", baseURL, plugin)
		reqP, _ := http.NewRequest("GET", pluginURL, nil)
		respP, errP := client.Do(reqP)

		if errP == nil && respP.StatusCode != 200 {
			_ = respP.Body.Close()
		}
		if errP == nil && respP.StatusCode == 200 {
			bodyBytes, _ := io.ReadAll(io.LimitReader(respP.Body, 2048))
			_ = respP.Body.Close()

			// A plugin readme.txt opens with "=== Name ===" and carries
			// Contributors / Stable tag; anything else (an SPA shell, a
			// soft 404) is not the plugin.
			if !wpReadmeRe.Match(bodyBytes) {
				continue
			}

			reStable := regexp.MustCompile(`(?i)Stable tag:\s*([0-9\.]+)`)
			m := reStable.FindStringSubmatch(string(bodyBytes))

			pluginVersion := "Unknown"
			if len(m) > 1 {
				pluginVersion = m[1]
			}

			findings = append(findings, fmt.Sprintf("[+] Plugin: %s v%s", plugin, pluginVersion))

			if pluginVersion != "Unknown" {
				checkCVEs(plugin, pluginVersion)
			}
		}
	}

	if len(findings) > 0 {
		if highestCVSS >= 9.0 {
			severity = "CRITICAL"
		} else if highestCVSS >= 7.0 {
			severity = "HIGH"
		} else {
			severity = "MEDIUM"
		}

		return &models.Vulnerability{
			Target:      target,
			Name:        "WordPress Enumeration & Known CVEs",
			Severity:    severity,
			CVSS:        highestCVSS,
			Description: fmt.Sprintf("WordPress infrastructure enumeration revealed the following components and associated vulnerabilities:\n\n%s", strings.Join(findings, "\n\n")),
			Solution:    "Restrict access to readme.html, disable directory listing, and update all themes/plugins to their latest stable versions.",
			Reference:   "OWASP Vulnerable and Outdated Components",
		}
	}

	return nil
}
