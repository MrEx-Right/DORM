package subreaper

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"DORM/models"
)

// status is whether a provider lets a stranger claim an abandoned name, as
// https://github.com/EdOverflow/can-i-take-over-xyz classifies it.
type status int

const (
	vulnerable status = iota
	edgeCase          // only in some configurations
	notVulnerable
)

const takeoverList = "https://github.com/EdOverflow/can-i-take-over-xyz"

// header is a response header the provider sends; value "" means any.
type header struct{ name, value string }

// provider is one cloud service: how its CNAME targets look, what its answers
// look like, and how to check that a name on it is free.
type provider struct {
	name     string
	status   status
	suffixes []string       // CNAME targets: ".x.com" = names under x.com, "a.x.com" = that name too
	pattern  *regexp.Regexp // CNAME targets no suffix describes
	headers  []header
	unused   []string // text on its page for a name nobody has claimed
	claim    claimCheck
	doc      string // "" = takeoverList
}

func (p *provider) matches(cname string) bool {
	for _, s := range p.suffixes {
		if strings.HasSuffix(cname, "."+strings.TrimPrefix(s, ".")) || cname == s {
			return true
		}
	}
	return p.pattern != nil && p.pattern.MatchString(cname)
}

// providerFor returns the provider a CNAME target belongs to, or nil.
func providerFor(cname string) *provider {
	for i := range providers {
		if providers[i].matches(cname) {
			return &providers[i]
		}
	}
	return nil
}

// claimCheck reports whether anyone could register the resource host's CNAME
// target cname names. A network failure is an error, never "free".
type claimCheck func(ctx context.Context, s *scan, host, cname string) (bool, error)

// freeWhenGone is the check for providers whose names stop resolving when
// they are released, under suffixes where anyone can register any name.
func freeWhenGone(suffixes ...string) claimCheck {
	return func(ctx context.Context, s *scan, _, cname string) (bool, error) {
		for _, suf := range suffixes {
			if strings.HasSuffix(cname, suf) {
				return s.dns.gone(ctx, cname), nil
			}
		}
		return false, nil
	}
}

// freeWhenPageSays is the check for providers whose DNS answers for every
// name: the target itself must show the page for an unclaimed name.
func freeWhenPageSays(markers ...string) claimCheck {
	return func(ctx context.Context, s *scan, _, cname string) (bool, error) {
		var lastErr error
		for _, scheme := range []string{"https://", "http://"} {
			p, err := s.fetch(ctx, scheme+cname+"/")
			if err != nil {
				lastErr = err
				continue
			}
			for _, m := range markers {
				if strings.Contains(p.body, m) {
					return true, nil
				}
			}
			return false, nil
		}
		return false, lastErr
	}
}

// s3Claim asks S3 for the bucket. S3 picks the bucket by the Host header, so
// the one to look for is named like the subdomain, whatever bucket name the
// CNAME target carries.
func s3Claim(ctx context.Context, s *scan, host, _ string) (bool, error) {
	p, err := s.fetch(ctx, "https://s3.amazonaws.com/"+host+"/")
	if err != nil {
		return false, err
	}
	return p.status == http.StatusNotFound && strings.Contains(p.body, "NoSuchBucket"), nil
}

// githubClaim checks whether the account behind <account>.github.io exists: a
// missing one can be registered by anyone.
func githubClaim(ctx context.Context, s *scan, _, cname string) (bool, error) {
	user := strings.TrimSuffix(cname, ".github.io")
	if user == cname || strings.Contains(user, ".") {
		return false, nil
	}
	p, err := s.fetch(ctx, "https://api.github.com/users/"+user)
	if err != nil {
		return false, err
	}
	switch p.status {
	case http.StatusNotFound:
		return true, nil
	case http.StatusOK:
		return false, nil
	}
	return false, fmt.Errorf("GitHub API: HTTP %d", p.status) // rate limit
}

// herokuClaim: app names under herokuapp.com can be registered again;
// herokudns.com targets are random and bound to an account.
func herokuClaim(ctx context.Context, s *scan, host, cname string) (bool, error) {
	if !strings.HasSuffix(cname, ".herokuapp.com") {
		return false, nil
	}
	return freeWhenPageSays("no-such-app", "No such app")(ctx, s, host, cname)
}

// page is what one HTTP request brought back.
type page struct {
	status int
	header http.Header
	body   string
}

const maxPage = 64 << 10

// fetch loads u on the scan route without the scan's login: an abandoned
// subdomain may already belong to somebody else. Redirects are followed on
// the same host only (http to https); another host's page says nothing about
// this one.
func (s *scan) fetch(ctx context.Context, u string) (*page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.web.Do(req)
	if err != nil {
		return nil, err
	}
	p := &page{status: resp.StatusCode, header: resp.Header}
	p.body = models.ReadBody(resp, maxPage)
	return p, nil
}

// providers is SubReaper's provider list. Order matters where two entries
// match one target: the first one wins.
var providers = []provider{
	// ── Names with a random part, which nobody else can register again ──
	{name: "Azure (unique host name)", status: notVulnerable,
		pattern: regexp.MustCompile(`(-[a-z0-9]{16}\.[a-z0-9]+-\d+\.azurewebsites\.net|\.z\d+\.azurefd\.net)$`)},
	{name: "AWS Elastic Beanstalk (generated name)", status: notVulnerable,
		pattern: regexp.MustCompile(`\.eba-[a-z0-9]+\.[a-z0-9-]+\.elasticbeanstalk\.com$`)},

	// ── AWS ──
	{name: "AWS S3", status: vulnerable,
		pattern: regexp.MustCompile(`(^|\.)(s3|s3-website|s3-external-1)([.-][a-z0-9-]+)?(\.dualstack)?(\.[a-z0-9-]+)?\.amazonaws\.com$`),
		headers: []header{{"x-amz-request-id", ""}, {"x-amz-id-2", ""}, {"server", "AmazonS3"}},
		unused:  []string{"NoSuchBucket", "The specified bucket does not exist"},
		claim:   s3Claim, doc: "https://hackerone.com/reports/207477"},
	{name: "AWS Elastic Beanstalk", status: vulnerable, suffixes: []string{".elasticbeanstalk.com"},
		claim: freeWhenGone(".elasticbeanstalk.com")},
	{name: "AWS CloudFront", status: notVulnerable, suffixes: []string{".cloudfront.net"}},

	// ── Azure ──
	{name: "Microsoft Azure", status: vulnerable,
		suffixes: []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
			".blob.core.windows.net", ".azure-api.net", ".azurehdinsight.net", ".azurecontainer.io",
			".database.windows.net", ".azuredatalakestore.net", ".search.windows.net", ".redis.cache.windows.net",
			".servicebus.windows.net", ".visualstudio.com", ".azurefd.net"},
		headers: []header{{"x-ms-request-id", ""}, {"x-ms-version", ""}},
		unused:  []string{"404 Web Site not found"},
		claim: freeWhenGone(".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
			".blob.core.windows.net", ".azure-api.net", ".azurecontainer.io", ".azurefd.net")},

	// ── Hosting ──
	{name: "GitHub Pages", status: edgeCase, suffixes: []string{".github.io"},
		headers: []header{{"server", "GitHub.com"}, {"x-github-request-id", ""}},
		unused:  []string{"There isn't a GitHub Pages site here"}, claim: githubClaim},
	{name: "Heroku", status: edgeCase, suffixes: []string{".herokuapp.com", ".herokussl.com", ".herokudns.com"},
		headers: []header{{"via", "heroku"}, {"x-heroku-error-id", ""}},
		unused:  []string{"No such app", "herokucdn.com/error-pages/no-such-app.html"}, claim: herokuClaim},
	{name: "Netlify", status: edgeCase, suffixes: []string{".netlify.app", ".netlify.com"},
		headers: []header{{"server", "Netlify"}, {"x-nf-request-id", ""}},
		unused:  []string{"Not Found - Request ID"}, claim: freeWhenPageSays("Not Found - Request ID")},
	{name: "Vercel", status: edgeCase, suffixes: []string{".vercel.app", ".now.sh"},
		headers: []header{{"server", "Vercel"}, {"x-vercel-id", ""}},
		unused:  []string{"DEPLOYMENT_NOT_FOUND", "The deployment could not be found"}, claim: freeWhenPageSays("DEPLOYMENT_NOT_FOUND")},
	{name: "Render", status: edgeCase, suffixes: []string{".onrender.com"},
		headers: []header{{"x-render-origin-server", ""}}, unused: []string{"service not found", "Service Not Found"}},
	{name: "Fly.io", status: notVulnerable, suffixes: []string{".fly.dev"}},
	{name: "Digital Ocean", status: vulnerable, suffixes: []string{".ondigitalocean.app"},
		unused: []string{"Domain uses DO name servers with no records in DO."}},
	{name: "Webflow", status: edgeCase, suffixes: []string{".webflow.io", "proxy-ssl.webflow.com", "proxy.webflow.com"},
		headers: []header{{"x-wf-region", ""}}, unused: []string{"The page you are looking for doesn't exist or has been moved."}},
	{name: "Firebase Hosting", status: notVulnerable, suffixes: []string{".web.app", ".firebaseapp.com"}},
	{name: "Surge.sh", status: vulnerable, suffixes: []string{".surge.sh"},
		unused: []string{"project not found"}, claim: freeWhenPageSays("project not found")},
	{name: "Pantheon", status: vulnerable, suffixes: []string{".pantheonsite.io"},
		unused: []string{"404 error unknown site!", "The gods are wise, but do not know of the site which you seek"}},
	{name: "Read the Docs", status: vulnerable, suffixes: []string{".readthedocs.io", ".readthedocs.org"},
		unused: []string{"The link you have followed or the URL that you entered does not exist.", "Unknown Project"}},
	{name: "Bitbucket", status: vulnerable, suffixes: []string{".bitbucket.io"},
		unused: []string{"Repository not found"}, claim: freeWhenPageSays("Repository not found")},
	{name: "Fastly", status: notVulnerable, suffixes: []string{".fastly.net", ".fastlylb.net"}},

	// ── SaaS and CMS ──
	{name: "Shopify", status: edgeCase, suffixes: []string{".myshopify.com"},
		headers: []header{{"x-shopid", ""}, {"x-shopify-stage", ""}}, unused: []string{"Sorry, this shop is currently unavailable."}},
	{name: "Tumblr", status: edgeCase, suffixes: []string{"domains.tumblr.com"},
		unused: []string{"Whatever you were looking for doesn't currently exist at this address"}},
	{name: "Ghost", status: vulnerable, suffixes: []string{".ghost.io"},
		unused: []string{"Site unavailable.", "Failed to resolve DNS path for this host"},
		claim:  freeWhenPageSays("Failed to resolve DNS path for this host", "Site unavailable.")},
	{name: "Intercom", status: edgeCase, suffixes: []string{"custom.intercom.help", ".intercom.io"},
		unused: []string{"Uh oh. That page doesn't exist.", "This page is reserved for artistic dogs"}},
	{name: "WordPress.com", status: vulnerable, suffixes: []string{".wordpress.com"}, unused: []string{"Do you want to register"}},
	{name: "Agile CRM", status: vulnerable, suffixes: []string{".agilecrm.com"}, unused: []string{"Sorry, this page is no longer available."}},
	{name: "Cargo Collective", status: vulnerable, suffixes: []string{".cargocollective.com"},
		unused: []string{"If you're moving your domain away from Cargo"}},
	{name: "Campaign Monitor", status: vulnerable, suffixes: []string{".createsend.com"}, unused: []string{"Trying to access your account?"}},
	{name: "Canny", status: vulnerable, suffixes: []string{".canny.io"},
		unused: []string{"Company Not Found", "There is no such company. Did you enter the right URL?"}},
	{name: "Gemfury", status: vulnerable, suffixes: []string{".furyns.com"}, unused: []string{"404: This page could not be found."}},
	{name: "Help Juice", status: vulnerable, suffixes: []string{".helpjuice.com"}, unused: []string{"We could not find what you're looking for."}},
	{name: "Help Scout", status: vulnerable, suffixes: []string{".helpscoutdocs.com"}, unused: []string{"No settings were found for this company:"}},
	{name: "JetBrains YouTrack", status: vulnerable, suffixes: []string{".myjetbrains.com"}, unused: []string{"is not a registered InCloud YouTrack"}},
	{name: "Ngrok", status: vulnerable, suffixes: []string{".ngrok.io", ".ngrok-free.app", ".ngrok.app"},
		unused: []string{"ngrok.io not found", "ERR_NGROK_3200"}},
	{name: "Pingdom", status: vulnerable, suffixes: []string{"stats.pingdom.com"}, unused: []string{"Sorry, couldn't find the status page"}},
	{name: "Readme.io", status: vulnerable, suffixes: []string{".readme.io", "ssl.readmessl.com"},
		unused: []string{"The creators of this project are still working on making everything perfect!"}},
	{name: "SmartJobBoard", status: vulnerable, suffixes: []string{".smartjobboard.com"},
		unused: []string{"This job board website is either expired or its domain name is invalid."}},
	{name: "Strikingly", status: vulnerable, suffixes: []string{".strikinglydns.com"}, unused: []string{"PAGE NOT FOUND."}},
	{name: "SurveySparrow", status: vulnerable, suffixes: []string{".surveysparrow.com"}, unused: []string{"Account not found."}},
	{name: "Uberflip", status: vulnerable, suffixes: []string{".uberflip.com"}, unused: []string{"The URL you've accessed does not provide a hub."}},
	{name: "UptimeRobot", status: vulnerable, suffixes: []string{"stats.uptimerobot.com"}, unused: []string{"page not found"}},
	{name: "Worksites", status: vulnerable, suffixes: []string{".worksites.net"},
		unused: []string{"Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."}},
	{name: "HatenaBlog", status: vulnerable, suffixes: []string{".hatenablog.com"}, unused: []string{"404 Blog is not found"}},
	{name: "Discourse", status: vulnerable, suffixes: []string{".trydiscourse.com"}, claim: freeWhenGone(".trydiscourse.com")},

	// ── Known, but names cannot be claimed: a dead record is cleanup only ──
	{name: "Zendesk", status: notVulnerable, suffixes: []string{".zendesk.com"}},
	{name: "Freshdesk", status: notVulnerable, suffixes: []string{".freshdesk.com"}},
	{name: "HubSpot", status: notVulnerable, suffixes: []string{".hubspot.net", ".hs-sites.com", ".hubspotpagebuilder.com"}},
	{name: "UserVoice", status: notVulnerable, suffixes: []string{".uservoice.com"}},
	{name: "Squarespace", status: notVulnerable, suffixes: []string{".squarespace.com"}},
}
