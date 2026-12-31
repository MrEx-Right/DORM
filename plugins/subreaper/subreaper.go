// ==============================================================
// SUBREAPER: SUBDOMAIN TAKEOVER ENGINE
// ==============================================================
//
// SubReaper's detection (https://github.com/MrEx-Right/SubReaper, MIT, same
// author) on DORM's scan route: it finds the target's subdomains, follows
// each one's DNS chain, and reports those pointing at a resource that is
// provably gone, after asking the provider whether the name is free.
package subreaper

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"DORM/models"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// TakeoverPlugin checks a domain and its subdomains once per scan, not once
// per open port: the catalog makes a new plugin for each scan, so checked
// lives as long as the scan.
type TakeoverPlugin struct {
	checked sync.Map // base domain -> true
}

func (p *TakeoverPlugin) Name() string { return "Subdomain Takeover (SubReaper)" }

// Portless makes the engine run this check on a host with no open port too:
// a subdomain whose resource is gone usually has none.
func (p *TakeoverPlugin) Portless() bool { return true }

const (
	workers  = 30   // names checked at a time; most cost one DNS query
	maxNames = 2000 // names checked per domain
)

func (p *TakeoverPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	base := baseDomain(target.IP)
	if base == "" {
		return nil
	}
	if _, dup := p.checked.LoadOrStore(base, true); dup {
		return nil
	}

	// Everything ends a little before the engine's limit, so what was found
	// by then is still reported.
	left := rc.TimeLeft()
	ctx, cancel := context.WithTimeout(rc.Context(), left-min(5*time.Second, left/5))
	defer cancel()

	s := newScan(rc.AnonTransport(), base)
	defer s.dns.close()
	s.run(ctx, min(left/3, 45*time.Second))
	return s.report(target)
}

// baseDomain is the domain whose subdomains belong to the target: the host
// itself without "www.". It is "" for IP addresses, single labels
// (localhost) and public suffixes (co.uk), which have none.
func baseDomain(host string) string {
	base := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(host, ".")), "www.")
	if a, err := idna.Lookup.ToASCII(base); err == nil {
		base = a
	}
	if net.ParseIP(base) != nil || !hostRe.MatchString(base) || registrable(base) == "" {
		return ""
	}
	return base
}

// registrable is the part of a name somebody registers ("a.b.co.uk" ->
// "b.co.uk"), or "".
func registrable(name string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return ""
	}
	return d
}

func parentOf(name string) string {
	_, parent, _ := strings.Cut(name, ".")
	return parent
}

// scan is one run on one domain.
type scan struct {
	base string
	own  string // registrable(base): names under it cannot be registered by others
	rt   http.RoundTripper
	web  *http.Client
	dns  *resolver

	wildcards sync.Map // parent -> *wildcard
	goneHosts sync.Map // name server or mail host -> func() bool

	mu       sync.Mutex
	findings []finding
	names    int  // names given to the workers
	partial  bool // the time limit or maxNames cut the list short
}

// finding is one record that points nowhere.
type finding struct {
	name     string // subdomain, or "*.parent" for a wildcard record
	points   string // "CNAME x.azurewebsites.net (Microsoft Azure)"
	severity int
	evidence []string
	note     string
	doc      string
	takeover bool
}

const (
	sevInfo = iota
	sevLow
	sevMedium
	sevHigh
	sevCritical
)

var severities = []struct {
	name string
	cvss float64
}{{"INFO", 0}, {"LOW", 3.1}, {"MEDIUM", 5.4}, {"HIGH", 8.1}, {"CRITICAL", 9.3}}

func newScan(rt http.RoundTripper, base string) *scan {
	web := models.NewScanClient(rt, models.ScanRequestTimeout, true)
	web.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &scan{base: base, own: registrable(base), rt: rt, web: web, dns: newResolver()}
}

// run checks the base domain, the word list and the names from certificate
// logs. The logs are slow, so the word list is worked through meanwhile.
func (s *scan) run(ctx context.Context, certLimit time.Duration) {
	c, err := s.dns.follow(ctx, s.base)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[!] SubReaper: %s not checked, no usable answer from the DNS resolvers: %v", s.base, err)
		}
		return
	}
	if c.missing { // not in public DNS: an internal name
		return
	}

	certs := make(chan []string, 1)
	go func() {
		names, err := certNames(ctx, s.rt, s.base, certLimit)
		if err != nil && ctx.Err() == nil {
			log.Printf("[!] SubReaper: certificate logs gave no complete list for %s: %v", s.base, err)
		}
		certs <- names
	}()

	jobs := make(chan string)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				s.check(ctx, name)
			}
		}()
	}
	seen := map[string]bool{}
	feed := func(names []string) {
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			if s.names >= maxNames {
				s.partial = true
				return
			}
			select {
			case jobs <- n:
				s.names++
			case <-ctx.Done():
				s.partial = true
				return
			}
		}
	}
	feed([]string{s.base, "www." + s.base})
	feed(wordNames(s.base))
	select {
	case names := <-certs:
		feed(names)
	case <-ctx.Done():
	}
	close(jobs)
	wg.Wait()
	s.partial = s.partial || ctx.Err() != nil
	if s.partial {
		log.Printf("[!] SubReaper: %s stopped after %d names (time limit or the %d-name cap)", s.base, s.names, maxNames)
	}
}

func (s *scan) add(f *finding) {
	if f == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = append(s.findings, *f)
}

// check looks at one name's records.
func (s *scan) check(ctx context.Context, name string) {
	c, err := s.dns.follow(ctx, name)
	if err != nil || c.missing {
		return
	}
	if name != s.base {
		// A name its parent's wildcard record answers for has no record of
		// its own: the wildcard is checked instead, once.
		if w := s.wildcard(ctx, parentOf(name)); w.signature != "" && w.signature == c.signature() {
			return
		}
	}
	if len(c.cnames) > 0 {
		s.add(s.checkCNAME(ctx, name, name, c))
		return // a name with a CNAME has no other records
	}
	s.add(s.checkHosts(ctx, name, dnsmessage.TypeNS))
	s.add(s.checkHosts(ctx, name, dnsmessage.TypeMX))
}

// wildcard is what a parent answers for names it has no record of.
type wildcard struct {
	once      sync.Once
	signature string // "" = no wildcard record
}

// wildcard asks for a random name under parent, and checks the wildcard
// record that answered, if any, with that name.
func (s *scan) wildcard(ctx context.Context, parent string) *wildcard {
	v, _ := s.wildcards.LoadOrStore(parent, &wildcard{})
	w := v.(*wildcard)
	w.once.Do(func() {
		probe := "dorm-nx-" + models.RandomToken() + "." + parent
		c, err := s.dns.follow(ctx, probe)
		if err != nil || c.missing {
			return
		}
		w.signature = c.signature()
		if parent != s.base && s.wildcard(ctx, parentOf(parent)).signature == w.signature {
			return // *.example.com also answers for x.y.example.com
		}
		if len(c.cnames) > 0 {
			s.add(s.checkCNAME(ctx, probe, "*."+parent, c))
		}
	})
	return w
}

// Points per piece of evidence, SubReaper's scale. The CNAME says whose
// service it is; only a target that does not exist or the provider's page for
// an unclaimed name shows that the resource is gone.
const (
	pointsCNAME  = 40
	pointsGone   = 40
	pointsPage   = 25
	pointsHeader = 20
	points404    = 5

	highConfidence = 80
)

// checkCNAME judges host's CNAME chain; label is the name to report.
func (s *scan) checkCNAME(ctx context.Context, host, label string, c *chain) *finding {
	target := c.final()
	if c.dangling && !s.dns.gone(ctx, target) {
		return nil
	}
	// The provider is the owner of the last target that has one.
	var p *provider
	cname := target
	for i := len(c.cnames) - 1; i >= 0 && p == nil; i-- {
		if p = providerFor(c.cnames[i]); p != nil {
			cname = c.cnames[i]
		}
	}
	if c.dangling && cname != target {
		p, cname = nil, target // the provider's name is fine, what it points at is gone
	}

	if p == nil {
		if !c.dangling || registrable(target) == s.own || registrable(target) == "" {
			return nil // alive, or a name nobody else can register
		}
		return &finding{name: label, points: "CNAME " + target, severity: sevLow,
			evidence: []string{target + " does not exist (NXDOMAIN)"},
			note:     "Unknown provider: check whether " + registrable(target) + " or the name under it can be registered."}
	}

	f := &finding{name: label, points: fmt.Sprintf("CNAME %s (%s)", cname, p.name), doc: p.doc}
	score := pointsCNAME
	if c.dangling {
		score += pointsGone
		f.evidence = append(f.evidence, cname+" does not exist (NXDOMAIN)")
	} else {
		points, evidence := s.pageEvidence(ctx, host, p)
		if points == 0 {
			return nil // a working deployment
		}
		score += points
		f.evidence = append(f.evidence, evidence...)
	}

	if p.status == notVulnerable {
		f.severity = sevInfo
		f.note = "This provider does not let others claim the name: cleanup only."
		return f
	}
	f.takeover = true
	f.severity = sevMedium
	if score >= highConfidence {
		f.severity = sevHigh
	}
	if p.claim != nil {
		if free, err := p.claim(ctx, s, host, cname); err == nil && free {
			f.severity = sevCritical
			f.evidence = append(f.evidence, "the provider confirms the name is free to claim")
			return f
		}
	}
	if p.status == edgeCase {
		f.note = "Takeover on this provider works only in some configurations: confirm by hand."
	}
	return f
}

// pageEvidence loads host over HTTPS and HTTP and scores what p's answers
// show. 0 = nothing says the resource is unclaimed.
//
// Only host's own pages count. SubReaper also reads the CNAME target's, but
// a target many customers share (shops.myshopify.com, proxy.webflow.com)
// shows the "no such site" page under its own name while every customer's
// site works.
func (s *scan) pageEvidence(ctx context.Context, host string, p *provider) (int, []string) {
	if len(p.unused) == 0 {
		return 0, nil
	}
	var pages [2]*page
	var wg sync.WaitGroup
	for i, scheme := range []string{"https://", "http://"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pages[i], _ = s.fetch(ctx, scheme+host+"/")
		}()
	}
	wg.Wait()

	either := func(match func(*page) bool) bool {
		return (pages[0] != nil && match(pages[0])) || (pages[1] != nil && match(pages[1]))
	}
	score := 0
	var evidence []string
	for _, m := range p.unused {
		if either(func(pg *page) bool { return strings.Contains(pg.body, m) }) {
			score += pointsPage
			evidence = append(evidence, fmt.Sprintf("the page says %q", m))
		}
	}
	if score == 0 {
		return 0, nil
	}
	for _, h := range p.headers {
		if either(func(pg *page) bool {
			vals := pg.header.Values(h.name)
			return len(vals) > 0 && strings.Contains(strings.ToLower(strings.Join(vals, " ")), strings.ToLower(h.value))
		}) {
			score += pointsHeader
		}
	}
	if either(func(pg *page) bool { return pg.status == http.StatusNotFound }) {
		score += points404
	}
	return score, evidence
}

// checkHosts reports name's NS or MX records whose host does not exist.
func (s *scan) checkHosts(ctx context.Context, name string, t dnsmessage.Type) *finding {
	var dead []string
	for _, h := range s.dns.hosts(ctx, name, t) {
		if r := registrable(h); r == "" || r == s.own {
			continue
		}
		v, _ := s.goneHosts.LoadOrStore(h, sync.OnceValue(func() bool { return s.dns.gone(ctx, h) }))
		if v.(func() bool)() {
			dead = append(dead, h)
		}
	}
	if len(dead) == 0 {
		return nil
	}
	f := &finding{name: name, points: "NS " + strings.Join(dead, ", "), severity: sevMedium,
		evidence: []string{"the host does not exist (NXDOMAIN)"},
		note:     "Whoever registers that name server's domain answers DNS queries for this name."}
	if t == dnsmessage.TypeMX {
		f.points = "MX " + strings.Join(dead, ", ")
		f.severity = sevLow
		f.note = "Whoever registers that mail host's domain can receive mail for this name."
	}
	return f
}

// maxListed caps the records one report spells out.
const maxListed = 25

// report puts the run's findings into one, most severe first.
func (s *scan) report(target models.ScanTarget) *models.Vulnerability {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.findings) == 0 {
		return nil
	}
	sort.Slice(s.findings, func(i, j int) bool {
		a, b := s.findings[i], s.findings[j]
		if a.severity != b.severity {
			return a.severity > b.severity
		}
		return a.name+a.points < b.name+b.points
	})

	top := s.findings[0]
	title := "Dangling DNS Record"
	solution := "Delete the DNS records that are no longer in use, or point them at a live resource."
	if top.takeover {
		title = "Subdomain Takeover"
		solution = "Delete the DNS record now, or claim the resource again under your own account. When a service is retired, always delete its DNS record before the resource."
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d DNS record(s) of %s point at something that no longer exists.", len(s.findings), s.base)
	if top.takeover {
		b.WriteString(" Whoever claims the resource serves their own content under the name: phishing, and theft of cookies set for the whole domain.")
	}
	b.WriteString("\n")
	for i, f := range s.findings {
		if i == maxListed {
			fmt.Fprintf(&b, "\n...and %d more.\n", len(s.findings)-maxListed)
			break
		}
		fmt.Fprintf(&b, "\n[%s] %s -> %s\nEvidence: %s\n", severities[f.severity].name, f.name, f.points, strings.Join(f.evidence, "; "))
		if f.note != "" {
			b.WriteString(f.note + "\n")
		}
	}
	if s.partial {
		b.WriteString("\nThe list of subdomains was cut short (time limit or name cap): there may be more.\n")
	}

	ref := top.doc
	if ref == "" {
		ref = takeoverList
	}
	sev := severities[top.severity]
	return &models.Vulnerability{
		Target: target, Name: title, Severity: sev.name, CVSS: sev.cvss,
		Description: b.String(), Solution: solution, Reference: ref,
	}
}
