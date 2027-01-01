package main

import (
	"DORM/models"
	"DORM/sitemapper"
	"DORM/traffic"
	"context"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	activeScanMu       sync.Mutex
	activeScanCancel   context.CancelFunc
	activeScanRecordID string
)

type Engine struct {
	Targets        []models.ScanTarget
	Concurrency    int
	Results        []models.Vulnerability
	mu             sync.Mutex
	OnFind         func(v *models.Vulnerability)
	OnTimeout      func(t PluginTimeout) // a run stopped at its time limit (nil = none)
	OnUnanswered   func(t PluginTimeout) // a run whose requests mostly got no answer (nil = none)
	OnCrashed      func(t PluginTimeout) // a run that ended in a panic (nil = none)
	OnHeldBack     func(t PluginTimeout) // a run that did not send everything, see Held (nil = none)
	AllowedPlugins map[string]bool
	Ctx            context.Context
	Route          *scanRoute      // the scan's route; each run gets a jobRoute on it (nil = shared client)
	Policy         models.Policy   // the scan's WAF Bypass settings
	Accounts       [2]string       // test accounts for the cross-user checks (rc.Account)
	AllowWrites    bool            // checks may leave something behind on the target (rc.WritesAllowed)
	Settings       ScanSettings    // Settings page: requests per plugin, time limits
	plugins        []enginePlugin  // in queue order
	seen           map[string]bool // host + name + description of reported findings
}

// enginePlugin is one plugin the engine runs on every target.
type enginePlugin struct {
	plugin models.ScannerPlugin
	heavy  bool // a payload-grid engine: the Settings page's heavy time limit
}

// PluginTimeout is one plugin run that did not check its target: the engine
// stopped it at its time limit, and whatever it would have found is lost, or
// (Lost > 0) it finished, but half or more of its requests got no answer, or
// (Crashed) it ended in an error of its own, or (Held > 0) it left requests
// out that could change something on the target. The scan says so instead of
// passing as clean.
type PluginTimeout struct {
	Plugin string `json:"plugin"`
	Target string `json:"target"`          // ip:port, or ip for a host with no open port
	Limit  int    `json:"limit,omitempty"` // seconds
	Sent   int    `json:"sent,omitempty"`  // requests to the target
	Lost   int    `json:"lost,omitempty"`  // those without an answer

	Crashed bool     `json:"crashed,omitempty"`
	Held    int      `json:"held,omitempty"`   // requests or steps left out
	Reason  string   `json:"reason,omitempty"` // why: "writes" (no permission) or "risky" (deletes, pays, logs out)
	Where   []string `json:"where,omitempty"`  // some of them
}

// firstSighting reports whether v is new for this scan. A CDN answers on
// 80/443/8080/8443 with the same site, so a plugin returns the identical
// finding once per port (four Prompt Injection rows for one endpoint in the
// 2026-10-22 scan). Same host, name and description is the same finding;
// port-specific ones ("Port 8080 is open") differ in description and stay.
func (e *Engine) firstSighting(v *models.Vulnerability) bool {
	key := strings.ToLower(v.Target.IP) + "\x00" + v.Name + "\x00" + v.Description
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seen[key] {
		return false
	}
	e.seen[key] = true
	return true
}

func NewEngine(concurrency int) *Engine {
	return &Engine{
		Concurrency:    concurrency,
		Results:        []models.Vulnerability{},
		AllowedPlugins: make(map[string]bool),
		seen:           make(map[string]bool),
	}
}

// AddPlugin queues p on every target. A catalog plugin marked Heavy, or a
// plugin that says it is heavy (a nuclei template with a big wordlist), gets
// the Settings page's heavy engine time limit.
func (e *Engine) AddPlugin(p models.ScannerPlugin) {
	heavy := pluginByName[p.Name()].Heavy
	if h, ok := p.(interface{ Heavy() bool }); ok && h.Heavy() {
		heavy = true
	}
	e.plugins = append(e.plugins, enginePlugin{plugin: p, heavy: heavy})
}

func (e *Engine) AddTarget(ip string, port int) {
	e.Targets = append(e.Targets, models.ScanTarget{IP: ip, Port: port})
}

// AddPortlessTarget adds a host with no open port, as port 0. Only plugins
// that need none run on it (portless).
func (e *Engine) AddPortlessTarget(host string) { e.AddTarget(host, 0) }

// portless reports whether p has something to check on a host with no open
// port: the takeover check reads DNS, and a subdomain whose cloud resource
// is gone usually answers on no port at all.
func portless(p models.ScannerPlugin) bool {
	n, ok := p.(interface{ Portless() bool })
	return ok && n.Portless()
}

// allowed reports whether the scan's plugin filter lets p run.
func (e *Engine) allowed(p models.ScannerPlugin) bool {
	return len(e.AllowedPlugins) == 0 || e.AllowedPlugins[p.Name()]
}

// checksPortless reports whether this scan runs a portless plugin.
func (e *Engine) checksPortless() bool {
	return slices.ContainsFunc(e.plugins, func(p enginePlugin) bool { return portless(p.plugin) && e.allowed(p.plugin) })
}

func (e *Engine) SetFilter(pluginNames string) {
	if pluginNames == "" || pluginNames == "ALL" {
		return
	}
	names := strings.Split(pluginNames, ",")
	for _, n := range names {
		e.AllowedPlugins[n] = true
	}
}

// pluginTimeout bounds how long a worker waits on a single plugin.Run call
// when the Settings page gives no limit. A timed-out run is abandoned: its
// context is cancelled and its route refuses further requests and dials.
//
// Was 45s. Several multi-phase engines (SQLi Omni-SQLi, LFI) walk a fixed
// endpoint x param x payload grid that runs to several thousand real HTTP
// requests per target for Phase 1 alone — comfortably past 45s on a normal
// network round-trip, so a real vulnerability positioned late in the guessed
// endpoint list was silently missed (the request that would have confirmed
// it was proven, via live-fire testing, to still be in flight when the
// timeout fired and its goroutine's result was discarded). 45s never gave
// those engines a fair shot at finishing even phase 1 against a single port.
const pluginTimeout = 150 * time.Second

// pluginLimit is how long plugin p may run on one target: the Settings
// page's value for its kind.
func (e *Engine) pluginLimit(p *enginePlugin) time.Duration {
	if l := e.Settings.pluginLimit(p.heavy); l > 0 {
		return l
	}
	return pluginTimeout
}

// job is one plugin on one target.
type job struct{ t, p int }

func (e *Engine) Start() {
	var wg sync.WaitGroup
	jobs := make(chan job, 1000)

	for w := 1; w <= e.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-e.Ctx.Done():
					return
				case j, ok := <-jobs:
					if !ok {
						return
					}
					if !e.allowed(e.plugins[j.p].plugin) {
						continue
					}
					if !e.runJob(j) {
						return // stopped
					}
				}
			}
		}()
	}

	go func() {
		// Plugin-outer, target-inner: a scan of N targets enqueues plugin[0]
		// against every target, then plugin[1] against every target, and so on —
		// not all ~100 plugins for target[0] before target[1] gets a single job.
		// With the old target-outer order, a fast single-request plugin
		// registered near the end of the catalog (HostHeader, ViewState) sat
		// behind every slow engine for every earlier target combined; here it
		// sits behind only the same earlier plugins, once, across all targets —
		// bounding how badly one heavy engine on one target can starve
		// unrelated fast checks on other targets.
		defer close(jobs)
		for p := range e.plugins {
			for t := range e.Targets {
				if e.Targets[t].Port == 0 && !portless(e.plugins[p].plugin) {
					continue
				}
				select {
				case <-e.Ctx.Done():
					return
				case jobs <- job{t, p}:
				}
			}
		}
	}()

	wg.Wait()
}

// RestoreForms puts the settings forms of the site back to what they showed
// before the scan. Every check that may write sends forms, each with its own
// text in them, and the last one's stayed.
func (e *Engine) RestoreForms(hosts []string) {
	if !e.AllowWrites || e.Route == nil || e.Ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(e.Ctx, time.Minute)
	defer cancel()
	src := traffic.Source{Plugin: "Restore forms", Run: traffic.NewRun()}
	deadline, _ := ctx.Deadline()
	rc := &models.RunContext{Ctx: ctx, Policy: e.Policy, Source: src, Accounts: e.Accounts, AllowWrites: true, MaxInFlight: e.Settings.EngineWorkers, Deadline: deadline}
	rc.Route = e.Route.forJob(e.Policy, src, writeGuard{writes: true})
	for _, host := range hosts {
		for _, f := range sitemapper.Forms(host) {
			if ctx.Err() != nil {
				return
			}
			if f.Method != http.MethodPost || f.Lookup() || f.Risky() || f.HasPassword() || f.HasCaptcha() {
				continue
			}
			sitemapper.NewFormSession(rc, false).Restore(f)
		}
	}
}

// targetLabel is ip:port, or ip for a host with no open port.
func targetLabel(t models.ScanTarget) string {
	return strings.TrimSuffix(fmt.Sprintf("%s:%d", t.IP, t.Port), ":0")
}

// runJob runs one plugin on one target. false = the scan was stopped.
func (e *Engine) runJob(j job) bool {
	p := &e.plugins[j.p]
	target := e.Targets[j.t]

	// Was 300ms flat on every job regardless of plugin weight — across the
	// ~100 mostly-instant recon/misconfig plugins this alone added tens of
	// seconds of pure dead time per target that fast single-request plugins
	// (HostHeader, ViewState...) had to wait out behind everything queued
	// ahead of them. Kept short (politeness/jitter toward the target) rather
	// than removed outright.
	time.Sleep(40 * time.Millisecond)
	if e.Ctx.Err() != nil {
		return false
	}

	// The run's own context and route: on timeout both are ended, so the
	// abandoned run's requests and dials are refused instead of trailing on
	// after its slot moved on.
	jobCtx, endJob := context.WithCancel(e.Ctx)
	limit := e.pluginLimit(p)
	src := traffic.Source{Plugin: p.plugin.Name(), Run: traffic.NewRun()}
	_, authored := p.plugin.(interface{ UserAuthored() })
	rc := &models.RunContext{Ctx: jobCtx, Policy: e.Policy, Source: src, Accounts: e.Accounts, AllowWrites: e.AllowWrites || authored, MaxInFlight: e.Settings.EngineWorkers, Deadline: time.Now().Add(limit)}
	var jr *jobRoute
	if e.Route != nil {
		jr = e.Route.forJob(e.Policy, src, writeGuard{writes: rc.AllowWrites, off: authored})
		rc.Route = jr
	}
	abandon := func() {
		if jr != nil {
			jr.abandon()
		}
		endJob()
	}

	// Run the plugin on its own goroutine so a hung/slow plugin.Run can't
	// block this worker — or Stop — past its time limit. If it times out, the
	// goroutine is abandoned to finish or exit on its own; its result is
	// dropped.
	//
	// recover() here is load-bearing: an unrecovered panic in any
	// goroutine crashes the entire process (all concurrent scans,
	// the whole HTTP server), not just this one plugin/target.
	type result struct {
		vuln    *models.Vulnerability
		crashed bool
	}
	resultCh := make(chan result, 1)
	go func(p models.ScannerPlugin, t models.ScanTarget) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[!] plugin %q panicked on %s:%d — recovered: %v\n%s", p.Name(), t.IP, t.Port, r, debug.Stack())
				resultCh <- result{crashed: true}
			}
		}()
		resultCh <- result{vuln: p.Run(rc, t)}
	}(p.plugin, target)

	select {
	case res := <-resultCh:
		vuln := res.vuln
		endJob()
		// A run that crashed while it was being stopped is no news.
		if res.crashed && e.OnCrashed != nil && e.Ctx.Err() == nil {
			e.OnCrashed(PluginTimeout{Plugin: p.plugin.Name(), Target: targetLabel(target), Crashed: true})
		}
		e.reportHeld(p, target, jr)
		if vuln != nil && e.firstSighting(vuln) {
			e.mu.Lock()
			e.Results = append(e.Results, *vuln)
			e.mu.Unlock()
			if e.OnFind != nil {
				e.OnFind(vuln)
			}
		}
		if vuln == nil && !res.crashed && jr != nil && e.OnUnanswered != nil && e.Ctx.Err() == nil {
			if sent, lost := jr.stats.counts(); lost > 0 && lost*2 >= sent {
				e.OnUnanswered(PluginTimeout{Plugin: p.plugin.Name(), Target: targetLabel(target), Sent: sent, Lost: lost})
			}
		}
	case <-time.After(limit):
		// Abandoned: it keeps running until it returns, but its
		// requests and dials are refused from now on.
		abandon()
		e.reportHeld(p, target, jr)
		log.Printf("[!] plugin %q timed out on %s:%d after %s — abandoned", p.plugin.Name(), target.IP, target.Port, limit)
		if e.OnTimeout != nil {
			e.OnTimeout(PluginTimeout{Plugin: p.plugin.Name(), Target: targetLabel(target), Limit: int(limit / time.Second)})
		}
	case <-e.Ctx.Done():
		abandon()
		return false
	}
	return true
}

// reportHeld tells what the run left out because it could change something on
// the target.
func (e *Engine) reportHeld(p *enginePlugin, target models.ScanTarget, jr *jobRoute) {
	if jr == nil || e.OnHeldBack == nil || e.Ctx.Err() != nil {
		return
	}
	for r, reason := range map[models.HeldReason]string{models.HeldWrites: "writes", models.HeldRisky: "risky"} {
		if n, where := jr.held.get(r); n > 0 {
			e.OnHeldBack(PluginTimeout{Plugin: p.plugin.Name(), Target: targetLabel(target), Held: n, Reason: reason, Where: where})
		}
	}
}

// ==========================================
// DORM DEEP FINGERPRINTING ENGINE
// ==========================================

var scanCache sync.Map

func DeepScanTarget(targetURL string) *models.TechProfile {
	return DeepScanTargetContext(context.Background(), targetURL)
}

// DeepScanTargetContext is DeepScanTarget with the request context, so a
// caller outside a scan (the SCI page) can mark it models.WithBackground.
func DeepScanTargetContext(ctx context.Context, targetURL string) *models.TechProfile {

	if cached, ok := scanCache.Load(targetURL); ok {
		return cached.(*models.TechProfile)
	}

	profile := &models.TechProfile{}

	client := models.NewScanClient(models.GetScanTransport(), 5*time.Second, false) // scan route + persona, not a bare direct transport

	req, err := http.NewRequestWithContext(ctx, "HEAD", targetURL, nil)
	if err != nil {
		return profile
	}

	resp, err := client.Do(req)
	if err != nil {
		return profile
	}
	defer func() { _ = resp.Body.Close() }()

	re := regexp.MustCompile(`(?i)([a-zA-Z0-9\-\.]+)(?:/|\s+v?)([0-9]+(?:\.[0-9]+)+)`)
	headersToScan := []string{"Server", "X-Powered-By", "X-Generator"}

	for _, h := range headersToScan {
		val := resp.Header.Get(h)
		if val == "" {
			continue
		}

		matches := re.FindAllStringSubmatch(val, -1)
		for _, m := range matches {
			if len(m) >= 3 {
				prodName := strings.ToLower(m[1])
				if prodName == "microsoft-iis" {
					prodName = "iis"
				}
				profile.Techs = append(profile.Techs, models.TechNode{
					Product: prodName,
					Version: m[2],
				})
			}
		}

		if h == "X-Generator" && len(matches) == 0 {
			profile.Techs = append(profile.Techs, models.TechNode{
				Product: strings.ToLower(strings.Split(val, " ")[0]),
				Version: "",
			})
		}
	}

	for _, cookie := range resp.Cookies() {
		cookieName := strings.ToUpper(cookie.Name)
		if strings.Contains(cookieName, "JSESSIONID") {
			profile.Techs = append(profile.Techs, models.TechNode{Product: "java", Version: ""})
		} else if strings.Contains(cookieName, "PHPSESSID") {
			profile.Techs = append(profile.Techs, models.TechNode{Product: "php", Version: ""})
		} else if strings.Contains(cookieName, "ASPSESSIONID") || strings.Contains(cookieName, "ASP.NET_SESSIONID") {
			profile.Techs = append(profile.Techs, models.TechNode{Product: "asp.net", Version: ""})
		}
	}

	// CMS fingerprint — was never populated anywhere in the codebase, which
	// left CMSTestPlugin's `if profile.CMS != ""` permanently unreachable
	// dead code regardless of target. Detected from the same HEAD-request
	// headers/cookies already fetched above, no extra request needed.
	if resp.Header.Get("X-Pingback") != "" {
		profile.CMS = "WordPress"
	} else if strings.Contains(strings.ToLower(resp.Header.Get("X-Generator")), "drupal") ||
		resp.Header.Get("X-Drupal-Cache") != "" || resp.Header.Get("X-Drupal-Dynamic-Cache") != "" {
		profile.CMS = "Drupal"
	} else if resp.Header.Get("X-Shopify-Stage") != "" || resp.Header.Get("X-ShopId") != "" {
		profile.CMS = "Shopify"
	} else {
		for _, cookie := range resp.Cookies() {
			lower := strings.ToLower(cookie.Name)
			if strings.Contains(lower, "wordpress") || strings.HasPrefix(lower, "wp-") {
				profile.CMS = "WordPress"
				break
			} else if strings.Contains(lower, "joomla") {
				profile.CMS = "Joomla"
				break
			} else if strings.Contains(lower, "cakephp") {
				profile.CMS = "CakePHP"
				break
			}
		}
	}

	serverHeader := strings.ToLower(resp.Header.Get("Server"))

	// "Via: ... cloudfront" only says the site is behind the CloudFront CDN;
	// AWS WAF is a separate, optional product (wafengine looks for its block
	// page and X-Amzn-Waf-Action), so it is not reported as a WAF here.
	if strings.Contains(serverHeader, "cloudflare") || resp.Header.Get("CF-RAY") != "" {
		profile.WAF = "Cloudflare"
	} else if strings.Contains(serverHeader, "f5") {
		profile.WAF = "F5 BIG-IP"
	} else if strings.Contains(serverHeader, "akamai") {
		profile.WAF = "Akamai"
	}

	scanCache.Store(targetURL, profile)

	return profile
}
