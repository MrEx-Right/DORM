package main

import (
	"DORM/analyzer"
	_ "DORM/buildnote" // says so while DORM is being compiled
	"DORM/cve"
	"DORM/models"
	"DORM/nuclei"
	"DORM/plugins/promptinjectionengine"
	"DORM/sitemapper"
	"DORM/traffic"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const dormVersion = "v2.2.0"

// main runs DORM on the desktop. "dorm serve" runs it as a server instead
// (serve.go and the server package); both use the three functions below.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Exit(runServer(os.Args[2:]))
	}
	runDesktop()
}

// wireEngine connects the packages' hooks to the engine.
func wireEngine() {
	models.GetClient = getClient
	models.ScanRoundTripper = scanRoundTripper
	models.GetScanProxyURL = getScanProxyURL
	models.GetScanUserAgent = morphUserAgent
	models.DeepScanTarget = DeepScanTarget
	models.DeepScanTargetContext = DeepScanTargetContext
	models.BackgroundRoundTripper = backgroundRoundTripper
	models.SearchLocalCVEs = func(product, version string) []models.LocalCVE {
		return cve.Search(product, version)
	}
	models.GetCVEByID = cve.GetCVEByID
	models.SearchExploitDB = SearchExploitDB
	analyzer.OnVulnFound = reportProxyFinding
	traffic.Discard() // what a crash left behind
}

// openStorage opens the database, dorm_engine.db in the working directory.
func openStorage(dsn string) {
	InitDB(dsn)

	// Clean up any scans left "Running" by a previous process instance
	// (crash, manual close, restart) — otherwise they sit in history forever
	// with no end time.
	if err := DB.SweepStaleRunningScans(); err != nil {
		fmt.Printf("[!] Failed to sweep stale running scans: %v\n", err)
	}

	// Wire sitemapper DB callback (avoids circular import)
	sitemapper.OnSiteMapReady = func(host, scanID string, sm *sitemapper.SiteMap) {
		if err := DB.SaveSiteMap(host, scanID, sm); err != nil {
			fmt.Printf("[Sitemapper] DB save error for %s: %v\n", host, err)
		}
	}
}

func runDesktop() {
	fmt.Println("[*] DORM " + dormVersion + " is starting. The dashboard opens in your browser when it is ready.")

	// The port comes first. A second DORM in the same folder used to mark the
	// first one's running scan as interrupted, whose findings were then not
	// saved, and only after that noticed that the port was taken.
	listeners, err := analyzer.ListenLoopback(dashboardPort)
	if err != nil {
		reportPortTaken(err)
		return
	}
	var ready atomic.Bool
	served := make(chan error, 1)
	go func() {
		served <- analyzer.ServeAll(&http.Server{Handler: localOnly(whenReady(&ready, http.DefaultServeMux))}, listeners)
	}()
	wireEngine()

	// 1. Initialize the Database
	openStorage("dorm_engine.db")

	// 2. Sync full CVEProject database (~280K CVEs) — blocking at startup
	cve.SyncFullDatabase()

	// 2b. Keep the CISA KEV catalog warm in the background so the CVE Center
	// always renders from a fresh cache instead of stalling on the first
	// request after the cache goes stale.
	cve.StartKEVSync()

	// 2c. Nuclei templates: load what is on disk and fetch the latest
	// projectdiscovery/nuclei-templates release in the background.
	nuclei.Start()

	// 2d. Exploit-DB list: the same, for the Exploit-DB plugin.
	startExploitDB()

	registerRoutes()

	url := "http://localhost:" + dashboardPort

	banner := `
██████╗  ██████╗ ██████╗ ███╗   ███╗
██╔══██╗██╔═══██╗██╔══██╗████╗ ████║
██║  ██║██║   ██║██████╔╝██╔████╔██║
██║  ██║██║   ██║██╔══██╗██║╚██╔╝██║
██████╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║
╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝ ` + dormVersion + `

       [ Security Engine • Active ]
`
	fmt.Println("\033[38;5;214m" + banner + "\033[0m")
	fmt.Println("\033[1;30m====================================================\033[0m")
	fmt.Printf("\033[1;32m[*] Server Active: \033[1;36m%s\033[0m\n", url)
	fmt.Printf("\033[1;32m[*] Analyzer Proxy Active on Port: \033[1;36m8081\033[0m\n")
	fmt.Println("\033[1;30m====================================================\033[0m")

	go func() {
		time.Sleep(1 * time.Second)
		openBrowser(url)
	}()

	// 3. Start Native Analyzer Proxy in background
	go func() {
		if err := analyzer.StartAnalyzer("8081"); err != nil {
			fmt.Println("Analyzer Error:", err)
		}
	}()

	// 4. Sync the AI/LLM prompt-injection payload corpus in background —
	// fire-and-forget, never blocks server startup or a scan on GitHub.
	go func() {
		promptinjectionengine.StartBackgroundSync()
	}()

	ready.Store(true)
	if err := <-served; err != nil {
		fmt.Println("ERROR:", err)
	}
}

// whenReady answers with a waiting page until DORM has loaded its data.
func whenReady(ready *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-DORM", dormVersion)
		if ready.Load() {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`<!doctype html><meta http-equiv="refresh" content="2"><title>DORM</title><body style="font-family:sans-serif;background:#0b0e14;color:#e6edf3;padding:40px">DORM is starting. This page opens by itself when it is ready.`))
	})
}

// reportPortTaken says who uses the dashboard's port, and opens the dashboard
// if it is another DORM.
func reportPortTaken(err error) {
	address := "http://localhost:" + dashboardPort
	client := &http.Client{Timeout: 3 * time.Second}
	resp, getErr := client.Get("http://127.0.0.1:" + dashboardPort + "/")
	if getErr == nil {
		_ = resp.Body.Close()
		if resp.Header.Get("X-DORM") != "" {
			fmt.Println("[*] DORM is already running. Opening its dashboard: " + address)
			openBrowser(address)
			time.Sleep(3 * time.Second) // the window closes with the program
			return
		}
	}
	fmt.Printf("ERROR: port %s is in use by another program, so DORM cannot start (%v).\n", dashboardPort, err)
	time.Sleep(15 * time.Second)
}

// registerRoutes puts the dashboard and its API on http.DefaultServeMux.
func registerRoutes() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		http.ServeFile(w, r, "web/dashboard.html")
	})

	// Serves every split JS file under web/js/ (core.js, helpers.js, ... init.js)
	// at /js/<name>.js. Piece-by-piece splits that add new files to web/js/ later
	// need no main.go change — this route picks them up automatically.
	http.Handle("/js/", noCacheHeaders(http.StripPrefix("/js/", http.FileServer(http.Dir("web/js")))))

	http.HandleFunc("/scan", handleStartScan)
	http.HandleFunc("/stop", handleStop)
	http.HandleFunc("/api/scan/live", handleLiveScan) // the running scan, for a page that did not start it
	http.HandleFunc("/api/scan/live/stream", handleLiveScanStream)
	http.HandleFunc("/plugins", handlePluginList)

	// History API Routes
	http.HandleFunc("/api/history", handleHistory)
	http.HandleFunc("/api/history/delete", handleDelete)
	http.HandleFunc("/api/history/delete_all", handleDeleteAll)

	// CVE DB API Routes
	http.HandleFunc("/api/cvedb", handleCVEDatabase)
	http.HandleFunc("/api/cvedb/search", handleCVESearch)
	http.HandleFunc("/api/cvedb/detail", handleCVEDetail)
	http.HandleFunc("/api/kev", handleKEV)

	// Supply Chain Interface API
	http.HandleFunc("/api/sci", handleSCI)

	// Sitemapper API Routes
	http.HandleFunc("/api/sitemap", handleSiteMap)
	http.HandleFunc("/api/sitemap/list", handleSiteMapList)

	// Scan Template API Routes (personal, UI-built vulnerability templates)
	http.HandleFunc("/api/templates", handleTemplates)             // GET list, POST create
	http.HandleFunc("/api/templates/get", handleTemplateGet)       // GET ?id=
	http.HandleFunc("/api/templates/update", handleTemplateUpdate) // POST
	http.HandleFunc("/api/templates/delete", handleTemplateDelete) // POST ?id=
	http.HandleFunc("/api/templates/options", handleTemplateOptions)

	// Traffic Morph — live OpSec / identity panel
	http.HandleFunc("/api/identity", handleIdentity)                // GET ?proxyEnabled=&proxyUrl=
	http.HandleFunc("/api/identity/rotate", handleIdentityRotate)   // POST — NEW IDENTITY
	http.HandleFunc("/api/identity/persona", handleIdentityPersona) // POST ?mode=rotate|sticky
	http.HandleFunc("/api/identity/enabled", handleIdentityEnabled) // POST ?on=true|false (off at launch)
	http.HandleFunc("/api/identity/egress", handleIdentityEgress)   // POST — on-demand egress IP check

	// Proxy page: the requests DORM sent and their answers
	http.HandleFunc("/api/traffic", handleTraffic)                    // GET list, with filters
	http.HandleFunc("/api/traffic/get", handleTrafficGet)             // GET ?id= one exchange in full
	http.HandleFunc("/api/traffic/recording", handleTrafficRecording) // POST ?on=true|false
	http.HandleFunc("/api/traffic/clear", handleTrafficClear)         // POST

	// Nuclei Templates
	http.HandleFunc("/api/nuclei/status", handleNucleiStatus)
	http.HandleFunc("/api/nuclei/sync", handleNucleiSync)     // POST — fetch the latest release
	http.HandleFunc("/api/nuclei/reload", handleNucleiReload) // POST — re-read nuclei-templates/

	http.HandleFunc("/api/settings", handleSettings) // GET/POST the Settings page (requests per plugin, time limits)

	// DOM-Crawler real-time event stream (SSE)
	http.HandleFunc("/dom-events", handleDOMEvents)
}

// noCacheHeaders wraps a handler so every response carries the same
// Cache-Control policy the routes above set explicitly — http.FileServer
// does not set cache headers on its own.
func noCacheHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		h.ServeHTTP(w, r)
	})
}

// localOnly guards every dashboard and API route on :8080. DORM's API takes
// plain GETs (the dashboard starts scans with EventSource, which can send
// nothing else) and used to answer every origin with
// Access-Control-Allow-Origin: *, so any web page open in the user's
// browser, or a scanned site's page opened by the DOM crawler's headless
// Chrome, could start a scan of any target from the user's machine, stop
// the running one, or read the whole scan history.
//
// A request is served only when:
//   - its Host is a loopback name (localhost, 127.0.0.0/8, ::1), so a
//     hostile domain re-pointed at 127.0.0.1 (DNS rebinding) is refused;
//   - an Origin header, if sent, is the dashboard's own origin;
//   - without Origin, Sec-Fetch-Site (sent by current browsers on every
//     request, including <img> and no-cors fetches that carry no Origin) is
//     same-origin, or none for the dashboard page itself (typed into the
//     address bar). Chrome also sends none on a navigation the DOM crawler
//     started that a target redirected to http://127.0.0.1:8080/stop, so
//     none is not enough for any other path.
//
// Tools that send neither header (curl, the scan-regression lab) still work.
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = strings.Trim(r.Host, "[]")
		}
		if !isLoopbackHost(strings.ToLower(host)) {
			http.Error(w, "DORM: refused, the dashboard only answers on localhost / 127.0.0.1", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			if origin != "http://"+r.Host {
				http.Error(w, "DORM: refused, request from another site ("+origin+")", http.StatusForbidden)
				return
			}
		} else if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && (site != "none" || r.URL.Path != "/") {
			http.Error(w, "DORM: refused, request from another site (Sec-Fetch-Site: "+site+"); open the dashboard at http://localhost:"+dashboardPort+"/", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
