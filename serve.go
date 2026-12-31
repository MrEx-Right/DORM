package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"DORM/analyzer"
	"DORM/cve"
	"DORM/models"
	"DORM/nuclei"
	"DORM/plugins/promptinjectionengine"
	"DORM/server"

	"gorm.io/gorm"
)

// ==========================================
// SERVER MODE ("dorm serve")
// ==========================================
//
// Everything server mode adds lives in the server package; this file hands it
// the parts of DORM it works with. See SERVER_MODE.md.

func runServer(args []string) int {
	return server.Run(server.Deps{
		Version:     dormVersion,
		Listen:      analyzer.ListenLoopback,
		Open:        openServer,
		Routes:      http.DefaultServeMux,
		Guard:       localOnly,
		Scan:        handleScan,
		StopScan:    cancelActiveScan,
		BeforeScan:  forgetLastScan,
		SavePartial: savePartialScan,
		ScanStatus:  scanStatus,
		Updates: []server.Update{
			{Name: "CVE database", Every: 24 * time.Hour, Load: cve.Load, Run: cve.Sync},
			{Name: "Nuclei templates", Every: 24 * time.Hour, Load: loadNuclei, Run: updateNuclei},
			{Name: "Exploit-DB list", Every: 24 * time.Hour, Load: readyExploitDB, Run: syncExploitDB}, // renews it once a week
			{Name: "Prompt injection payloads", Every: 24 * time.Hour, Run: func(context.Context) error {
				promptinjectionengine.StartBackgroundSync() // logs its own failures
				return nil
			}},
		},
	}, args)
}

// openServer is runDesktop without the browser and the blocking CVE sync.
func openServer(port string) (*gorm.DB, error) {
	dashboardPort = port
	analyzer.DashboardPort = port
	wireEngine()
	// A queued scan's login is stored until the scan ends. Without
	// secure_delete, SQLite would leave it readable in the file's free space.
	openStorage("dorm_engine.db?_secure_delete=on")
	registerRoutes()
	cve.StartKEVSync()
	go func() {
		if err := analyzer.StartAnalyzer(morphAnalyzerPort); err != nil {
			fmt.Println("Analyzer Error:", err)
		}
	}()
	return DB.db, nil
}

// loadNuclei loads the templates on disk.
func loadNuclei() error {
	nuclei.Reload()
	if nuclei.GetStatus().Loaded == 0 {
		return errors.New("no templates")
	}
	return nil
}

// updateNuclei fetches the latest templates unless they were checked for
// within the last day.
func updateNuclei(ctx context.Context) error {
	if time.Since(nuclei.GetStatus().CheckedAt) < 23*time.Hour {
		return nil
	}
	return nuclei.Sync(ctx)
}

func cancelActiveScan() {
	activeScanMu.Lock()
	cancel := activeScanCancel
	activeScanCancel = nil
	activeScanMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// forgetLastScan drops what earlier scans cached about their targets (site
// maps, endpoints, fingerprints). On the desktop it goes with the process; a
// server would still use it weeks later. The dashboard reads old site maps
// from the database.
func forgetLastScan() {
	models.SharedData.Clear()
	scanCache.Clear()
}

// savePartialScan writes a running scan's results so far to its history
// record. A record that is no longer "Running" is final and stays as it is.
func savePartialScan(scanID string, findings, timeouts []json.RawMessage) error {
	stats := map[string]int{}
	for _, f := range findings {
		var v struct{ Severity string }
		if err := json.Unmarshal(f, &v); err != nil {
			return err
		}
		stats[v.Severity]++
	}
	cols := map[string]any{"total_vulns": len(findings)}
	for col, v := range map[string]any{"vulnerabilities": findings, "severity_stats": stats, "timeouts": timeouts} {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		cols[col] = b
	}
	DB.Mutex.Lock()
	defer DB.Mutex.Unlock()
	return DB.db.Model(&DBScanRecord{}).Where("id = ? AND status = ?", scanID, "Running").Updates(cols).Error
}

func scanStatus(scanID string) string {
	rec, err := DB.GetByID(scanID)
	if err != nil {
		return ""
	}
	return rec.Status
}
