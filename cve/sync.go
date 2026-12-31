// Package cve provides the full CVEProject/cvelistV5 sync engine for DORM.
// It downloads the daily nightly snapshot (~280K CVEs), parses CVE JSON 5.0 format,
// builds an in-memory product index for O(1) search, and persists to cve_full.json.
package cve

import (
	"DORM/models"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	FullDBFile = "cve/cve_full.json"
)

// --- CVE JSON 5.0 Parse Structs ---

type cve5Root struct {
	CveMetadata struct {
		CveID string `json:"cveId"`
		State string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Affected []struct {
				Vendor   string `json:"vendor"`
				Product  string `json:"product"`
				Versions []struct {
					Version string `json:"version"`
					Status  string `json:"status"`
				} `json:"versions"`
			} `json:"affected"`
			Metrics []struct {
				CvssV40 *struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssV4_0"`
				CvssV31 *struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssV3_1"`
				CvssV30 *struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssV3_0"`
				CvssV20 *struct {
					BaseScore    float64 `json:"baseScore"`
					BaseSeverity string  `json:"baseSeverity"`
				} `json:"cvssV2_0"`
			} `json:"metrics"`
		} `json:"cna"`
	} `json:"containers"`
}

// --- In-Memory Index ---

var (
	MemoryDB     []models.LocalCVE
	productIndex map[string][]int
	indexMu      sync.RWMutex

	loadMu sync.Mutex
	loaded os.FileInfo // the file MemoryDB came from
)

// --- URL Builder ---

// knownTimestamps lists the hour-tags CVEProject uses in release names,
// ordered newest-first so we always prefer the most recent snapshot.
// CVEProject publishes at various times throughout the day (checked 2026-07-16:
// 1100Z confirmed). The list covers every hour from 23:00 down to 00:00 UTC.
var knownTimestamps = []string{
	"2300Z", "2200Z", "2100Z", "2000Z", "1900Z",
	"1800Z", "1700Z", "1600Z", "1500Z", "1400Z",
	"1300Z", "1200Z", "1100Z", "1000Z", "0900Z",
	"0800Z", "0700Z", "0600Z", "0500Z", "0400Z",
	"0300Z", "0200Z", "0100Z", "0000Z",
}

// probeSnapshotURL finds the latest available nightly ZIP on GitHub
// by HEAD-checking candidate URLs (today + yesterday × known timestamps).
// Falls back to the oldest known URL if all probes fail (e.g., no network).
func probeSnapshotURL() string {
	client := &http.Client{Timeout: 8 * time.Second}
	now := time.Now().UTC()

	days := []string{
		now.Format("2006-01-02"),
		now.AddDate(0, 0, -1).Format("2006-01-02"),
		now.AddDate(0, 0, -2).Format("2006-01-02"),
	}

	for _, d := range days {
		for _, ts := range knownTimestamps {
			candidate := fmt.Sprintf(
				"https://github.com/CVEProject/cvelistV5/releases/download/cve_%s_%s/%s_all_CVEs_at_midnight.zip.zip",
				d, ts, d,
			)
			resp, err := client.Head(candidate)
			if err == nil && resp.StatusCode == 200 {
				fmt.Printf("[+] CVE Probe: Found release cve_%s_%s\n", d, ts)
				return candidate
			}
		}
	}

	// Absolute last resort: return yesterday 1900Z without probing
	d := now.AddDate(0, 0, -1).Format("2006-01-02")
	fmt.Println("[~] CVE Probe: All HEAD checks failed, using yesterday 1900Z as last resort.")
	return fmt.Sprintf(
		"https://github.com/CVEProject/cvelistV5/releases/download/cve_%s_1900Z/%s_all_CVEs_at_midnight.zip.zip",
		d, d,
	)
}

// get is http.Get with a time limit for the whole answer.
func get(ctx context.Context, limit time.Duration, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return (&http.Client{Timeout: limit}).Do(req)
}

type githubRelease struct {
	PublishedAt time.Time `json:"published_at"`
	Assets []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func getLatestURLs(ctx context.Context) (fullURL, deltaURL string, publishedAt time.Time, err error) {
	resp, err := get(ctx, 15*time.Second, "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest")
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return "", "", time.Time{}, fmt.Errorf("github api returned %d", resp.StatusCode)
	}

	var release githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", "", time.Time{}, err
	}

	// Two-pass asset selection:
	// Pass 1 — collect all candidates.
	// Pass 2 — prefer end-of-day delta (most comprehensive) over intraday ones.
	var endOfDayDeltaURL string
	var anyDeltaURL string

	for _, asset := range release.Assets {
		name := asset.Name
		switch {
		case strings.Contains(name, "all_CVEs") && strings.HasSuffix(name, ".zip.zip"):
			fullURL = asset.BrowserDownloadURL

		case strings.Contains(name, "delta_CVEs") &&
			strings.HasSuffix(name, ".zip") &&
			!strings.HasSuffix(name, ".zip.zip"):
			// end-of-day delta is the gold standard — covers every CVE change
			// published throughout the day, not just the midnight snapshot delta.
			if strings.Contains(name, "at_end_of_day") {
				endOfDayDeltaURL = asset.BrowserDownloadURL
			} else {
				anyDeltaURL = asset.BrowserDownloadURL
			}
		}
	}

	// Prefer end-of-day delta; fall back to any other delta variant.
	if endOfDayDeltaURL != "" {
		deltaURL = endOfDayDeltaURL
		fmt.Println("[+] CVE Database: End-of-day delta available, using it.")
	} else if anyDeltaURL != "" {
		deltaURL = anyDeltaURL
	}

	if fullURL == "" {
		return "", "", time.Time{}, fmt.Errorf("could not find full url")
	}
	return fullURL, deltaURL, release.PublishedAt, nil
}

// maxDeltaDays is how many missed days are caught up with daily deltas
// (a few MB each) before the full snapshot (some 700 MB) is fetched instead.
const maxDeltaDays = 30

// SyncFullDatabase downloads and loads the CVEProject nightly snapshot.
// Blocks until complete; safe to call at startup.
func SyncFullDatabase() {
	if err := Sync(context.Background()); err != nil {
		fmt.Printf("[-] CVE Database: %v\n", err)
	}
}

// Sync brings the local snapshot up to the latest CVEProject release and
// loads it. When that fails, whatever is on disk is loaded and the error says
// what went wrong. ctx ends the downloads.
//
// The file's modification time is the moment its content is complete up to:
// the release a delta came from, or midnight of the day a full snapshot was
// taken.
func Sync(ctx context.Context) error {
	_ = os.MkdirAll(filepath.Dir(FullDBFile), os.ModePerm)

	fileInfo, err := os.Stat(FullDBFile)
	hasLocal := err == nil

	fmt.Println("[*] CVE Database: Checking for updates...")
	fullURL, deltaURL, publishedAt, err := getLatestURLs(ctx)
	if err != nil {
		apiErr := fmt.Errorf("GitHub release API: %w", err)
		if hasLocal && Load() == nil {
			return apiErr // offline or rate limited: not a reason to fetch 700 MB again
		}
		if ctx.Err() != nil {
			return apiErr
		}
		fmt.Printf("[-] CVE Database: %v — probing known release timestamps...\n", apiErr)
		fullURL, deltaURL, publishedAt = probeSnapshotURL(), "", time.Time{}
	} else if hasLocal {
		if !fileInfo.ModTime().Before(publishedAt) {
			fmt.Println("[+] CVE Database: Local snapshot is up-to-date.")
			err := Load()
			if err == nil {
				return nil
			}
			fmt.Printf("[-] CVE Database: %v. Downloading it again...\n", err)
		} else if deltaURL != "" {
			if urls := deltaChain(fileInfo.ModTime(), publishedAt, deltaURL); urls != nil {
				err := downloadAndProcessDeltas(ctx, urls, publishedAt)
				if err == nil {
					return Load()
				}
				// A line that broke off a few MB does not carry 700: keep
				// what is here and try the deltas again later.
				if errors.Is(err, errDownload) && Load() == nil {
					return fmt.Errorf("delta: %w", err)
				}
				fmt.Printf("[-] CVE Delta failed: %v. Falling back to full download...\n", err)
			}
		}
	}

	fmt.Printf("[*] CVE Database: Downloading nightly snapshot...\n    %s\n", fullURL)

	if err := downloadAndProcess(ctx, fullURL); err != nil {
		if hasLocal {
			fmt.Println("[~] CVE Database: Keeping the previous snapshot...")
			_ = Load()
		} else {
			fmt.Println("[~] CVE Database: No local snapshot available.")
		}
		return fmt.Errorf("snapshot failed: %w", err)
	}
	// The snapshot ends at midnight; today's changes are in the delta.
	if deltaURL != "" {
		if err := downloadAndProcessDeltas(ctx, []string{deltaURL}, publishedAt); err != nil {
			fmt.Printf("[-] CVE Delta failed: %v. It is fetched again on the next sync.\n", err)
		}
	}
	return Load()
}

// deltaChain lists the deltas that lead from a snapshot complete up to asOf
// to the latest release. A delta only holds the changes since midnight UTC of
// its own day, so each day in between needs its end-of-day delta: applying
// only the latest one lost every CVE published on the days it skipped.
// nil = too many days missed, download the full snapshot.
func deltaChain(asOf, publishedAt time.Time, latest string) []string {
	day := asOf.UTC().Truncate(24 * time.Hour)
	last := releaseDay(latest)
	if last.IsZero() {
		last = publishedAt.UTC().Truncate(24 * time.Hour)
	}
	if last.Sub(day) > maxDeltaDays*24*time.Hour {
		return nil
	}
	var urls []string
	for ; day.Before(last); day = day.AddDate(0, 0, 1) {
		d := day.Format("2006-01-02")
		urls = append(urls, fmt.Sprintf(
			"https://github.com/CVEProject/cvelistV5/releases/download/cve_%s_at_end_of_day/%s_delta_CVEs_at_end_of_day.zip", d, d))
	}
	return append(urls, latest)
}

var releaseDayRe = regexp.MustCompile(`/cve_(\d{4}-\d{2}-\d{2})_`)

// releaseDay is the day (midnight UTC) in a release download URL.
func releaseDay(u string) time.Time {
	m := releaseDayRe.FindStringSubmatch(u)
	if m == nil {
		return time.Time{}
	}
	t, _ := time.Parse("2006-01-02", m[1])
	return t
}

// writeSnapshot replaces the database file in one step, so a DORM closed in
// the middle of it leaves the old file, not half of the new one (which would
// count as up to date and never load). asOf becomes its modification time.
func writeSnapshot(data []byte, asOf time.Time) error {
	tmp := FullDBFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if !asOf.IsZero() {
		if err := os.Chtimes(tmp, asOf, asOf); err != nil {
			return err
		}
	}
	return os.Rename(tmp, FullDBFile)
}

// --- Download & Process ---

func downloadAndProcess(ctx context.Context, zipURL string) error {
	resp, err := get(ctx, 15*time.Minute, zipURL)
	if err != nil {
		return fmt.Errorf("network error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return fmt.Errorf("download failed with HTTP %d for URL: %s", resp.StatusCode, zipURL)
	}

	var records []models.LocalCVE
	err = withZipFile(FullDBFile+".zip.part", resp.Body, func(zr *zip.Reader, size int64) error {
		fmt.Printf("[*] CVE Database: Downloaded %.1f MB, parsing...\n", float64(size)/1024/1024)
		records, err = processEntries(zr)
		return err
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("no CVE records in %s", zipURL)
	}

	fmt.Printf("[+] CVE Database: Parsed %d CVEs, writing to disk...\n", len(records))
	outBytes, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal error: %v", err)
	}
	return writeSnapshot(outBytes, releaseDay(zipURL))
}

// withZipFile writes r to a temporary file at path and opens it as a ZIP: the
// full snapshot is some 700 MB, with an archive of the same size inside, too
// much to hold in memory on a small server.
func withZipFile(path string, r io.Reader, use func(zr *zip.Reader, size int64) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(path)
	}()
	n, err := io.Copy(f, r)
	if err != nil {
		return fmt.Errorf("read error: %w", err)
	}
	zr, err := zip.NewReader(f, n)
	if err != nil {
		return fmt.Errorf("zip open error: %w", err)
	}
	return use(zr, n)
}

// downloadAndProcessDeltas applies the deltas to the local snapshot, oldest
// first. Any failure leaves the snapshot as it was.
func downloadAndProcessDeltas(ctx context.Context, urls []string, asOf time.Time) error {
	var deltaRecords []models.LocalCVE
	for _, u := range urls {
		fmt.Printf("[*] CVE Database: Downloading delta snapshot...\n    %s\n", u)
		recs, err := downloadDelta(ctx, u)
		if err != nil {
			return err
		}
		deltaRecords = append(deltaRecords, recs...)
	}

	fmt.Printf("[*] CVE Database: Parsed %d delta CVEs. Merging with local DB...\n", len(deltaRecords))
	return mergeDelta(deltaRecords, asOf)
}

// errDownload is a delta the network did not deliver, as opposed to one that
// does not exist or cannot be used.
var errDownload = errors.New("download error")

func downloadDelta(ctx context.Context, zipURL string) ([]models.LocalCVE, error) {
	resp, err := get(ctx, 15*time.Minute, zipURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDownload, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		err := fmt.Errorf("HTTP %d from GitHub", resp.StatusCode)
		if resp.StatusCode != http.StatusNotFound {
			err = fmt.Errorf("%w: %v", errDownload, err)
		}
		return nil, err
	}

	fmt.Println("[*] CVE Database: Reading delta ZIP into memory...")
	zipData, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDownload, err)
	}

	zipReader, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, fmt.Errorf("zip open error: %v", err)
	}

	return processEntries(zipReader)
}

func mergeDelta(deltaRecords []models.LocalCVE, asOf time.Time) error {
	existingData, err := os.ReadFile(FullDBFile)
	if err != nil {
		return fmt.Errorf("failed to read local db for merge: %v", err)
	}

	var localDB []models.LocalCVE
	if err := json.Unmarshal(existingData, &localDB); err != nil {
		return fmt.Errorf("failed to parse local db: %v", err)
	}

	cveMap := make(map[string]int)
	for i, rec := range localDB {
		cveMap[rec.ID] = i
	}

	updates, adds := 0, 0
	for _, deltaRec := range deltaRecords {
		if idx, exists := cveMap[deltaRec.ID]; exists {
			localDB[idx] = deltaRec
			updates++
		} else {
			localDB = append(localDB, deltaRec)
			cveMap[deltaRec.ID] = len(localDB) - 1
			adds++
		}
	}
	fmt.Printf("[+] CVE Database: %d updated, %d added. Writing to disk...\n", updates, adds)

	outBytes, err := json.MarshalIndent(localDB, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal error: %v", err)
	}

	return writeSnapshot(outBytes, asOf)
}

func processEntries(zipReader *zip.Reader) ([]models.LocalCVE, error) {
	var records []models.LocalCVE
	processed := 0
	skipReasons := map[string]int{
		"state":   0, // REJECTED / RESERVED
		"no_desc": 0, // no usable description in any language
		"no_prod": 0, // no product AND no vendor AND no desc hint
	}

	for _, f := range zipReader.File {
		base := path.Base(f.Name)

		// Handle nested ZIP (.zip.zip case)
		if strings.HasSuffix(strings.ToLower(f.Name), ".zip") {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			err = withZipFile(FullDBFile+".inner.zip.part", rc, func(zr *zip.Reader, _ int64) error {
				inner, err := processEntries(zr)
				records = append(records, inner...)
				return err
			})
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			continue
		}

		if !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		if !strings.HasPrefix(base, "CVE-") {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			continue
		}

		rec, skipReason := parseCVE5(data)
		if rec == nil {
			skipReasons[skipReason]++
			continue
		}

		records = append(records, *rec)
		processed++
		if processed%20000 == 0 {
			fmt.Printf("[*] CVE Database: Processed %d records...\n", processed)
		}
	}
	totalSkipped := skipReasons["state"] + skipReasons["no_desc"] + skipReasons["no_prod"]
	fmt.Printf("[+] CVE Database: %d parsed, %d skipped (state=%d, no_desc=%d, no_product=%d)\n",
		processed, totalSkipped, skipReasons["state"], skipReasons["no_desc"], skipReasons["no_prod"])
	return records, nil
}

// --- CVE JSON 5.0 Parser ---

// parseCVE5 parses a single CVE JSON 5.0 file into a LocalCVE record.
// Returns (nil, reason) when the entry should be discarded.
// Skip reasons:
//   - "state"   : entry is REJECTED or RESERVED (no real data)
//   - "no_desc" : no description found in any language
//   - "no_prod" : cannot derive a product identifier by any fallback
func parseCVE5(data []byte) (*models.LocalCVE, string) {
	var root cve5Root
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, "state"
	}

	// Only REJECTED and RESERVED are genuinely useless.
	state := root.CveMetadata.State
	if state == "REJECTED" || state == "RESERVED" {
		return nil, "state"
	}

	// --- Description: prefer English, fall back to any language ---
	desc := ""
	var anyLangDesc string
	for _, d := range root.Containers.CNA.Descriptions {
		switch d.Lang {
		case "en":
			desc = d.Value
		case "en-US", "en-GB":
			if desc == "" {
				desc = d.Value
			}
		default:
			if anyLangDesc == "" {
				anyLangDesc = d.Value
			}
		}
	}
	if desc == "" {
		desc = anyLangDesc // last resort: non-English description
	}
	if desc == "" {
		return nil, "no_desc"
	}

	// --- CVSS score ---
	var cvss float64
	severity := ""
	for _, m := range root.Containers.CNA.Metrics {
		if m.CvssV40 != nil && m.CvssV40.BaseScore > 0 {
			cvss = m.CvssV40.BaseScore
			severity = strings.ToUpper(m.CvssV40.BaseSeverity)
			break
		}
		if m.CvssV31 != nil && m.CvssV31.BaseScore > 0 && cvss == 0 {
			cvss = m.CvssV31.BaseScore
			severity = strings.ToUpper(m.CvssV31.BaseSeverity)
		}
		if m.CvssV30 != nil && m.CvssV30.BaseScore > 0 && cvss == 0 {
			cvss = m.CvssV30.BaseScore
			severity = strings.ToUpper(m.CvssV30.BaseSeverity)
		}
		if m.CvssV20 != nil && m.CvssV20.BaseScore > 0 && cvss == 0 {
			cvss = m.CvssV20.BaseScore
			severity = strings.ToUpper(m.CvssV20.BaseSeverity)
		}
	}
	if cvss == 0 {
		cvss = EstimateCVSS(desc)
	}
	if severity == "" {
		severity = CVSSToSeverity(cvss)
	}

	// --- Product resolution: 3-tier fallback ---
	vendor, product, version := "", "", ""
	if len(root.Containers.CNA.Affected) > 0 {
		aff := root.Containers.CNA.Affected[0]
		vendor = strings.ToLower(strings.TrimSpace(aff.Vendor))
		product = strings.ToLower(strings.TrimSpace(aff.Product))
		if len(aff.Versions) > 0 {
			version = aff.Versions[0].Version
		}
	}

	// Tier 1: clean up placeholder values
	if product == "n/a" || product == "none" || product == "unspecified" {
		product = ""
	}
	if vendor == "n/a" || vendor == "none" || vendor == "unspecified" {
		vendor = ""
	}

	// Tier 2: fall back to vendor when product is missing
	if product == "" && vendor != "" {
		product = vendor
	}

	// Tier 3: extract a hint from the description.
	// Looks for patterns like "in X ", "in the X ", "plugin X", "software X".
	if product == "" {
		product = extractProductHint(desc)
	}

	if product == "" {
		return nil, "no_prod"
	}

	if len(desc) > 400 {
		runes := []rune(desc)
		if len(runes) > 397 {
			desc = string(runes[:397]) + "..."
		}
	}

	return &models.LocalCVE{
		ID:            root.CveMetadata.CveID,
		VendorProject: vendor,
		Product:       product,
		Version:       version,
		CVSS:          cvss,
		Severity:      severity,
		Description:   desc,
	}, ""
}

// extractProductHint attempts to derive a product name from a CVE description
// by scanning for common grammatical patterns used in vulnerability write-ups.
func extractProductHint(desc string) string {
	descLower := strings.ToLower(desc)

	// Patterns: "vulnerability in X", "issue in X", "flaw in X", "bug in X",
	//           "in the X plugin", "in X before", "affecting X"
	patterns := []struct{ prefix, stop string }{
		{"vulnerability in the ", " "},
		{"vulnerability in ", " "},
		{"issue in the ", " "},
		{"issue in ", " "},
		{"flaw in the ", " "},
		{"flaw in ", " "},
		{"in the ", " plugin"},
		{"in the ", " component"},
		{"in the ", " module"},
		{"affecting ", " "},
	}

	for _, p := range patterns {
		idx := strings.Index(descLower, p.prefix)
		if idx < 0 {
			continue
		}
		start := idx + len(p.prefix)
		end := strings.Index(descLower[start:], p.stop)
		if end < 0 {
			// take up to next space or end
			end = strings.IndexAny(descLower[start:], " ,.(")
		}
		if end < 0 {
			end = len(descLower) - start
		}
		hint := strings.TrimSpace(desc[start : start+end])
		hint = strings.ToLower(hint)
		// Sanity: reject if it looks like noise
		if len(hint) >= 2 && len(hint) <= 60 &&
			!strings.ContainsAny(hint, "<>{}") {
			return hint
		}
	}
	return ""
}

// --- Load from Disk + Build Index ---

// Load puts the snapshot on disk in use, unless it already is.
func Load() error {
	fi, err := os.Stat(FullDBFile)
	if err != nil {
		return err
	}
	loadMu.Lock()
	defer loadMu.Unlock()
	if loaded != nil && os.SameFile(loaded, fi) && loaded.ModTime().Equal(fi.ModTime()) && loaded.Size() == fi.Size() {
		return nil
	}
	if err := loadFromDisk(); err != nil {
		return err
	}
	loaded = fi
	return nil
}

func loadFromDisk() error {
	fmt.Println("[*] CVE Database: Loading...")
	data, err := os.ReadFile(FullDBFile)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", FullDBFile, err)
	}

	var records []models.LocalCVE
	if err := json.Unmarshal(data, &records); err != nil {
		return fmt.Errorf("%s is damaged: %w", FullDBFile, err)
	}

	index := make(map[string][]int, len(records)*2)
	for i, rec := range records {
		index[rec.Product] = append(index[rec.Product], i)
		if rec.VendorProject != "" {
			vKey := rec.VendorProject + ":" + rec.Product
			index[vKey] = append(index[vKey], i)
		}
	}

	indexMu.Lock()
	MemoryDB = records
	productIndex = index
	indexMu.Unlock()

	fmt.Printf("[+] CVE Database: %d CVEs ready in RAM (product index: %d keys).\n", len(records), len(index))
	return nil
}

// --- Search ---

// Search performs a fast indexed CVE lookup by product name.
// It limits results to 50 for UI queries (version == ""), but returns all matches for engine scans.
func Search(product, version string) []models.LocalCVE {
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil
	}

	indexMu.RLock()
	defer indexMu.RUnlock()

	if productIndex == nil {
		return searchLinear(product)
	}

	var matches []models.LocalCVE
	limit := 50
	if version != "" {
		limit = 0 // No limit for engine scans, let plugins filter by version accurately
	}

	// 1. If searching for CVE ID explicitly (e.g. from UI)
	if strings.HasPrefix(product, "cve-") {
		for _, cve := range MemoryDB {
			if strings.Contains(strings.ToLower(cve.ID), product) {
				matches = append(matches, cve)
				if limit > 0 && len(matches) >= limit {
					return matches
				}
			}
		}
		if len(matches) > 0 {
			return matches
		}
	}

	// 2. O(1) Index Lookup by product name
	// productIndex[product] already contains ALL records where Product == product.
	seen := make(map[int]struct{})
	
	// Probe the direct product key.
	keysToProbe := []string{product}
	
	for _, key := range keysToProbe {
		for _, idx := range productIndex[key] {
			if _, ok := seen[idx]; ok {
				continue
			}
			seen[idx] = struct{}{}
			matches = append(matches, MemoryDB[idx])
			if limit > 0 && len(matches) >= limit {
				return matches
			}
		}
	}
	return matches
}


func searchLinear(product string) []models.LocalCVE {
	var out []models.LocalCVE
	for _, cve := range MemoryDB {
		if strings.Contains(strings.ToLower(cve.ID), product) || strings.Contains(cve.Product, product) || strings.Contains(product, cve.Product) {
			out = append(out, cve)
			if len(out) >= 50 {
				break
			}
		}
	}
	return out
}

// GetCVEByID returns a specific CVE record by its ID.
func GetCVEByID(id string) *models.LocalCVE {
	id = strings.ToUpper(strings.TrimSpace(id))
	if id == "" {
		return nil
	}

	indexMu.RLock()
	defer indexMu.RUnlock()

	// Simple linear search since ID lookups are rare (1 per specific scan)
	// and we don't have an ID index. MemoryDB is fast enough for occasional lookups.
	for _, cve := range MemoryDB {
		if cve.ID == id {
			return &cve
		}
	}
	return nil
}

// GetStats returns database statistics.
func GetStats() map[string]interface{} {
	indexMu.RLock()
	defer indexMu.RUnlock()
	
	var critical, high, medium, low int
	for _, cve := range MemoryDB {
		if cve.CVSS >= 9.0 {
			critical++
		} else if cve.CVSS >= 7.0 {
			high++
		} else if cve.CVSS >= 4.0 {
			medium++
		} else if cve.CVSS > 0 {
			low++
		}
	}
	
	return map[string]interface{}{
		"total_cves": len(MemoryDB),
		"index_keys": len(productIndex),
		"db_file":    FullDBFile,
		"severity_counts": map[string]int{
			"critical": critical,
			"high":     high,
			"medium":   medium,
			"low":      low,
		},
	}
}

// GetThreatRadar returns the latest 30 High/Critical CVEs (CVSS >= 7.0),
// scanning backwards since newer CVEs are appended near the end of MemoryDB.
// Used to populate the CVE Center's explorer table by default, before the
// user has typed a search query.
func GetThreatRadar() []models.LocalCVE {
	indexMu.RLock()
	defer indexMu.RUnlock()

	var radar []models.LocalCVE
	// Scan backwards assuming newer CVEs are near the end
	for i := len(MemoryDB) - 1; i >= 0; i-- {
		if MemoryDB[i].CVSS >= 7.0 {
			radar = append(radar, MemoryDB[i])
			if len(radar) >= 30 {
				break
			}
		}
	}
	return radar
}

// GetFirst returns the first n CVE records (thread-safe).
func GetFirst(n int) []models.LocalCVE {
	indexMu.RLock()
	defer indexMu.RUnlock()
	if n > len(MemoryDB) {
		n = len(MemoryDB)
	}
	result := make([]models.LocalCVE, n)
	copy(result, MemoryDB[:n])
	return result
}

// --- Helpers ---

func EstimateCVSS(description string) float64 {
	desc := strings.ToLower(description)
	switch {
	case strings.Contains(desc, "remote code execution") || strings.Contains(desc, "arbitrary code") || strings.Contains(desc, "rce"):
		return 9.8
	case strings.Contains(desc, "deserialization") || strings.Contains(desc, "untrusted data"):
		return 9.5
	case strings.Contains(desc, "authentication bypass") || strings.Contains(desc, "ssrf"):
		return 9.1
	case strings.Contains(desc, "privilege escalation"):
		return 8.8
	case strings.Contains(desc, "buffer overflow") || strings.Contains(desc, "use-after-free"):
		return 8.6
	case strings.Contains(desc, "sql injection") || strings.Contains(desc, "xxe"):
		return 8.5
	case strings.Contains(desc, "path traversal") || strings.Contains(desc, "local file inclusion"):
		return 7.5
	case strings.Contains(desc, "information disclosure") || strings.Contains(desc, "sensitive information"):
		return 6.5
	case strings.Contains(desc, "cross-site scripting") || strings.Contains(desc, "xss") || strings.Contains(desc, "csrf"):
		return 6.1
	case strings.Contains(desc, "denial of service") || strings.Contains(desc, "dos"):
		return 5.5
	default:
		return 7.5
	}
}

func CVSSToSeverity(cvss float64) string {
	switch {
	case cvss >= 9.0:
		return "CRITICAL"
	case cvss >= 7.0:
		return "HIGH"
	case cvss >= 4.0:
		return "MEDIUM"
	case cvss > 0:
		return "LOW"
	default:
		return "INFO"
	}
}
