package nuclei

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"DORM/models"
)

// ==========================================
// TEMPLATE STORE & ASYNC SYNC
// ==========================================
//
// The templates live in nuclei-templates/ next to DORM: the latest
// projectdiscovery/nuclei-templates release as one archive (templates.zip,
// read in place, never extracted) and the user's own custom/ folder, which
// an update never touches. DORM starts with what is on disk and checks
// GitHub for a newer release in the background, so startup is never
// blocked on a download.

const (
	// Dir is the templates folder, relative to DORM's working directory.
	Dir = "nuclei-templates"

	stateFile     = ".dorm-sync.json"
	archiveFile   = "templates.zip"
	customDir     = "custom"
	releaseAPI    = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"
	checkInterval = 24 * time.Hour
	maxZip        = 400 << 20
)

// Status is the template store's state (GET /api/nuclei/status).
type Status struct {
	Version    string         `json:"version"`
	SyncedAt   time.Time      `json:"syncedAt"`
	CheckedAt  time.Time      `json:"checkedAt"`
	Loaded     int            `json:"loaded"`
	BySeverity map[string]int `json:"bySeverity"`
	OAST       int            `json:"oast"`
	Skipped    map[string]int `json:"skipped"`
	Syncing    bool           `json:"syncing"`
	Progress   string         `json:"progress,omitempty"`
	LastError  string         `json:"lastError,omitempty"`
}

type syncState struct {
	Version   string    `json:"version"`
	SyncedAt  time.Time `json:"syncedAt"`
	CheckedAt time.Time `json:"checkedAt"`
}

var (
	mu        sync.RWMutex
	templates []*Template
	status    = Status{BySeverity: map[string]int{}, Skipped: map[string]int{}}
	syncing   atomic.Bool
)

// Start loads the templates on disk and, in the background, fetches the
// latest release when there is none or the last check is a day old.
func Start() {
	go func() {
		Reload()
		st := readState()
		if st.Version == "" || time.Since(st.CheckedAt) > checkInterval {
			if err := Sync(context.Background()); err != nil {
				fmt.Printf("[Nuclei] Template sync failed: %v\n", err)
			}
		}
	}()
}

// Reload re-reads the templates folder.
func Reload() {
	res := LoadLibrary(filepath.Join(Dir, archiveFile), filepath.Join(Dir, customDir))
	st := readState()
	bySev := map[string]int{}
	oast := 0
	for _, t := range res.Templates {
		bySev[t.Severity]++
		if t.needOAST {
			oast++
		}
	}
	mu.Lock()
	templates = res.Templates
	status.Version = st.Version
	status.SyncedAt = st.SyncedAt
	status.CheckedAt = st.CheckedAt
	status.Loaded = len(res.Templates)
	status.BySeverity = bySev
	status.OAST = oast
	status.Skipped = res.Skipped
	mu.Unlock()
	skipped := 0
	for _, n := range res.Skipped {
		skipped += n
	}
	fmt.Printf("[Nuclei] %d templates loaded (%s), %d skipped as unsupported\n", len(res.Templates), orNone(st.Version), skipped)
}

func orNone(v string) string {
	if v == "" {
		return "no release synced"
	}
	return v
}

// GetStatus returns the store's status.
func GetStatus() Status {
	mu.RLock()
	defer mu.RUnlock()
	s := status
	s.Syncing = syncing.Load()
	return s
}

func setProgress(p string, err error) {
	mu.Lock()
	status.Progress = p
	if err != nil {
		status.LastError = err.Error()
	} else if p == "" {
		status.LastError = ""
	}
	mu.Unlock()
}

// ErrSyncRunning is returned while another sync is in progress.
var ErrSyncRunning = errors.New("a template sync is already running")

// Sync downloads the latest nuclei-templates release if it is newer than
// the one on disk, swaps it in and reloads. ctx ends the download.
func Sync(ctx context.Context) (err error) {
	if !syncing.CompareAndSwap(false, true) {
		return ErrSyncRunning
	}
	defer syncing.Store(false)
	defer func() { setProgress("", err) }()

	client := &http.Client{Timeout: 10 * time.Minute, Transport: models.BackgroundRoundTripper()}

	setProgress("Checking the latest release", nil)
	tag, zipURL, err := latestRelease(ctx, client)
	if err != nil {
		return err
	}
	st := readState()
	archive := filepath.Join(Dir, archiveFile)
	if tag == st.Version && fileExists(archive) {
		st.CheckedAt = time.Now()
		writeState(st)
		mu.Lock()
		status.CheckedAt = st.CheckedAt
		mu.Unlock()
		fmt.Printf("[Nuclei] Templates up to date (%s)\n", tag)
		if GetStatus().Loaded == 0 {
			Reload()
		}
		return nil
	}

	setProgress("Downloading "+tag, nil)
	fmt.Printf("[Nuclei] Downloading templates %s ...\n", tag)
	if err := os.MkdirAll(Dir, 0o755); err != nil {
		return err
	}
	part := archive + ".part"
	defer func() { _ = os.Remove(part) }()
	if err := download(ctx, client, zipURL, part); err != nil {
		return err
	}
	if err := checkArchive(part); err != nil {
		return err
	}
	if err := os.Rename(part, archive); err != nil {
		return fmt.Errorf("replacing %s: %w", archive, err)
	}

	now := time.Now()
	writeState(syncState{Version: tag, SyncedAt: now, CheckedAt: now})
	setProgress("Loading templates", nil)
	Reload()
	return nil
}

func latestRelease(ctx context.Context, c *http.Client) (tag, zipURL string, err error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, releaseAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "DORM-template-sync")
	resp, err := c.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GitHub release API: HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName    string `json:"tag_name"`
		ZipballURL string `json:"zipball_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return "", "", err
	}
	if rel.TagName == "" || rel.ZipballURL == "" {
		return "", "", errors.New("GitHub release API: no tag or zipball")
	}
	return rel.TagName, rel.ZipballURL, nil
}

func download(ctx context.Context, c *http.Client, u, dst string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("User-Agent", "DORM-template-sync")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxZip+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxZip {
		return errors.New("download: release archive is too large")
	}
	return nil
}

// checkArchive makes sure a download is a release archive with templates.
func checkArchive(p string) error {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return fmt.Errorf("release archive: %w", err)
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		if loadable(archivePath(f.Name)) {
			return nil
		}
	}
	return errors.New("release archive has no http/ templates")
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func readState() syncState {
	var st syncState
	b, err := os.ReadFile(filepath.Join(Dir, stateFile))
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func writeState(st syncState) {
	b, _ := json.MarshalIndent(st, "", "  ")
	_ = os.MkdirAll(Dir, 0o755)
	_ = os.WriteFile(filepath.Join(Dir, stateFile), b, 0o644)
}

// ==========================================
// SELECTION
// ==========================================

// Filter picks the templates a scan runs.
type Filter struct {
	Severities  []string // empty = every severity
	Tags        []string // a template with any of these (empty = all)
	ExcludeTags []string // a template with any of these is left out
	IDs         []string // only these templates (empty = all)
	OAST        bool     // the scan has an OOB server: interactsh templates can run
}

// DefaultExcludeTags are left out unless the user clears them: they flood
// or knock over the target, or spray credentials.
var DefaultExcludeTags = []string{"dos", "fuzz", "fuzzing", "bruteforce"}

// Select returns the loaded templates f allows, most severe first.
func Select(f Filter) []*Template {
	set := func(xs []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range xs {
			if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
				m[x] = true
			}
		}
		return m
	}
	sev, inc, exc, ids := set(f.Severities), set(f.Tags), set(f.ExcludeTags), set(f.IDs)
	mu.RLock()
	defer mu.RUnlock()
	var out []*Template
	for _, t := range templates {
		if len(ids) > 0 && !ids[strings.ToLower(t.ID)] {
			continue
		}
		if len(sev) > 0 && !sev[t.Severity] {
			continue
		}
		if t.needOAST && !f.OAST {
			continue
		}
		if len(inc) > 0 && !anyTag(t.Tags, inc) {
			continue
		}
		if len(ids) == 0 && anyTag(t.Tags, exc) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func anyTag(tags []string, set map[string]bool) bool {
	for _, t := range tags {
		if set[t] {
			return true
		}
	}
	return false
}
