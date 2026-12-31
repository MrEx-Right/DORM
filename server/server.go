// Package server is DORM's server mode ("dorm serve"): the dashboard and the
// scan engine as a service that runs around the clock, with a scan queue that
// survives restarts, scans that do not depend on an open browser tab, and
// scheduled database updates.
//
// It is a layer on top of DORM, not a fork of it. The package knows nothing
// about the engine: package main hands it the existing handlers and a few
// callbacks (Deps), and a queued scan is run by calling DORM's own /scan
// handler. See SERVER_MODE.md.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"gorm.io/gorm"
)

// Deps is everything server mode needs from DORM.
type Deps struct {
	Version string

	// Listen opens the dashboard's listeners (this machine only).
	Listen func(port string) ([]net.Listener, error)
	// Open starts DORM's storage and background services in the current
	// directory. It is called once, after the port has been taken.
	Open func(port string) (*gorm.DB, error)

	Routes http.Handler                    // the dashboard's API
	Guard  func(http.Handler) http.Handler // refuses requests from other sites

	Scan       http.HandlerFunc // GET /scan: runs one scan, streams its frames
	StopScan   func()           // cancels the scan Scan is running
	BeforeScan func()           // drops what earlier scans left in memory

	// SavePartial stores what a running scan has found so far.
	SavePartial func(scanID string, findings, timeouts []json.RawMessage) error
	// ScanStatus is a finished scan's status in the history.
	ScanStatus func(scanID string) string

	Updates []Update
}

// Update is a job the server repeats, always between two scans.
type Update struct {
	Name  string
	Every time.Duration

	// Load puts the copy on disk in use. When it returns nil a scan does not
	// need Run first: Run is then put off while scans wait. Optional.
	Load func() error
	// Run fetches the latest data and puts it in use. It ends early, with an
	// error and the old data still in use, when ctx is done.
	Run func(ctx context.Context) error
}

const (
	usage = `Usage: dorm serve [options]

Runs DORM as a server: no browser window, queued scans, scheduled updates.
The dashboard answers on this machine only; open it through an SSH tunnel:

  ssh -L 8080:127.0.0.1:8080 user@server

Options:
`
	// stopGrace is how long a stopping server waits for the running scan to
	// save its results.
	stopGrace = 30 * time.Second
)

// Run is "dorm serve". It returns the process exit code.
func Run(d Deps, args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.String("port", "8080", "dashboard port (on 127.0.0.1)")
	data := fs.String("data", "", "folder for the database, CVE data and templates (default: the current folder)")
	health := fs.Bool("health", false, "check a running server and exit: 0 = healthy")
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "dorm serve: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if n, err := strconv.Atoi(*port); err != nil || n < 1 || n > 65535 {
		fmt.Fprintf(os.Stderr, "dorm serve: %q is not a port\n", *port)
		return 2
	}
	if *health {
		return checkHealth(*port)
	}
	if err := serve(d, *port, *data); err != nil {
		log.Printf("[Server] %v", err)
		return 1
	}
	return 0
}

func serve(d Deps, port, data string) error {
	appDir, err := findAppDir()
	if err != nil {
		return err
	}
	if err := enterDataDir(appDir, data); err != nil {
		return err
	}

	// The port first: a second server started by mistake must fail before it
	// touches the database the first one is using.
	listeners, err := d.Listen(port)
	if err != nil {
		return err
	}
	db, err := d.Open(port)
	if err != nil {
		return err
	}
	q, err := newQueue(db, d)
	if err != nil {
		return fmt.Errorf("scan queue: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Handler:           d.Guard(routes(d, q, appDir)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func() { serveErr <- srv.Serve(ln) }()
	}

	wd, _ := os.Getwd()
	log.Printf("[Server] DORM %s is serving on http://127.0.0.1:%s (this machine only), data in %s", d.Version, port, wd)

	runnerDone := make(chan struct{})
	go func() {
		defer close(runnerDone)
		q.run(ctx)
	}()

	select {
	case err = <-serveErr:
		stop() // the listener failed: stop the scan as well
	case <-ctx.Done():
		log.Printf("[Server] Stopping; the running scan is stopped and its findings are saved")
	}
	<-runnerDone
	q.close()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if srv.Shutdown(shutdownCtx) != nil {
		_ = srv.Close()
	}
	log.Printf("[Server] Stopped")
	return err
}

// findAppDir is the folder that holds web/ and wordlists/: the current one,
// or the one the binary is in.
func findAppDir() (string, error) {
	var dirs []string
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		dirs = append(dirs, filepath.Dir(exe))
	}
	for _, dir := range dirs {
		if isFile(filepath.Join(dir, "web", "dashboard.html")) && isDir(filepath.Join(dir, "wordlists")) {
			return dir, nil
		}
	}
	return "", fmt.Errorf("web/ and wordlists/ not found in %v: keep them next to the dorm binary", dirs)
}

// enterDataDir makes data the working directory, where DORM keeps every file
// it writes, and puts the wordlists the engines read there.
func enterDataDir(appDir, data string) error {
	if data == "" {
		data = appDir
	}
	data, err := filepath.Abs(data)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	if err := copyWordlists(filepath.Join(appDir, "wordlists"), filepath.Join(data, "wordlists")); err != nil {
		return fmt.Errorf("copying the wordlists: %w", err)
	}
	return os.Chdir(data)
}

// copyWordlists copies the files dst does not have, or has in another size (an
// older release's). Lists the user added to dst are left alone.
func copyWordlists(src, dst string) error {
	from, err := os.Stat(src)
	if err != nil {
		return err
	}
	if to, err := os.Stat(dst); err == nil && os.SameFile(from, to) {
		return nil // the data folder is the app folder
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		target := filepath.Join(dst, e.Name())
		if have, err := os.Stat(target); err == nil && have.Size() == info.Size() {
			continue
		}
		if err := copyFile(filepath.Join(src, e.Name()), target); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// checkHealth is "dorm serve -health", for the container's health check: the
// image has no curl.
func checkHealth(port string) int {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}} // no proxy from the environment
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Printf("%s\n", body)
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
