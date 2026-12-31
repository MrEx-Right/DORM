# DORM Server Mode

`dorm serve` runs DORM as a service on a server, around the clock:

- scans wait in a **queue** that survives restarts, and run one after the other;
- a scan does **not depend on the browser**: close the tab, come back later and watch it live again;
- findings are saved **while the scan runs**, so a crash does not lose them;
- the CVE database, Nuclei templates, Exploit-DB list and prompt injection payloads **update by themselves**;
- it stops cleanly, and runs under **systemd** or **Docker** with a health check.

Desktop use does not change: `go run .` or `DORM.exe` without arguments starts DORM as before, and none of the above is active there.

> **Only scan systems you are authorized to test.** A server that scans unattended makes this more important, not less.

## Access: SSH tunnel only

Server mode has **no login yet**. The dashboard and the analyzer proxy therefore listen on the server's own `127.0.0.1` and nowhere else, and no option changes that. Open it from your computer through SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@your-server
```

Then browse to <http://localhost:8080>. Do not publish the port with a reverse proxy: whoever reaches the dashboard can start scans from your server and read every result. Any user with a shell on the server can reach it too.

## Install with Docker

Needs a Linux server with Docker Compose, and a clone of this repository.

```bash
docker compose -f server/deploy/docker-compose.yml up -d --build
docker compose -f server/deploy/docker-compose.yml logs -f
```

The container uses the host's network on purpose: the dashboard then sits on the server's own `127.0.0.1`, and scans leave from the server's address. Data is kept in the `dorm-data` volume. To update, pull the repository and run the first command again.

### Trying it on Docker Desktop (Windows, macOS)

Docker Desktop has no host networking by default, so the file above starts there but its dashboard cannot be reached. Add the second file:

```bash
docker compose -f server/deploy/docker-compose.yml -f server/deploy/docker-compose.desktop.yml up -d --build
```

The dashboard is then on <http://localhost:8080>, on your computer only, so close desktop DORM first: it uses the same port. A small `dorm-gateway` container passes the port on. In a scan, `127.0.0.1` is the container itself; use `host.docker.internal` for a site that runs on your computer. This setup is for trying server mode out, not for a server.

## Install with systemd

Needs Go, a C compiler (SQLite is built with cgo) and Chromium or Chrome for the DOM checks.

```bash
sudo apt install -y build-essential chromium      # chromium-browser on Ubuntu
go build -o dorm .

sudo useradd --system --shell /usr/sbin/nologin dorm
sudo mkdir -p /opt/dorm
sudo cp -r dorm web wordlists /opt/dorm/
sudo cp server/deploy/dorm.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dorm

journalctl -u dorm -f
```

The unit runs DORM as its own user with a read-only system; it can write to `/var/lib/dorm` only. To update, build again, copy the three items over and run `sudo systemctl restart dorm`.

## Options

| Option | Default | Meaning |
|---|---|---|
| `-port` | `8080` | Dashboard port on `127.0.0.1` |
| `-data` | current folder | Where the database, CVE data, templates and wordlists are kept |
| `-health` | | Checks a running server, prints its state and exits with 0 when healthy |

The analyzer proxy uses port 8081. Use one data folder per server, and do not point a desktop DORM at it while the server runs.

**Recorded traffic:** the Proxy page keeps the current scan's requests in `dorm_traffic.tmp` in the data folder, up to 512 MB. It is encrypted with a key that is never saved, and starts empty with every scan.

**Wordlists:** they are copied into the data folder at startup. Lists you add there are kept; a list that ships with DORM is replaced when its size differs.

## First start

The dashboard answers at once, but the very first scan waits until the databases are there, because a scan without them would miss findings and look clean. Later updates make way for a waiting scan and go on after it. The first download is large (the full CVE snapshot is about 700 MB); later updates are a few MB. Allow about 3 GB of free disk space for it. DORM itself used 0.6 to 0.8 GB of memory in our tests, and 1.3 GB for a moment while it built the database, with Chrome and large scans on top, so plan for 2 GB or more. The panel in the dashboard's corner shows what the server is doing.

## The dashboard in server mode

- **START SCAN** puts the scan in the queue. **STOP SCAN** stops the scan that page started, not whichever scan is running.
- The **queue panel** (bottom right) shows the running scan, the queue, finished jobs and updates. **Watch** opens the running scan's live view with everything it has found so far.

## API

All routes answer on `127.0.0.1` only.

| Route | |
|---|---|
| `POST /api/server/jobs` | Queue a scan. Form body with the same parameters as `/scan`; answers `202` with the job |
| `GET /api/server/jobs` | Running scan, queue, last 50 finished jobs, updates |
| `GET /api/server/jobs/{id}/stream` | Event stream of a queued or running job, from its first event |
| `POST /api/server/jobs/{id}/cancel` | Remove a job from the queue, or stop it if it runs |
| `GET /healthz` | `200` when the server and its database work |
| `GET /scan`, `GET /stop` | As on the desktop, through the queue. `/stop` stops the running scan |

```bash
curl -X POST http://127.0.0.1:8080/api/server/jobs \
  --data-urlencode "targets=example.com" --data-urlencode "plugins=ALL"
```

A finished job's results are in the scan history (`GET /api/history`), under the job's `scanId`. The queue holds up to 100 scans.

## What happens when...

| | Running scan | Queue |
|---|---|---|
| the browser is closed | goes on | goes on |
| the service is stopped or restarted | stopped, findings saved | continues at the next start |
| the process is killed or crashes | findings saved up to about 2 seconds before; shown as *Interrupted* | continues at the next start |

An interrupted scan is not started again by itself: it may be what brought the server down.

**Logins:** a queued scan's `auth` values have to be stored until it runs. They are erased from the database when the scan ends and are never part of an API answer, but until then they are in `dorm_engine.db` in plain text. The systemd unit and the Docker image keep the data folder readable by DORM's user only.

## How it is built

Server mode is a layer on top of DORM, not a fork of it. The engine and the plugins do not know it exists.

```
main.go ──► "serve"? ──no──► runDesktop()          DORM as before
                │yes
                ▼
serve.go ──► server.Run(server.Deps{...})          hands DORM's parts to the module
                │
                ▼
server/
  server.go       options, data folder, startup and shutdown
  queue.go        job queue, the worker, scheduled updates
  recorder.go     stands in for the browser when a queued scan runs
  routes.go       /scan, /stop, /healthz and the queue API
  web/            the queue panel, added to the dashboard in server mode only
  deploy/         Dockerfile, docker-compose.yml, dorm.service
```

- **The scan handler is reused, not rewritten.** The worker calls DORM's own `handleScan` with a `recorder` in place of the browser's connection, and passes its events on to whoever is watching. A new scan option added to `/scan` works in server mode without a change here.
- **One worker does everything.** Scans and updates take turns, so the CVE index and the templates never change under a running scan. A scan does not wait for a download, though: `Update.Load` puts the copy on disk in use, and `Update.Run` ends early when a scan is waiting, for at most a day. It is also why only one scan runs at a time: the engine keeps one active route, identity and out-of-band session per process.
- **The module imports nothing from DORM.** Everything it needs is in `server.Deps`; `serve.go` fills it in.
- **The dashboard's files are unchanged.** `routes.go` adds `server-mode.js` to the page as it is served.
- **CI installs it both ways.** `.github/servermode/check.sh` runs the Docker and the systemd installation on every push, scans with each, and stops and kills DORM during a scan.
- **Its only table is `server_jobs`**, created on the first `dorm serve`.

To remove server mode, delete `server/`, `serve.go` and the `serve` branch in `main()`.

## Not in this version

Login, API keys and access without a tunnel; scheduled scans; notifications; several scans at the same time.
