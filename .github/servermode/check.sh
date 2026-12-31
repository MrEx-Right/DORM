#!/usr/bin/env bash
# Checks server mode the way SERVER_MODE.md installs it, on a Linux machine
# with Docker (the scan target is a container in both cases):
#
#   .github/servermode/check.sh docker           the image and docker-compose.yml
#   sudo .github/servermode/check.sh systemd     the binary (./dorm) and dorm.service
#
# It installs DORM on the machine, stops it and kills it, so it is meant for a
# throwaway one: outside CI it only runs with SERVERMODE_CHECK=throwaway.
#
# With a cve/cve_full.json in the repository DORM starts from that copy;
# without one it downloads the full snapshot, as on a real first start.
set -euo pipefail

MODE=${1:-}
if [ -z "${CI:-}" ] && [ "${SERVERMODE_CHECK:-}" != throwaway ]; then
  echo "check.sh installs and kills DORM on this machine. Run it on a throwaway one with SERVERMODE_CHECK=throwaway." >&2
  exit 1
fi

URL=http://127.0.0.1:8080
DVWA=vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
# Plugins that talk to the target only: unlike the nightly lab, this machine
# stays online during the scan.
QUICK=security-headers,clickjacking,hsts,cookie-security,cors
SLOW=dirbuster,sqli # with a delay per request: still running when DORM is stopped

step() { echo; echo "== $*"; }
ok() { echo "ok: $*"; }
fail() { echo "::error::$MODE: $*"; exit 1; }

# --- What differs between the two installations ---
case "$MODE" in
  docker)
    compose() { docker compose -f server/deploy/docker-compose.yml "$@"; }
    install_dorm() {
      compose build
      compose create
      if [ -s cve/cve_full.json ]; then
        docker run --rm --user root --entrypoint sh -v dorm-server_dorm-data:/data -v "$PWD/cve:/seed:ro" dorm-server -c \
          'install -d -o dorm -g dorm /data/cve && install -p -o dorm -g dorm /seed/cve_full.json /data/cve/'
      fi
    }
    start() { compose up -d; }
    stop() { compose stop; }
    crash() { docker exec dorm-server sh -c 'kill -9 $(pidof dorm)'; }
    logs() { docker logs dorm-server 2>&1; }
    health() { docker exec dorm-server /app/dorm serve -health; }
    run_user() { docker exec dorm-server sh -c 'stat -c %U /proc/$(pidof dorm)'; }
    ;;
  systemd)
    install_dorm() {
      [ -x dorm ] || fail "build ./dorm first"
      useradd --system --shell /usr/sbin/nologin dorm
      mkdir -p /opt/dorm
      cp -r dorm web wordlists /opt/dorm/
      cp server/deploy/dorm.service /etc/systemd/system/
      systemd-analyze verify /etc/systemd/system/dorm.service
      systemctl daemon-reload
      if [ -s cve/cve_full.json ]; then
        install -d -m 0700 -o dorm -g dorm /var/lib/dorm /var/lib/dorm/cve
        install -p -o dorm -g dorm cve/cve_full.json /var/lib/dorm/cve/
      fi
    }
    start() { systemctl enable --now dorm; }
    stop() { systemctl stop dorm; }
    crash() { systemctl kill -s KILL --kill-whom=main dorm; }
    logs() { journalctl -u dorm --no-pager -o cat; }
    health() { /opt/dorm/dorm serve -health; }
    run_user() { stat -c %U "/proc/$(systemctl show -p MainPID --value dorm)"; }
    ;;
  *) echo "usage: check.sh docker|systemd" >&2; exit 2 ;;
esac

# --- Helpers ---
# shellcheck disable=SC2329 # called by the trap
finish() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "::group::DORM's log"
    logs | tail -80 || true
    echo "::endgroup::"
  fi
  exit "$status"
}
trap finish EXIT

wait_healthy() { # seconds
  for _ in $(seq 1 "$1"); do
    curl -sf -m 2 "$URL/healthz" >/dev/null && return
    sleep 1
  done
  fail "/healthz did not answer within $1 s"
}

in_log() { # pattern. Reads the whole log: grep -q would end the pipe early.
  [ "$(logs | grep -cE "$1" || true)" -gt 0 ]
}

add_scan() { # plugins, delay in ms: prints the job's id
  curl -sSf "$URL/api/server/jobs" --data-urlencode "targets=$TARGET" \
    --data-urlencode "plugins=$1" --data-urlencode "wafDelay=$2" | jq -re .id
}

jobs_json() { curl -sSf -m 5 "$URL/api/server/jobs"; }

job() { # id: prints the job
  jobs_json | jq -c --arg id "$1" '[.running, .queued[], .finished[]] | map(select(. != null and .id == $id)) | .[0] // {}'
}

wait_state() { # id, state, seconds
  local state=
  for _ in $(seq 1 "$3"); do
    state=$(job "$1" | jq -r '.state // "missing"') || state=unreachable
    [ "$state" = "$2" ] && return
    case "$state" in completed | stopped | failed | interrupted) fail "job $1 is $state, expected $2: $(job "$1")" ;; esac
    sleep 1
  done
  fail "job $1 is $state after $3 s, expected $2; updating: $(jobs_json | jq -r .updating)"
}

record() { # job id: prints the scan record's status and number of findings
  local scan
  scan=$(job "$1" | jq -re .scanId)
  curl -sSf "$URL/api/history" | jq -re --arg id "$scan" '.[] | select(.id == $id) | "\(.status) \(.vulnerabilities | length)"'
}

# --- The checks ---
step "target"
if [ -z "${TARGET:-}" ]; then
  docker run -d --name servermode-target "$DVWA" >/dev/null
  TARGET=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' servermode-target)
fi
for i in $(seq 1 60); do
  curl -s -o /dev/null -m 3 "http://$TARGET/" && break
  [ "$i" = 60 ] && fail "the target never came up"
  sleep 1
done
ok "target is up"

step "install and start"
install_dorm
start
wait_healthy 60
health
user=$(run_user)
[ "$user" = dorm ] || fail "DORM runs as $user"
ok "healthy, runs as $user"

step "reachable from this machine only"
ss -ltnH | awk '{print $4}' | grep -E ':(8080|8081)$' | sort >listeners.txt || true
cat listeners.txt
grep -q '^127\.0\.0\.1:8080$' listeners.txt || fail "the dashboard does not listen on 127.0.0.1:8080"
if grep -vE '^(127\.0\.0\.1|\[::1\]):' listeners.txt; then fail "a port is open to the network"; fi
rm listeners.txt
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: dorm.example' "$URL/api/history")
[ "$code" = 403 ] || fail "a request for another host name got $code instead of 403"
ok "loopback only, other host names are refused"

step "a scan, after the first updates"
quick=$(add_scan $QUICK 0)
wait_state "$quick" completed 1200
read -r status findings <<<"$(record "$quick")"
[ "$status" = Completed ] || fail "the scan's record is $status"
[ "$findings" -gt 0 ] || fail "the scan found nothing on DVWA"
in_log '\[DOM-Crawler\] Done for' || fail "the DOM crawler did not run: $(logs | grep -E -A3 '\[DOM-Crawler\] Error|\[PRE-SCAN\] Timeout' | head -8 | tr '\n' ' ')"
ok "completed with $findings findings; Chrome works"

step "stop during a scan"
slow=$(add_scan $SLOW 700)
next=$(add_scan $QUICK 0)
wait_state "$slow" running 60
sleep 10
begin=$SECONDS
stop
took=$((SECONDS - begin))
[ "$took" -le 40 ] || fail "stopping took $took s"
start
wait_healthy 60
wait_state "$slow" interrupted 10
[[ "$(record "$slow")" == Stopped\ * ]] || fail "the stopped scan's record is $(record "$slow")"
wait_state "$next" completed 300
ok "stopped in $took s, scan saved, the queue went on after the start"

step "crash during a scan"
slow=$(add_scan $SLOW 700)
next=$(add_scan $QUICK 0)
wait_state "$slow" running 60
sleep 10
crash
sleep 2
wait_healthy 60
wait_state "$slow" interrupted 10
[[ "$(record "$slow")" == Interrupted\ * ]] || fail "the killed scan's record is $(record "$slow")"
wait_state "$next" completed 300
ok "DORM came back by itself, scan saved, the queue went on"

step "log"
if in_log '^panic:|^fatal error:'; then fail "DORM crashed on its own"; fi
ok "no crash in the log"
echo
echo "server mode works: $MODE"
