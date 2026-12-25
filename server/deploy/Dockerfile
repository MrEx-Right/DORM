# DORM server mode. Build from the repository root:
#   docker build -f server/deploy/Dockerfile -t dorm-server .
# Run it with server/deploy/docker-compose.yml, or see SERVER_MODE.md.
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/dorm .

FROM debian:bookworm-slim
# chromium: the DOM crawler and DOM XSS checks. tini: reaps the Chrome
# processes they leave behind, which nothing else would in a container.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates chromium tini tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home --home-dir /home/dorm dorm \
 && install -d -o dorm -g dorm -m 0700 /data
COPY --from=build /out/dorm /app/dorm
COPY web /app/web
COPY wordlists /app/wordlists
USER dorm
WORKDIR /app
VOLUME /data
HEALTHCHECK --interval=30s --timeout=6s --start-period=30s CMD ["/app/dorm", "serve", "-health"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "--", "/app/dorm", "serve", "-data", "/data"]
