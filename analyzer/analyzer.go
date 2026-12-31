package analyzer

import (
	"DORM/models"
	"DORM/traffic"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"
)

// DashboardPort is the port DORM's own dashboard listens on. The proxy never
// connects to it, nor to itself (see refuseOwnPorts).
var DashboardPort = "8080"

// ownPort is the port StartAnalyzer listens on.
var ownPort = "8081"

var errOwnPort = errors.New("refused: this is DORM's own dashboard or analyzer")

// refuseOwnPorts is the net.Dialer.Control of every connection the proxy
// opens. DORM's API trusts requests that name localhost, so a client that
// reached it through this proxy would skip the dashboard's guard. The check
// is on the address being dialed, after DNS: a name that resolves to
// 127.0.0.1 is refused too, over plain HTTP and CONNECT alike.
func refuseOwnPorts(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || (port != DashboardPort && port != ownPort) {
		return err
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return errOwnPort
	}
	return nil
}

func proxyDialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: refuseOwnPorts}
}

// proxySource names this proxy's requests on the Proxy page.
var proxySource = traffic.Source{Plugin: "Analyzer proxy (8081)"}

// OnVulnFound is a callback to report vulnerabilities to the main engine
var OnVulnFound func(*models.Vulnerability)

// ProxyHandler is the core of the native analyzer
type ProxyHandler struct {
	transport *http.Transport
}

func NewProxyHandler() *ProxyHandler {
	return &ProxyHandler{
		transport: &http.Transport{
			DialContext:         proxyDialer().DialContext,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     90 * time.Second,
		},
	}
}

func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// HTTPS: a browser sends CONNECT host:443 to an HTTP proxy and runs TLS
	// end to end inside the tunnel: the bytes are relayed, not inspected.
	// DORM's own scans do not come through here (client.go, scanProxyFunc).
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}

	// Direct request to proxy server (e.g. visiting 127.0.0.1:8081 in browser)
	if r.URL.Host == "" && r.URL.Scheme == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<title>DORM Dynamic Analyzer Proxy</title>
	<style>
		body {
			font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
			background: radial-gradient(circle at top, #1E2640 0%, #0B0F19 100%);
			color: #F8FAFC;
			margin: 0;
			height: 100vh;
			display: flex;
			align-items: center;
			justify-content: center;
			overflow: hidden;
		}
		.glass-card {
			background: rgba(30, 41, 59, 0.45);
			backdrop-filter: blur(16px);
			-webkit-backdrop-filter: blur(16px);
			border: 1px solid rgba(255, 255, 255, 0.08);
			border-radius: 24px;
			padding: 48px;
			max-width: 600px;
			width: 90%;
			box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
			text-align: center;
			transform: translateY(0);
			transition: all 0.3s ease;
		}
		.glass-card:hover {
			border-color: rgba(99, 102, 241, 0.4);
			box-shadow: 0 20px 50px rgba(99, 102, 241, 0.15);
		}
		.logo-container {
			font-size: 3.5rem;
			font-weight: 800;
			letter-spacing: 2px;
			background: linear-gradient(135deg, #6366F1 0%, #38BDF8 100%);
			-webkit-background-clip: text;
			-webkit-text-fill-color: transparent;
			margin-bottom: 24px;
		}
		h2 {
			font-size: 1.5rem;
			margin-bottom: 16px;
			color: #E2E8F0;
		}
		p {
			color: #94A3B8;
			line-height: 1.6;
			font-size: 1.05rem;
			margin-bottom: 32px;
		}
		.code-block {
			background: rgba(15, 23, 42, 0.6);
			border: 1px solid rgba(255, 255, 255, 0.05);
			border-radius: 12px;
			padding: 16px;
			font-family: 'Consolas', 'Courier New', Courier, monospace;
			font-size: 1.1rem;
			color: #38BDF8;
			display: flex;
			align-items: center;
			justify-content: center;
			gap: 12px;
			margin-bottom: 24px;
		}
		.pulse-dot {
			width: 10px;
			height: 10px;
			background-color: #10B981;
			border-radius: 50%;
			display: inline-block;
			box-shadow: 0 0 10px #10B981;
			animation: pulse 1.8s infinite;
		}
		@keyframes pulse {
			0% { transform: scale(0.9); opacity: 0.6; }
			50% { transform: scale(1.1); opacity: 1; box-shadow: 0 0 16px #10B981; }
			100% { transform: scale(0.9); opacity: 0.6; }
		}
		.footer {
			margin-top: 32px;
			font-size: 0.85rem;
			color: #64748B;
		}
	</style>
</head>
<body>
	<div class="glass-card">
		<div class="logo-container">DORM</div>
		<h2>Dynamic Analyzer Proxy</h2>
		<p>This is DORM's integrated DAST (Dynamic Application Security Testing) proxy layer. Instead of accessing it directly via a web browser, configure your browser or scanner tool proxy settings to capture and analyze your HTTP traffic.</p>
		
		<div class="code-block">
			<span class="pulse-dot"></span>
			HTTP Proxy: 127.0.0.1:8081
		</div>
		
		<div class="footer">
			Native Analyzer Active
		</div>
	</div>
</body>
</html>`))
		return
	}

	// 1. Analyze the Request
	AnalyzeRequest(r)

	// Clone the request for forwarding
	outReq := r.Clone(r.Context())
	outReq.RequestURI = "" // RequestURI must be empty for client requests

	// Forward the request to the actual destination
	resp, err := traffic.RoundTrip(p.transport, outReq, proxySource, func(resp *http.Response, body []byte) {
		AnalyzeResponse(r, resp, body)
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("Proxy Error: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Copy original headers back to the client
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)

	// Hand the body on as it arrives; reading it to the end also records and
	// analyzes it (see traffic.RoundTrip).
	flush := http.NewResponseController(w).Flush
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = flush()
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			// The answer broke off: so must the client's, or it would take
			// the part it has for the whole.
			panic(http.ErrAbortHandler)
		}
	}
}

// tunnel serves CONNECT: dial the target, hand the client a 200 and copy
// bytes both ways until either side closes. TLS stays end to end between
// the client and the target, so HTTPS traffic is relayed without passive
// analysis (that would need a MITM CA).
func (p *ProxyHandler) tunnel(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		http.Error(w, "CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Proxy Error: connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	done := traffic.Tunnel(host, proxySource)
	upstream, err := proxyDialer().Dial("tcp", host)
	if err != nil {
		done(0, err)
		http.Error(w, fmt.Sprintf("Proxy Error: %v", err), http.StatusBadGateway)
		return
	}
	var received int64
	defer func() { done(received, nil) }()
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}

	go func() {
		// Bytes the client sent right after the CONNECT header (e.g. an eager
		// ClientHello) may already sit in the hijacked reader's buffer.
		_, _ = io.Copy(upstream, buf.Reader)
		// Client done sending: half-close so the target still answers.
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	// The target closing (or failing) ends the tunnel. Closing both sides
	// also unblocks the copy above when a keep-alive client never closes.
	received, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
}

// StartAnalyzer starts the proxy server on the given port, on this machine
// only: it has no login, so on every interface it was an open proxy for
// anyone who could reach the port.
func StartAnalyzer(port string) error {
	ownPort = port
	listeners, err := ListenLoopback(port)
	if err != nil {
		return err
	}
	fmt.Println("[+] Native Analyzer Proxy started on port", port)
	return ServeAll(&http.Server{Handler: NewProxyHandler()}, listeners)
}

// ListenLoopback listens on 127.0.0.1:port and, where the machine has IPv6,
// on [::1]:port as well, since "localhost" may resolve to either.
func ListenLoopback(port string) ([]net.Listener, error) {
	v4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, err
	}
	out := []net.Listener{v4}
	if v6, err := net.Listen("tcp6", net.JoinHostPort("::1", port)); err == nil {
		out = append(out, v6)
	}
	return out, nil
}

// ServeAll serves srv on every listener and returns the first error.
func ServeAll(srv *http.Server, listeners []net.Listener) error {
	errs := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func() { errs <- srv.Serve(ln) }()
	}
	return <-errs
}
