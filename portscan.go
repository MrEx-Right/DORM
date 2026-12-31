package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// A scan runs its plugins only on open ports, so a port scan that misses
// them ends the scan with nothing checked. One try of a second was enough
// for that: a network that stalled for a moment, or a slow DNS answer, looked
// like a target without ports. Ports that stay silent are therefore tried
// again, and a host without any open port once more after the pre-scan, when
// the network is quiet and time has passed.
const (
	portTimeout      = time.Second
	portRetryTimeout = 3 * time.Second

	// maxDeepRetry is up to how many hosts without an open port are tried
	// again on every port. In a scan of a whole network, where most
	// addresses are unused, the first retry covers likelyPorts only.
	maxDeepRetry = 8
)

var likelyPorts = []int{80, 443, 8080, 8443, 22, 3389}

// dialPort is net.Dialer's DialContext.
var dialPort = func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", address)
}

// hostPorts is what is known about one target's ports.
type hostPorts struct {
	host   string
	likely []int // tried first when nothing answered
	open   []int
	silent []int // no answer within the time limit, or no DNS answer
	closed bool  // a port refused the connection: the host is there
}

type portScan struct {
	hosts []*hostPorts
	sem   chan struct{} // caps the connections attempted at a time
}

func newPortScan() *portScan { return &portScan{sem: make(chan struct{}, 100)} }

// add plans to scan ports on host; explicit are those the user named.
func (s *portScan) add(host string, ports, explicit []int) {
	h := &hostPorts{host: host, likely: slices.Concat(explicit, likelyPorts), silent: slices.Clone(ports)}
	for _, p := range explicit {
		if !slices.Contains(h.silent, p) {
			h.silent = append(h.silent, p)
		}
	}
	s.hosts = append(s.hosts, h)
}

// first tries every port, and those that stayed silent on a host that did
// answer elsewhere a second time.
func (s *portScan) first(ctx context.Context) {
	s.probe(ctx, s.hosts, portTimeout, nil)
	var there []*hostPorts
	for _, h := range s.hosts {
		if len(h.open) > 0 || h.closed {
			there = append(there, h)
		}
	}
	s.probe(ctx, there, portRetryTimeout, nil)
}

// again retries the hosts on which no open port was found. It returns how
// many there were.
func (s *portScan) again(ctx context.Context) int {
	var missing []*hostPorts
	for _, h := range s.hosts {
		if len(h.open) == 0 && len(h.silent) > 0 {
			missing = append(missing, h)
		}
	}
	n := len(missing)
	if n > maxDeepRetry {
		s.probe(ctx, missing, portRetryTimeout, func(h *hostPorts, p int) bool { return slices.Contains(h.likely, p) })
		missing = slices.DeleteFunc(missing, func(h *hostPorts) bool { return len(h.open) == 0 && !h.closed })
	}
	s.probe(ctx, missing, portRetryTimeout, nil)
	return n
}

// probe tries the silent ports of hosts that pick selects (nil: all).
func (s *portScan) probe(ctx context.Context, hosts []*hostPorts, timeout time.Duration, pick func(*hostPorts, int) bool) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, h := range hosts {
		ports := h.silent
		h.silent = nil
		for _, p := range ports {
			if pick != nil && !pick(h, p) {
				mu.Lock()
				h.silent = append(h.silent, p)
				mu.Unlock()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.sem <- struct{}{}
				defer func() { <-s.sem }()
				conn, err := dialPort(ctx, net.JoinHostPort(h.host, strconv.Itoa(p)), timeout)
				if err == nil {
					_ = conn.Close()
				}
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					h.open = append(h.open, p)
				case refused(err):
					h.closed = true
				default: // timed out, or no DNS answer, or no route: may pass
					h.silent = append(h.silent, p)
				}
			}()
		}
	}
	wg.Wait()
}

// refused reports whether the host answered that nothing listens there.
func refused(err error) bool {
	var no syscall.Errno
	return errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &no) && no == 10061 // WSAECONNREFUSED
}

// unreached lists the hosts without an open port, for the dashboard.
func (s *portScan) unreached() []string {
	var out []string
	for _, h := range s.hosts {
		if len(h.open) == 0 {
			out = append(out, h.host)
		}
	}
	return out
}
