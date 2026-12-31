package subreaper

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsServers are the public resolvers the engine asks. The operating
// system's resolver only hands back addresses: it hides the CNAME chain and
// does not tell "this name does not exist" from "no answer".
var dnsServers = []string{"8.8.8.8:53", "1.1.1.1:53"}

const (
	dnsTimeout    = 4 * time.Second
	dnsAttempts   = 3
	dnsPerSecond  = 200
	maxCNAMEDepth = 20
)

// resolver asks dnsServers in turn. Timeouts, SERVFAIL and REFUSED are
// errors, never "the name does not exist".
type resolver struct {
	next atomic.Uint64
	tick *time.Ticker // spaces the queries out (dnsPerSecond)
}

func newResolver() *resolver {
	return &resolver{tick: time.NewTicker(time.Second / dnsPerSecond)}
}

func (r *resolver) close() { r.tick.Stop() }

// answer is one DNS reply: whether the name does not exist, and its records.
type answer struct {
	nxdomain bool
	records  []dnsmessage.Resource
}

// query asks for name's records of type t, moving to the next server when
// one does not give a usable answer.
func (r *resolver) query(ctx context.Context, name string, t dnsmessage.Type) (answer, error) {
	var lastErr error
	for range dnsAttempts {
		server := dnsServers[(r.next.Add(1)-1)%uint64(len(dnsServers))]
		a, err := r.ask(ctx, server, name, t)
		if err == nil {
			return a, nil
		}
		if ctx.Err() != nil {
			return answer{}, ctx.Err()
		}
		lastErr = err
	}
	return answer{}, fmt.Errorf("%s: %w", name, lastErr)
}

// ask sends one query to one server, over TCP when the UDP answer is cut off.
func (r *resolver) ask(ctx context.Context, server, name string, t dnsmessage.Type) (answer, error) {
	select {
	case <-r.tick.C:
	case <-ctx.Done():
		return answer{}, ctx.Err()
	}
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return answer{}, err
	}
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: t, Class: dnsmessage.ClassINET}},
	}
	packed, err := q.Pack()
	if err != nil {
		return answer{}, err
	}
	m, err := exchange(ctx, "udp", server, packed, &q)
	if err == nil && m.Truncated {
		m, err = exchange(ctx, "tcp", server, packed, &q)
	}
	if err != nil {
		return answer{}, err
	}
	switch m.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
		return answer{nxdomain: m.RCode == dnsmessage.RCodeNameError, records: m.Answers}, nil
	}
	return answer{}, fmt.Errorf("%s from %s", m.RCode, server)
}

func exchange(ctx context.Context, network, server string, packed []byte, q *dnsmessage.Message) (*dnsmessage.Message, error) {
	d := net.Dialer{Timeout: dnsTimeout}
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) // a stopped scan does not wait for the answer
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))

	if network == "tcp" {
		packed = append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)
	}
	if _, err := conn.Write(packed); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		var n int
		if network == "tcp" {
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return nil, err
			}
			n = int(binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(conn, buf[:n]); err != nil {
				return nil, err
			}
		} else if n, err = conn.Read(buf); err != nil {
			return nil, err
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf[:n]); err != nil {
			if network == "tcp" {
				return nil, err
			}
			continue // not a DNS answer: wait for ours until the deadline
		}
		if m.Response && m.ID == q.ID && len(m.Questions) == 1 && m.Questions[0].Type == q.Questions[0].Type &&
			sameName(m.Questions[0].Name.String(), q.Questions[0].Name.String()) {
			return &m, nil
		}
		if network == "tcp" {
			return nil, errors.New("answer to another question")
		}
	}
}

func hostName(n dnsmessage.Name) string {
	return strings.ToLower(strings.TrimSuffix(n.String(), "."))
}

func sameName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// chain is a name's way through DNS.
type chain struct {
	missing  bool     // the name itself does not exist
	cnames   []string // every CNAME target, in order
	dangling bool     // the last CNAME target does not exist (NXDOMAIN)
	addrs    []string
}

// final is the last CNAME target, "" without a CNAME.
func (c *chain) final() string {
	if len(c.cnames) == 0 {
		return ""
	}
	return c.cnames[len(c.cnames)-1]
}

// signature is what the name's own record answers with: two names covered by
// one wildcard record have the same signature.
func (c *chain) signature() string {
	if len(c.cnames) > 0 {
		return "cname:" + c.cnames[0]
	}
	if len(c.addrs) == 0 {
		return ""
	}
	addrs := append([]string(nil), c.addrs...)
	sort.Strings(addrs)
	return "a:" + strings.Join(addrs, ",")
}

// follow walks name's CNAME chain to its end. A resolver failure anywhere on
// the way is an error, so it can never pass for a dangling record.
func (r *resolver) follow(ctx context.Context, name string) (*chain, error) {
	c := &chain{}
	seen := map[string]bool{}
	for cur := name; !seen[cur] && len(seen) < maxCNAMEDepth; {
		seen[cur] = true
		a, err := r.query(ctx, cur, dnsmessage.TypeCNAME)
		if err != nil {
			return nil, err
		}
		target := ""
		for _, rec := range a.records {
			// Some servers answer with the whole chain: take this name's record.
			if cn, ok := rec.Body.(*dnsmessage.CNAMEResource); ok && sameName(rec.Header.Name.String(), cur) {
				target = hostName(cn.CNAME)
				break
			}
		}
		if target != "" {
			c.cnames = append(c.cnames, target)
			cur = target
			continue
		}
		if !a.nxdomain {
			if a, err = r.query(ctx, cur, dnsmessage.TypeA); err != nil {
				return nil, err
			}
		}
		if a.nxdomain {
			c.missing = cur == name
			c.dangling = !c.missing
			return c, nil
		}
		for _, rec := range a.records {
			if ip, ok := rec.Body.(*dnsmessage.AResource); ok {
				c.addrs = append(c.addrs, net.IP(ip.A[:]).String())
			}
		}
		return c, nil
	}
	return c, nil // a CNAME loop: broken, but nobody can claim it
}

// gone reports whether host does not exist, asking every server: one that
// answers wrongly (a stale cache, a filtering network) must not turn a
// working record into a finding. A server that fails has no say.
func (r *resolver) gone(ctx context.Context, host string) bool {
	nx := false
	for _, server := range dnsServers {
		a, err := r.ask(ctx, server, host, dnsmessage.TypeA)
		if err != nil {
			if ctx.Err() != nil {
				return false
			}
			continue
		}
		if !a.nxdomain {
			return false
		}
		nx = true
	}
	return nx
}

// hosts returns the hosts name's own NS or MX records point at. The null MX
// ("MX 0 .", RFC 7505) means "no mail here" and is left out.
func (r *resolver) hosts(ctx context.Context, name string, t dnsmessage.Type) []string {
	a, err := r.query(ctx, name, t)
	if err != nil {
		return nil
	}
	var out []string
	for _, rec := range a.records {
		if !sameName(rec.Header.Name.String(), name) {
			continue
		}
		h := ""
		switch b := rec.Body.(type) {
		case *dnsmessage.NSResource:
			h = hostName(b.NS)
		case *dnsmessage.MXResource:
			h = hostName(b.MX)
		}
		if h != "" {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}
