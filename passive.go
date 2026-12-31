package main

import (
	"net/http"
	"sync"
	"sync/atomic"

	"DORM/analyzer"
	"DORM/models"
)

// ==========================================
// PASSIVE ANALYSIS OF THE SCAN'S OWN TRAFFIC
// ==========================================

// passiveFindings runs the analyzer's checks on every answer a scan gets
// from its targets, and reports each secret once per target.
type passiveFindings struct {
	login *scanLogin // knows the scan's hosts

	mu   sync.Mutex
	seen map[string]bool
	sink func(*models.Vulnerability)
	held []*models.Vulnerability // found in the pre-scan, before there is an engine
}

func newPassiveFindings(login *scanLogin) *passiveFindings {
	return &passiveFindings{login: login, seen: map[string]bool{}}
}

// currentPassive is the latest scan's: findings in what other programs send
// through the proxy on 8081 are added to that scan.
var currentPassive atomic.Pointer[passiveFindings]

func reportProxyFinding(v *models.Vulnerability) {
	if p := currentPassive.Load(); p != nil {
		p.add(v.Description, v)
	}
}

// wants reports whether host belongs to the scan's targets. Answers of other
// sites (a CDN, a provider's API) are not the target's leaks.
func (p *passiveFindings) wants(host string) bool { return p.login.allowed(host) }

func (p *passiveFindings) inspect(req *http.Request, body []byte) {
	for _, f := range analyzer.Inspect(req, body) {
		p.add(f.Key, f.Vulnerability)
	}
}

func (p *passiveFindings) add(key string, v *models.Vulnerability) {
	key = v.Target.IP + "\x00" + v.Name + "\x00" + key
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[key] {
		return
	}
	p.seen[key] = true
	if p.sink == nil {
		p.held = append(p.held, v)
		return
	}
	p.sink(v)
}

// attach hands every finding, earlier ones first, to sink.
func (p *passiveFindings) attach(sink func(*models.Vulnerability)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sink = sink
	for _, v := range p.held {
		sink(v)
	}
	p.held = nil
}
