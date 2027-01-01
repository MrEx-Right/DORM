package plugins

import (
	"DORM/models"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

type RaceConditionPlugin struct{}

func (p *RaceConditionPlugin) Name() string { return "Race Condition (State Mutation)" }

func (p *RaceConditionPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !isWebPort(target.Port) {
		return nil
	}

	commonEndpoints := []string{
		"/api/vote",
		"/api/coupon/apply",
		"/api/transfer",
		"/api/order",
		"/register",
		"/login",
		"/cart/add",
		"/",
	}

	const concurrency = 15
	client := models.Unqueued(rc.Client()) // the burst must arrive together

	// send returns the answer's status and its text without what changes from
	// one answer to the next by itself (numbers, tokens). An answer that did
	// not arrive whole is no answer: cut off at a different place each time,
	// it looked like a race on every slow server.
	send := func(url string) (raceAnswer, bool) {
		req, err := http.NewRequest("POST", url, strings.NewReader(`{"id": 1, "action": "test", "amount": 1}`))
		if err != nil {
			return raceAnswer{}, false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			return raceAnswer{}, false
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if err != nil {
			return raceAnswer{}, false
		}
		return raceAnswer{resp.StatusCode, changingText.ReplaceAllString(string(body), "#")}, true
	}
	// oneByOne reports whether requests sent one after the other all get the
	// same answer.
	oneByOne := func(url string) bool {
		var first raceAnswer
		for i := 0; i < 4; i++ {
			a, ok := send(url)
			if !ok || rc.Done() || i > 0 && a != first {
				return false
			}
			first = a
		}
		return true
	}
	// burst sends the requests at once and returns how many succeeded and how
	// many different successes there were.
	burst := func(url string) (ok, kinds int, valid bool) {
		var wg sync.WaitGroup
		gate := make(chan struct{})
		answers := make([]raceAnswer, concurrency)
		arrived := make([]bool, concurrency)
		for i := range answers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				answers[i], arrived[i] = send(url)
			}()
		}
		close(gate)
		wg.Wait()

		seen := map[raceAnswer]bool{}
		blocked, failed := 0, 0
		for i, a := range answers {
			switch {
			case !arrived[i] || a.status >= 500:
				failed++
			case a.status == 409 || a.status == 429:
				blocked++
			case a.status >= 200 && a.status < 300:
				ok++
				seen[a] = true
			}
		}
		return ok, len(seen), failed <= concurrency/2 && (ok == 0 || blocked == 0)
	}

	for _, endpoint := range commonEndpoints {
		// Each address gets dozens of requests: votes, orders, accounts.
		if endpoint != "/login" && endpoint != "/" && !rc.MayWrite("POST "+endpoint) {
			continue
		}
		targetURL := getURL(target, endpoint)
		first, ok := send(targetURL)
		if !ok || first.status == 404 || first.status == 405 {
			continue
		}
		// The page has to answer the same as long as nothing runs in
		// parallel, before the bursts and after them, and both bursts have to
		// upset it: otherwise it is only a page that changes.
		if !oneByOne(targetURL) {
			continue
		}
		okCount, kinds, valid := burst(targetURL)
		if !valid || okCount < 2 || kinds < 2 {
			continue
		}
		if _, again, valid := burst(targetURL); !valid || again < 2 || !oneByOne(targetURL) {
			continue
		}
		return &models.Vulnerability{
			Target:      target,
			Name:        "Race Condition / State Inconsistency",
			Severity:    "MEDIUM",
			CVSS:        5.9,
			Description: fmt.Sprintf("The endpoint %s always gives the same answer to requests sent one after the other, but different ones when they arrive at once, twice in a row.\nSuccessful Requests (2xx): %d of %d\nDifferent Answers: %d\nThis suggests that parallel requests affect each other. Check by hand whether an action that is allowed once can be done several times.", endpoint, okCount, concurrency, kinds),
			Solution:    "Implement database row-level locking or atomic transactions.",
			Reference:   "CWE-362: Race Condition",
		}
	}

	return nil
}

type raceAnswer struct {
	status int
	text   string
}

// changingText matches words with a digit in them: counters, times, ids and
// tokens.
var changingText = regexp.MustCompile(`[\w+/=-]*\d[\w+/=-]*`)
