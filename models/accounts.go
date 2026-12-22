package models

import (
	"net/http"
	"strings"
)

// SetAccount puts one of the scan's two test accounts on req. An account is
// what the user typed under Auth Options: a header line ("Cookie:
// session=..." or "Authorization: Bearer ...") or a bare token, sent as a
// Bearer token. Before v2.0.0 the IDOR and BFLA engines read two tokens no
// part of DORM ever set, and knew only "Authorization: Bearer".
func SetAccount(req *http.Request, account string) {
	account = strings.TrimSpace(account)
	if account == "" {
		return
	}
	if k, v, ok := strings.Cut(account, ":"); ok && k != "" && !strings.ContainsAny(k, " \t") {
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		return
	}
	if l := strings.ToLower(account); strings.HasPrefix(l, "bearer ") || strings.HasPrefix(l, "basic ") {
		req.Header.Set("Authorization", account)
		return
	}
	req.Header.Set("Authorization", "Bearer "+account)
}

// Account returns test account i (0 = the scan's Auth Options header,
// 1 = the second account), "" when not set.
func (rc *RunContext) Account(i int) string {
	if rc == nil || i < 0 || i >= len(rc.Accounts) {
		return ""
	}
	return rc.Accounts[i]
}

// AccountClient returns a client on the run's route that adds no auth of
// its own, for requests that carry an account with SetAccount: the scan
// client would overwrite that account's header with the scan's own.
func (rc *RunContext) AccountClient(followRedirects bool) *http.Client {
	return NewScanClient(rc.AnonTransport(), ScanRequestTimeout, followRedirects)
}
