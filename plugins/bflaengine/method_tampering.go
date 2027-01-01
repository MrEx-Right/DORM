package bflaengine

import (
	"DORM/models"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// TestMethodTampering is Phase 3 (BOLA via method swap): replays successful
// GET requests using PATCH/PUT to test whether write authorization is enforced
// separately from read authorization. The object is sent its own content, so a
// server that takes it changes nothing. DELETE is tried on a record that does
// not exist (TestDelete).
func TestMethodTampering(rc *models.RunContext, client *http.Client, baseURL string, target models.ScanTarget, tokenA, tokenB string) *models.Vulnerability {
	testIDs := []string{"1", "2", "3"}

	for _, pattern := range ObjectPatterns {
		for _, id := range testIDs {
			ep := strings.ReplaceAll(pattern, "{ID}", id)
			fullURL := baseURL + ep

			// Baseline: capture current state via GET
			var getReq *http.Request
			var err error
			if tokenA != "" {
				getReq, err = NewBFLARequest("GET", fullURL, tokenA, nil)
			} else {
				getReq, err = http.NewRequest("GET", fullURL, nil)
			}
			if err != nil {
				continue
			}

			getResp, err := client.Do(getReq)
			if err != nil {
				continue
			}
			getStatus := getResp.StatusCode
			getBody := models.ReadBody(getResp, 65536)

			// Only attempt method tampering on endpoints that return 200 via GET
			if getStatus != 200 || len(getBody) < 10 {
				continue
			}
			// ...and that are a real object, not a catch-all answering any path
			// (SPA fallback / soft 404 serving the same page for /api/users/1).
			if models.ProbeSibling(client, fullURL, "GET", "", "").SameAs(getStatus, len(getBody)) {
				continue
			}

			// Method tampering: save the object as it is
			for _, method := range DangerousMethods {
				payload, ok := ownContent(method, getBody)
				if !ok {
					continue
				}
				if !rc.MayWrite(method + " " + ep) {
					break
				}
				var methodReq *http.Request
				// Use Token B (or anonymous) — lower privilege than the object owner
				if tokenB != "" {
					methodReq, err = NewBFLARequest(method, fullURL, tokenB, strings.NewReader(payload))
				} else {
					methodReq, err = http.NewRequest(method, fullURL, strings.NewReader(payload))
					if methodReq != nil {
						methodReq.Header.Set("Content-Type", "application/json")
					}
				}
				if err != nil {
					continue
				}

				methodResp, err := client.Do(methodReq)
				if err != nil {
					continue
				}
				methodBody := models.ReadBody(methodResp, 65536)
				methodStatus := methodResp.StatusCode

				// Success criteria:
				// 1. Server returned 200/201/204
				// 2. Response does not contain a soft-error denial message
				// 3. The same method on a random sibling path is NOT accepted —
				//    a server that answers PUT/DELETE on paths that don't exist
				//    is ignoring the method, not authorizing a write
				// 4. The route does not answer every method alike — a handler
				//    that ignores the method returns its read answer to PUT
				//    and DELETE too, and nothing was written
				isSuccess := (methodStatus == 200 || methodStatus == 201 || methodStatus == 204) &&
					!ContainsSoftError(methodBody) &&
					!models.ProbeSibling(client, fullURL, method, "application/json", payload).AcceptsAnything() &&
					!ignoresMethod(client, fullURL, tokenB, getBody, methodBody)

				if isSuccess {
					return &models.Vulnerability{
						Target:   target,
						Name:     fmt.Sprintf("CRITICAL BOLA — HTTP Method Tampering (GET → %s)", method),
						Severity: "CRITICAL",
						CVSS:     9.6,
						Description: fmt.Sprintf(
							"🔴 CRITICAL: An unauthorized write/delete operation was performed on an object by changing the HTTP method from GET to %s.\n\n"+
								"Endpoint: %s\n"+
								"Original GET Status: %d (read access confirmed)\n"+
								"Tampered Method: %s → HTTP %d\n"+
								"Response Size: %d bytes\n\n"+
								"The application enforces authorization for GET but fails to apply the same control for %s on the same resource.\n"+
								"This allows unauthorized modification or deletion of objects (BOLA via HTTP Method Tampering).",
							method, fullURL, getStatus, method, methodStatus, len(methodBody), method,
						),
						Solution:  "Apply independent authorization checks for every HTTP method. An endpoint returning 200 for GET must enforce the same ownership validation for PUT/PATCH/DELETE. Explicitly whitelist allowed methods per endpoint and reject all others with HTTP 405.",
						Reference: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
					}
				}
			}

			break // One successful GET match per pattern is sufficient
		}
	}

	return nil
}

// TestCrossTenantMethodAccess is Phase 4: uses Token B to perform destructive
// methods on objects confirmed (via Token A) to belong to a different user.
func TestCrossTenantMethodAccess(rc *models.RunContext, client *http.Client, baseURL string, target models.ScanTarget, tokenA, tokenB string) *models.Vulnerability {
	testIDs := []string{"1", "2", "3", "4", "5"}

	for _, pattern := range ObjectPatterns {
		for _, id := range testIDs {
			ep := strings.ReplaceAll(pattern, "{ID}", id)
			fullURL := baseURL + ep

			// Confirm object existence with Token A (owner)
			reqA, err := NewBFLARequest("GET", fullURL, tokenA, nil)
			if err != nil {
				continue
			}
			respA, err := client.Do(reqA)
			if err != nil {
				continue
			}
			bodyA := models.ReadBody(respA, 65536)
			if respA.StatusCode != 200 || len(bodyA) < 20 {
				continue
			}
			if models.ProbeSibling(client, fullURL, "GET", "", "").SameAs(respA.StatusCode, len(bodyA)) {
				continue // catch-all route, not an object
			}

			// Brief delay to avoid triggering rate-limits between requests
			time.Sleep(150 * time.Millisecond)

			// Save the same object as it is, using Token B (non-owner)
			for _, method := range DangerousMethods {
				payload, ok := ownContent(method, bodyA)
				if !ok {
					continue
				}
				if !rc.MayWrite(method + " " + ep) {
					break
				}
				reqB, err := NewBFLARequest(method, fullURL, tokenB, strings.NewReader(payload))
				if err != nil {
					continue
				}
				respB, err := client.Do(reqB)
				if err != nil {
					continue
				}
				bodyB := models.ReadBody(respB, 65536)

				if (respB.StatusCode == 200 || respB.StatusCode == 204) && !ContainsSoftError(bodyB) &&
					!models.ProbeSibling(client, fullURL, method, "application/json", payload).AcceptsAnything() &&
					!ignoresMethod(client, fullURL, tokenB, bodyA, bodyB) {
					return &models.Vulnerability{
						Target:   target,
						Name:     fmt.Sprintf("CRITICAL BOLA — Cross-Tenant %s via Token B", method),
						Severity: "CRITICAL",
						CVSS:     9.7,
						Description: fmt.Sprintf(
							"🔴 CRITICAL: User B (Token B) successfully performed a %s operation on an object owned by User A.\n\n"+
								"Endpoint: %s\n"+
								"Object Owner: Token A\n"+
								"Unauthorized Actor: Token B (separate, lower-privilege user)\n"+
								"HTTP Method: %s → Status: %d\n"+
								"Token A GET Status: %d (object confirmed present)\n\n"+
								"This goes beyond classic IDOR (read-only enumeration) — the attacker can modify or delete\n"+
								"another user's resources, representing a severe cross-tenant data integrity violation.",
							method, fullURL, method, respB.StatusCode, respA.StatusCode,
						),
						Solution:  "Object-level authorization must cover all HTTP methods independently. A user who can read an object does not implicitly have write or delete rights. Perform explicit ownership verification for every mutating operation.",
						Reference: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
					}
				}
			}

			break // One confirmed object per pattern is sufficient
		}
	}

	return nil
}

// ignoresMethod reports whether the write method got the route's read answer:
// the body is the GET body unchanged, and a method no API routes — PROPFIND,
// sent as the same account — gets that same body too. A handler that never
// looks at the method (a bare Go HandleFunc, Express app.all, a PHP script)
// does that, and nothing was written. REST routers answer PROPFIND with
// 404/405 and WebDAV servers with 207, and a write that changed the object
// changes its answer, so a real write is still reported. Bodies are compared
// exactly: a size tolerance would hide a small but real update.
func ignoresMethod(client *http.Client, fullURL, token, getBody, body string) bool {
	if body != getBody {
		return false
	}
	req, err := http.NewRequest("PROPFIND", fullURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		models.SetAccount(req, token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	ctrl := models.ReadBody(resp, 65536)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return ctrl == body
}

// ownContent is the body that saves an object as it is: what GET returned,
// without the envelope an API may put around it. PATCH changes only what it
// names, so it can also be sent with nothing at all; PUT replaces the object,
// so it is left out when the content is unknown.
func ownContent(method, getBody string) (body string, ok bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(getBody), &obj) != nil || len(obj) == 0 {
		return "{}", method == http.MethodPatch
	}
	for _, k := range []string{"data", "result", "user", "item", "order", "account", "profile", "invoice", "document", "ticket"} {
		var inner map[string]json.RawMessage
		if json.Unmarshal(obj[k], &inner) == nil && len(inner) > 0 {
			return string(obj[k]), true
		}
	}
	return getBody, true
}

// TestDelete asks for the deletion of a record that does not exist. A server
// that checks who is asking refuses (401, 403) before it looks for the record;
// one that answers "deleted" does not check. No real record is touched, so
// this shows the missing check and not its effect.
func TestDelete(rc *models.RunContext, client *http.Client, baseURL string, target models.ScanTarget, tokenB string) *models.Vulnerability {
	const nobody = "987654321"
	send := func(method, path string) (status int, body string) {
		req, err := http.NewRequest(method, baseURL+path, nil)
		if err != nil {
			return 0, ""
		}
		req.Header.Set("Accept", "application/json")
		if tokenB != "" {
			models.SetAccount(req, tokenB)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, ""
		}
		return resp.StatusCode, models.ReadBody(resp, 65536)
	}
	accepted := func(status int, body string) bool {
		return (status == 200 || status == 202 || status == 204) && !ContainsSoftError(body) && !notFoundText(body)
	}
	for _, pattern := range ObjectPatterns {
		if rc.Done() {
			return nil
		}
		collection := strings.TrimSuffix(pattern, "{ID}")
		// Worth asking only where the API has such a collection at all.
		known := false
		for _, id := range []string{"1", "2", "3"} {
			if st, body := send("GET", collection+id); st == 200 && len(body) >= 10 {
				known = true
				break
			}
		}
		if !known {
			continue
		}
		if st, _ := send("GET", collection+nobody); st != 404 && st != 410 && st != 400 {
			continue // a page for any number, or it does exist
		}
		if !rc.MayWrite("DELETE " + collection + nobody) {
			continue
		}
		status, body := send("DELETE", collection+nobody)
		if !accepted(status, body) {
			continue
		}
		// An address outside the API is refused: the server does not simply
		// say yes to every DELETE.
		if st, b := send("DELETE", "/dorm-nx-"+models.RandomToken()+"/"+nobody); st == 0 || accepted(st, b) {
			continue
		}
		who := "a request without a login"
		if tokenB != "" {
			who = "the second test account"
		}
		return &models.Vulnerability{
			Target:   target,
			Name:     "BOLA Suspected — DELETE Is Not Refused",
			Severity: "HIGH",
			CVSS:     8.1,
			Description: fmt.Sprintf(
				"The API answers \"done\" when %s asks it to delete a record, and does not refuse.\n\n"+
					"Request: DELETE %s\nAnswer: HTTP %d\n\n"+
					"The record does not exist, so nothing was deleted. Confirm by hand with a test record of another user.",
				who, collection+nobody, status,
			),
			Solution:  "Check for every DELETE who is asking and whether the record is theirs, before looking the record up, and answer 401 or 403 otherwise.",
			Reference: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
		}
	}
	return nil
}

// notFoundText reports whether a 200 answer says that there is no such record.
func notFoundText(body string) bool {
	l := strings.ToLower(body)
	return strings.Contains(l, "not found") || strings.Contains(l, "no such") || strings.Contains(l, "does not exist") || strings.Contains(l, "error")
}
