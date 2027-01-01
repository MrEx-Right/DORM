// ============================================================
//  BFLA / BOLA ENGINE — v1.1 (PEP 2.2)
//  Broken Function Level Authorization  (OWASP API5:2023)
//  Broken Object Level Authorization    (OWASP API1:2023)
//
//  Differs from the IDOR engine:
//    - IDOR → Sequential ID enumeration for data leakage
//    - BFLA → HTTP method tampering (GET→PUT/DELETE) +
//             role boundary bypass (user→admin endpoint)
// ============================================================
package bflaengine

import "DORM/models"

type BFLABOLAPlugin struct{}

func (p *BFLABOLAPlugin) Name() string {
	return "BFLA/BOLA — Broken Function & Object Level Authorization"
}

func (p *BFLABOLAPlugin) Run(rc *models.RunContext, target models.ScanTarget) *models.Vulnerability {
	if !models.IsWebPort(target.Port) {
		return nil
	}

	// No redirect following: a redirect means "not this endpoint". Followed,
	// /api/admin → 301 → the home page answered 200, and PUT/DELETE became GET.
	client := rc.NoRedirectClient()
	baseURL := models.GetURL(target, "")

	// With a second account the checks send each account themselves, on a
	// client that adds no auth of its own; without one they run as before,
	// as the scan's own (Auth Options) identity.
	tokenA, tokenB := "", ""
	if b := rc.Account(1); b != "" {
		tokenA, tokenB = rc.Account(0), b
		client = rc.AccountClient(false)
	}

	// ==================================================================
	// PHASE 1: ADMIN ENDPOINT DISCOVERY
	// Combine spider-discovered endpoints with known admin path patterns
	// ==================================================================
	// Discovery only feeds phase 2: one settings toggle covers both.
	adminEndpoints := DiscoverAdminEndpoints(client, baseURL, target)

	// ==================================================================
	// PHASE 2: UNAUTHORIZED ROLE ESCALATION (BFLA)
	// Attempt access to admin endpoints using a low-privilege token (B)
	// or unauthenticated requests
	// ==================================================================
	if result := TestRoleEscalation(client, baseURL, target, adminEndpoints, tokenA, tokenB); result != nil {
		return result
	}

	// ==================================================================
	// PHASE 3: HTTP METHOD TAMPERING ON OBJECTS (BOLA via Method Swap)
	// Replay successful GET requests using PATCH/PUT to test whether write
	// authorization is enforced separately
	// ==================================================================
	if result := TestMethodTampering(rc, client, baseURL, target, tokenA, tokenB); result != nil {
		return result
	}

	// ==================================================================
	// PHASE 4: CROSS-TENANT OBJECT ACCESS VIA METHOD CHANGE
	// Use Token B to save objects owned by Token A
	// ==================================================================
	if tokenA != "" && tokenB != "" {
		if result := TestCrossTenantMethodAccess(rc, client, baseURL, target, tokenA, tokenB); result != nil {
			return result
		}
	}

	// ==================================================================
	// PHASE 5: DELETE WITHOUT A LOGIN OR AS ANOTHER USER
	// On a record that does not exist. With one account alone, an accepted
	// DELETE may be that account's right.
	// ==================================================================
	if tokenB != "" || rc.Account(0) == "" {
		return TestDelete(rc, client, baseURL, target, tokenB)
	}

	return nil
}
