package bflaengine

import (
	"DORM/models"
	"io"
	"net/http"
	"strings"
)

// NewBFLARequest creates an HTTP request carrying test account token (a
// header line or a bare token, see models.SetAccount).
func NewBFLARequest(method, url, token string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	models.SetAccount(req, token)
	return req, nil
}

// ContainsSoftError detects cases where the server returns HTTP 200 but the
// response body indicates the operation was actually denied.
func ContainsSoftError(body string) bool {
	lower := strings.ToLower(body)
	for _, se := range SoftErrors {
		if strings.Contains(lower, se) {
			return true
		}
	}
	return false
}

// ContainsSensitiveAdminData checks whether a response body contains at
// least two admin-specific data keywords, reducing false positives.
func ContainsSensitiveAdminData(body string) bool {
	lower := strings.ToLower(body)
	adminKeywords := []string{
		"user_list", "users", "\"role\"", "\"admin\"", "\"permissions\"",
		"\"email\"", "\"password\"", "audit_log", "\"config\"",
		"\"settings\"", "system", "\"token\"", "\"secret\"",
	}
	count := 0
	for _, kw := range adminKeywords {
		if strings.Contains(lower, kw) {
			count++
		}
	}
	return count >= 2 // Require at least 2 admin keywords to reduce false positives
}
