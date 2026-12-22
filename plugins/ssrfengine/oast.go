package ssrfengine

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"

	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ==========================================
// OUT-OF-BAND CALLBACKS (interactsh)
// ==========================================
//
// A blind SSRF never shows its fetch in the response; the proof is the
// target's server calling a host only DORM knows about. The user names an
// interactsh server (their own, or a public one such as oast.pro) under
// Auth Options; DORM registers with it for the scan, injects one unique
// host per parameter, and polls the server for interactions with those
// hosts. Only an interaction with a host DORM injected counts.

// Interaction is one callback the interactsh server recorded.
type Interaction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id"`
	RemoteAddress string `json:"remote-address"`
	Timestamp     string `json:"timestamp"`
	RawRequest    string `json:"raw-request"`
	RawResponse   string `json:"raw-response"`
}

// OASTSession is one interactsh registration, alive for one scan.
type OASTSession struct {
	server *url.URL
	cid    string // correlation id: the first 20 characters of every host
	secret string
	key    *rsa.PrivateKey
	client *http.Client

	mu   sync.Mutex
	hits map[string][]Interaction // unique-id -> interactions
}

const (
	oastCIDLen   = 20
	oastNonceLen = 13
	oastAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
)

var activeOAST atomic.Pointer[OASTSession]

// ActiveOAST returns the scan's session, or nil when no server was given.
func ActiveOAST() *OASTSession { return activeOAST.Load() }

func oastRandom(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = oastAlphabet[int(b[i])%len(oastAlphabet)]
	}
	return string(b)
}

// StartOAST registers with the interactsh server at rawURL for this scan.
// rt carries DORM's own requests to the server (not to a target).
func StartOAST(ctx context.Context, rawURL string, rt http.RoundTripper) error {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawURL), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return fmt.Errorf("OOB server %q is not an http(s) URL", rawURL)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	s := &OASTSession{
		server: u,
		cid:    oastRandom(oastCIDLen),
		secret: oastRandom(32),
		key:    key,
		client: &http.Client{Transport: rt, Timeout: 15 * time.Second},
		hits:   map[string][]Interaction{},
	}
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
	body, _ := json.Marshal(map[string]string{"public-key": pub, "secret-key": s.secret, "correlation-id": s.cid})
	if err := s.post(ctx, "/register", body); err != nil {
		return fmt.Errorf("OOB server registration failed: %w", err)
	}
	activeOAST.Store(s)
	return nil
}

// StopOAST deregisters the scan's session.
func StopOAST() {
	s := activeOAST.Swap(nil)
	if s == nil {
		return
	}
	body, _ := json.Marshal(map[string]string{"secret-key": s.secret, "correlation-id": s.cid})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.post(ctx, "/deregister", body)
}

func (s *OASTSession) post(ctx context.Context, path string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, "POST", s.server.String()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// NewHost returns a unique id and the host that reaches the server with it.
func (s *OASTSession) NewHost() (id, host string) {
	id = s.cid + oastRandom(oastNonceLen)
	return id, id + "." + s.server.Hostname()
}

// Poll fetches the interactions recorded since the last poll.
func (s *OASTSession) Poll(ctx context.Context) error {
	q := url.Values{"id": {s.cid}, "secret": {s.secret}}
	req, err := http.NewRequestWithContext(ctx, "GET", s.server.String()+"/poll?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("poll: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data   []string `json:"data"`
		AESKey string   `json:"aes_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return err
	}
	if len(out.Data) == 0 {
		return nil
	}
	encKey, err := base64.StdEncoding.DecodeString(out.AESKey)
	if err != nil {
		return err
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, s.key, encKey, nil)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	for _, d := range out.Data {
		raw, err := base64.StdEncoding.DecodeString(d)
		if err != nil || len(raw) < aes.BlockSize {
			continue
		}
		plain := make([]byte, len(raw)-aes.BlockSize)
		cipher.NewCTR(block, raw[:aes.BlockSize]).XORKeyStream(plain, raw[aes.BlockSize:]) // interactsh: AES-256-CTR, IV first
		var it Interaction
		if json.Unmarshal(plain, &it) != nil || it.UniqueID == "" {
			continue
		}
		id := strings.ToLower(it.UniqueID)
		s.mu.Lock()
		s.hits[id] = append(s.hits[id], it)
		s.mu.Unlock()
	}
	return nil
}

// Hits returns the interactions recorded for id.
func (s *OASTSession) Hits(id string) []Interaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Interaction(nil), s.hits[strings.ToLower(id)]...)
}
