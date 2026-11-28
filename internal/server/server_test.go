package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/verifier"
)

func mockResolver(binary, _ string) (string, bool) { return "/mock/" + binary, true }

func mockExec(_ context.Context, binary string, _ ...string) verifier.ExecResult {
	switch filepath.Base(binary) {
	case "raksa-netguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"NET-101"}]}`)}
	case "raksa-hostguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"HOST-101"},{"rule_id":"HOST-102"}]}`)}
	case "raksa-webshield":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"WEB-302"}]}`)}
	case "raksa-pipeguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"PIPE-001"}]}`)}
	case "raksa-iocscan":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"IOC-102"}]}`)}
	case "raksa-siem":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"SIEM-001"},{"rule_id":"SIEM-002"}]}`)}
	case "raksa":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"NET-001"},{"rule_id":"HOST-101"},{"rule_id":"PIPE-001"}]}`)}
	default:
		return verifier.ExecResult{ExitCode: 1}
	}
}

func TestLoopbackSecurityHeadersAuthAndEndpoints(t *testing.T) {
	if _, err := New(Config{ListenAddr: "0.0.0.0:18792"}); err == nil {
		t.Fatal("expected non-loopback bind without AllowRemote to be rejected")
	}

	srv, err := New(Config{
		ListenAddr:  "127.0.0.1:18792",
		HistoryPath: filepath.Join(t.TempDir(), "runs.ndjson"),
		NoAuth:      false,
		Resolver:    mockResolver,
		Exec:        mockExec,
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	h := srv.Handler()

	// Root HTML must enforce strict 100/100 security headers and contain zero inline style/script.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	for _, hdr := range []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Permissions-Policy",
		"Cross-Origin-Opener-Policy",
		"Cross-Origin-Resource-Policy",
	} {
		if rec.Header().Get(hdr) == "" {
			t.Fatalf("missing security header %s", hdr)
		}
	}
	if strings.Contains(rec.Body.String(), "unsafe-inline") || strings.Contains(rec.Body.String(), "<script>") {
		t.Fatal("index.html must not contain inline scripts")
	}

	// API must block unauthenticated access.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/doctor", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Authenticated quick run + exports must succeed.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/run", bytes.NewBufferString(`{"campaign":"quick"}`))
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/run status=%d body=%s", rec.Code, rec.Body.String())
	}
	var runResp struct {
		Scorecard struct {
			Grade       string `json:"grade"`
			PassedCount int    `json:"passed_count"`
		} `json:"scorecard"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &runResp); err != nil {
		t.Fatalf("decode runResp: %v", err)
	}
	if runResp.Scorecard.Grade != "A+" || runResp.Scorecard.PassedCount != 7 {
		t.Fatalf("unexpected runResp: %+v", runResp)
	}

	// Export SARIF + Navigator.
	for _, q := range []string{"sarif", "navigator"} {
		ereq := httptest.NewRequest(http.MethodGet, "/api/v1/export?format="+q, nil)
		ereq.Header.Set("X-Ancalagon-Token", srv.Token())
		erec := httptest.NewRecorder()
		h.ServeHTTP(erec, ereq)
		if erec.Code != http.StatusOK || erec.Body.Len() == 0 {
			t.Fatalf("export format=%s failed: %d", q, erec.Code)
		}
	}
}
