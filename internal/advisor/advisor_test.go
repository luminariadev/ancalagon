package advisor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func TestLocalDeterministicAdvisorAndGuardrails(t *testing.T) {
	st := GetConfigStatus()
	if !st.ReadOnly || st.DefaultMode != "local" {
		t.Fatalf("unexpected ConfigStatus: %+v", st)
	}

	in := InputContext{
		HasRun:      true,
		HistoryPath: filepath.Join(t.TempDir(), "runs.ndjson"),
		Scorecard: schema.Scorecard{
			Campaign:             "full",
			Grade:                "B",
			TotalScenarios:       10,
			PassedCount:          9,
			DetectionRatePct:     88.9,
			FalsePositiveRatePct: 0.0,
			AvgLatencyMs:         42,
			Gaps: []schema.GapItem{{
				ScenarioID:      "ANC-L4-001",
				Layer:           "l4",
				TargetRaksaRepo: "luminariadev/raksa-pipeguard",
				MitreAttack:     "T1552.001",
				IssueKind:       "blind_spot",
				RecommendedFix:  "Add pattern rule in raksa-pipeguard secrets scanner.",
			}},
		},
	}

	resp, err := Ask(context.Background(), ChatRequest{
		Prompt: "Prioritize detection gaps and inspect ATT&CK matrix and history ledger",
		Mode:   "local",
	}, in)
	if err != nil {
		t.Fatalf("Ask local failed: %v", err)
	}
	if !resp.ReadOnly || len(resp.ToolCalls) < 3 {
		t.Fatalf("expected >= 3 read-only tool call cards, got %+v", resp.ToolCalls)
	}
	if !strings.Contains(resp.Reply, "ANC-L4-001") || !strings.Contains(resp.Reply, "raksa-pipeguard") {
		t.Fatalf("expected grounded gap details in reply: %s", resp.Reply)
	}

	// Verify metadata IP blocking for Ollama/BYOK URLs.
	if _, err := Ask(context.Background(), ChatRequest{
		Prompt:   "status",
		Mode:     "ollama",
		Endpoint: "http://169.254.169.254/latest",
	}, in); err == nil {
		t.Fatal("expected metadata IP endpoint to be blocked")
	}
}

func TestOllamaAndBYOKMockEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/chat":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]string{"content": "Ollama read-only analysis OK."},
			})
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer dummy-test-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{"content": "BYOK read-only analysis OK."}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	in := InputContext{HasRun: true, Scorecard: schema.Scorecard{Campaign: "quick", Grade: "A+"}}

	r1, err := Ask(context.Background(), ChatRequest{
		Prompt:   "Summarize posture",
		Mode:     "ollama",
		Endpoint: srv.URL,
	}, in)
	if err != nil || !strings.Contains(r1.Reply, "Ollama read-only analysis OK.") {
		t.Fatalf("Ask ollama failed: err=%v resp=%+v", err, r1)
	}

	t.Setenv(EnvAIEndpoint, srv.URL)
	t.Setenv(EnvAIAPIKey, "dummy-test-token")
	t.Setenv(EnvAIModel, "test-model")
	r2, err := Ask(context.Background(), ChatRequest{
		Prompt: "Summarize posture",
		Mode:   "byok",
	}, in)
	if err != nil || !strings.Contains(r2.Reply, "BYOK read-only analysis OK.") {
		t.Fatalf("Ask byok failed: err=%v resp=%+v", err, r2)
	}
}
