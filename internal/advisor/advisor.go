// Package advisor implements Ancalagon's strictly read-only Purple Team Advisor,
// grounding telemetry explanations and Raksa remediation advice via Offline Deterministic,
// Local Ollama, or external BYOK API modes.
package advisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/luminariadev/ancalagon/internal/report"
	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/store"
	"github.com/luminariadev/ancalagon/internal/verifier"
)

const (
	DefaultOllamaURL   = "http://localhost:11434"
	DefaultOllamaModel = "llama3.2"
	EnvOllamaURL       = "ANCALAGON_OLLAMA_URL"
	EnvAIEndpoint      = "ANCALAGON_AI_ENDPOINT"
	EnvAIAPIKey        = "ANCALAGON_AI_API_KEY"
	EnvAIModel         = "ANCALAGON_AI_MODEL"
)

// ToolCallCard records one transparent read-only tool inspection used to ground an advisor reply.
type ToolCallCard struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok, warning
	Summary string `json:"summary"`
}

// ConfigStatus exposes safe non-secret advisor provider capabilities.
type ConfigStatus struct {
	DefaultMode    string   `json:"default_mode"`
	Modes          []string `json:"modes"`
	OllamaURL      string   `json:"ollama_url"`
	DefaultModel   string   `json:"default_model"`
	BYOKConfigured bool     `json:"byok_configured"`
	ReadOnly       bool     `json:"read_only"`
}

// ChatRequest requests one read-only Purple Team assessment grounded on live Scorecard telemetry.
type ChatRequest struct {
	Prompt   string `json:"prompt"`
	Mode     string `json:"mode"`     // local, ollama, byok
	Model    string `json:"model"`    // optional override
	Endpoint string `json:"endpoint"` // optional http/https override
}

// ChatResponse returns the advisor answer plus verified read-only tool provenance and citations.
type ChatResponse struct {
	Mode        string         `json:"mode"`
	Model       string         `json:"model,omitempty"`
	Reply       string         `json:"reply"`
	ToolCalls   []ToolCallCard `json:"tool_calls"`
	Citations   []string       `json:"citations"`
	ReadOnly    bool           `json:"read_only"`
	GeneratedAt string         `json:"generated_at"`
}

// InputContext passes live Ancalagon session state without performing mutations.
type InputContext struct {
	Scorecard   schema.Scorecard
	HasRun      bool
	BinDir      string
	CustomPath  string
	HistoryPath string
	Resolver    verifier.BinaryResolver
	Exec        verifier.CommandRunner
}

// GetConfigStatus returns non-secret readiness flags across local, Ollama, and BYOK modes.
func GetConfigStatus() ConfigStatus {
	ollamaURL := strings.TrimSpace(os.Getenv(EnvOllamaURL))
	if ollamaURL == "" {
		ollamaURL = DefaultOllamaURL
	}
	model := strings.TrimSpace(os.Getenv(EnvAIModel))
	if model == "" {
		model = DefaultOllamaModel
	}
	byokReady := strings.TrimSpace(os.Getenv(EnvAIEndpoint)) != "" && strings.TrimSpace(os.Getenv(EnvAIAPIKey)) != ""
	return ConfigStatus{
		DefaultMode:    "local",
		Modes:          []string{"local", "ollama", "byok"},
		OllamaURL:      ollamaURL,
		DefaultModel:   model,
		BYOKConfigured: byokReady,
		ReadOnly:       true,
	}
}

// Ask grounds the user's question in read-only Ancalagon diagnostics and answers via local, ollama, or byok.
func Ask(ctx context.Context, req ChatRequest, in InputContext) (ChatResponse, error) {
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		return ChatResponse{}, fmt.Errorf("prompt cannot be empty")
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "local"
	}

	cards, citations, bundle := gatherGroundedTelemetry(ctx, in, prompt)
	now := time.Now().UTC().Format(time.RFC3339)

	switch mode {
	case "local", "deterministic", "offline":
		return ChatResponse{
			Mode:        "local",
			Model:       "ancalagon-deterministic-v0.3",
			Reply:       composeDeterministicReply(prompt, in, cards, bundle),
			ToolCalls:   cards,
			Citations:   citations,
			ReadOnly:    true,
			GeneratedAt: now,
		}, nil

	case "ollama":
		endpoint := strings.TrimSpace(req.Endpoint)
		if endpoint == "" {
			endpoint = strings.TrimSpace(os.Getenv(EnvOllamaURL))
		}
		if endpoint == "" {
			endpoint = DefaultOllamaURL
		}
		if err := validateAdvisorURL(endpoint); err != nil {
			return ChatResponse{}, err
		}
		model := strings.TrimSpace(req.Model)
		if model == "" {
			model = strings.TrimSpace(os.Getenv(EnvAIModel))
		}
		if model == "" {
			model = DefaultOllamaModel
		}
		reply, err := callOllama(ctx, endpoint, model, in, bundle, prompt)
		if err != nil {
			return ChatResponse{}, err
		}
		return ChatResponse{
			Mode:        "ollama",
			Model:       model,
			Reply:       reply,
			ToolCalls:   cards,
			Citations:   citations,
			ReadOnly:    true,
			GeneratedAt: now,
		}, nil

	case "byok":
		endpoint := strings.TrimSpace(req.Endpoint)
		if endpoint == "" {
			endpoint = strings.TrimSpace(os.Getenv(EnvAIEndpoint))
		}
		if err := validateAdvisorURL(endpoint); err != nil {
			return ChatResponse{}, fmt.Errorf("BYOK mode requires valid %s: %w", EnvAIEndpoint, err)
		}
		apiKey := strings.TrimSpace(os.Getenv(EnvAIAPIKey))
		if apiKey == "" {
			return ChatResponse{}, fmt.Errorf("BYOK mode requires %s environment variable", EnvAIAPIKey)
		}
		model := strings.TrimSpace(req.Model)
		if model == "" {
			model = strings.TrimSpace(os.Getenv(EnvAIModel))
		}
		if model == "" {
			return ChatResponse{}, fmt.Errorf("BYOK mode requires model name or %s", EnvAIModel)
		}
		reply, err := callBYOK(ctx, endpoint, apiKey, model, in, bundle, prompt)
		if err != nil {
			return ChatResponse{}, err
		}
		return ChatResponse{
			Mode:        "byok",
			Model:       model,
			Reply:       reply,
			ToolCalls:   cards,
			Citations:   citations,
			ReadOnly:    true,
			GeneratedAt: now,
		}, nil

	default:
		return ChatResponse{}, fmt.Errorf("unsupported advisor mode %q (expected local, ollama, byok)", req.Mode)
	}
}

type groundedBundle struct {
	Gaps           []schema.GapItem
	DoctorTools    []schema.DoctorToolStatus
	Matrix         *report.AttackMatrix
	LedgerCount    int
	LedgerVerified bool
	LedgerReason   string
}

func gatherGroundedTelemetry(ctx context.Context, in InputContext, prompt string) ([]ToolCallCard, []string, groundedBundle) {
	low := strings.ToLower(prompt)
	var cards []ToolCallCard
	citeSet := make(map[string]struct{})
	var bundle groundedBundle

	// Always summarize current Scorecard posture.
	cards = append(cards, ToolCallCard{
		Name:   "ancalagon_scorecard",
		Status: "ok",
		Summary: fmt.Sprintf("Campaign %s: Grade %s | Passed %d/%d | TPR %.1f%% | FPR %.1f%%",
			in.Scorecard.Campaign, in.Scorecard.Grade, in.Scorecard.PassedCount, in.Scorecard.TotalScenarios,
			in.Scorecard.DetectionRatePct, in.Scorecard.FalsePositiveRatePct),
	})
	if in.Scorecard.Campaign != "" {
		citeSet["scorecard:"+in.Scorecard.Campaign] = struct{}{}
	}

	// Always inspect gaps so remediation guidance stays concrete.
	limit := 5
	if len(in.Scorecard.Gaps) < limit {
		limit = len(in.Scorecard.Gaps)
	}
	bundle.Gaps = append([]schema.GapItem(nil), in.Scorecard.Gaps[:limit]...)
	for _, g := range bundle.Gaps {
		citeSet[fmt.Sprintf("%s@%s", g.ScenarioID, g.TargetRaksaRepo)] = struct{}{}
	}
	gapStatus := "ok"
	if len(in.Scorecard.Gaps) > 0 {
		gapStatus = "warning"
	}
	cards = append(cards, ToolCallCard{
		Name:    "ancalagon_gap_report",
		Status:  gapStatus,
		Summary: fmt.Sprintf("%d open gap(s) detected across Raksa L1-L7 layers", len(in.Scorecard.Gaps)),
	})

	wantsDoctor := containsAny(low, "doctor", "tool", "install", "missing", "binary", "readiness", "layer")
	wantsMatrix := containsAny(low, "matrix", "attack", "mitre", "technique", "coverage", "heatmap", "gap", "evasion")
	wantsHistory := containsAny(low, "ledger", "history", "sha", "verify", "tamper", "chain", "trend")

	if wantsDoctor {
		docs := verifier.Doctor(ctx, in.BinDir, in.Resolver, in.Exec)
		bundle.DoctorTools = docs
		ready := 0
		for _, d := range docs {
			if d.Status == "ready" {
				ready++
			}
		}
		st := "ok"
		if ready < len(docs) {
			st = "warning"
		}
		cards = append(cards, ToolCallCard{
			Name:    "ancalagon_doctor",
			Status:  st,
			Summary: fmt.Sprintf("Raksa readiness: %d/%d tools ready", ready, len(docs)),
		})
		citeSet["doctor:raksa-l1-l7"] = struct{}{}
	}

	if wantsMatrix {
		pool, err := scenarios.LoadAll()
		if err == nil {
			if strings.TrimSpace(in.CustomPath) != "" {
				if extra, perr := scenarios.LoadFromFile(in.CustomPath); perr == nil {
					pool = append(pool, extra...)
				}
			}
			var cardPtr *schema.Scorecard
			if in.HasRun {
				c := in.Scorecard
				cardPtr = &c
			}
			mat := report.BuildAttackMatrix(pool, cardPtr)
			bundle.Matrix = &mat
			cards = append(cards, ToolCallCard{
				Name:   "ancalagon_attack_matrix",
				Status: "ok",
				Summary: fmt.Sprintf("%d ATT&CK techniques mapped across %d scenarios (%.1f%% verified)",
					mat.TotalTechniques, mat.TotalScenarios, mat.CoveragePct),
			})
			citeSet["matrix:mitre-attack"] = struct{}{}
		}
	}

	if wantsHistory || in.HistoryPath != "" {
		hp := in.HistoryPath
		if strings.TrimSpace(hp) == "" {
			hp = store.DefaultHistoryPath()
		}
		cnt, ok, reason, err := store.Open(hp).VerifyChain()
		if err != nil {
			cards = append(cards, ToolCallCard{Name: "ancalagon_verify_history", Status: "warning", Summary: err.Error()})
		} else {
			bundle.LedgerCount = cnt
			bundle.LedgerVerified = ok
			bundle.LedgerReason = reason
			st := "ok"
			if !ok {
				st = "warning"
			}
			cards = append(cards, ToolCallCard{
				Name:    "ancalagon_verify_history",
				Status:  st,
				Summary: fmt.Sprintf("entries=%d verified=%v (%s)", cnt, ok, reason),
			})
			citeSet["ledger:sim-runs.ndjson"] = struct{}{}
		}
	}

	citations := make([]string, 0, len(citeSet))
	for c := range citeSet {
		citations = append(citations, c)
	}
	sort.Strings(citations)
	return cards, citations, bundle
}

func composeDeterministicReply(prompt string, in InputContext, cards []ToolCallCard, g groundedBundle) string {
	card := in.Scorecard
	var b strings.Builder

	fmt.Fprintf(&b, "Purple Team Assessment (%s | Grade %s | Passed %d/%d | TPR %.1f%% | FPR %.1f%% | Avg Latency %dms):\n\n",
		card.Campaign, card.Grade, card.PassedCount, card.TotalScenarios,
		card.DetectionRatePct, card.FalsePositiveRatePct, card.AvgLatencyMs)

	if !in.HasRun && card.PassedCount == 0 {
		b.WriteString("No BAS verification run has executed in this session yet. Run 'ancalagon verify --campaign full' or click 'Run Full L1-L7 Audit' to verify real Raksa telemetry.\n\n")
	}

	if len(g.Gaps) > 0 {
		b.WriteString("Prioritized Raksa Gap Remediation Queue:\n")
		for idx, gap := range g.Gaps {
			fmt.Fprintf(&b, "%d. [%s] %s (%s) -> repo %s | %s\n",
				idx+1, strings.ToUpper(gap.IssueKind), gap.ScenarioID, gap.MitreAttack, gap.TargetRaksaRepo, gap.RecommendedFix)
		}
		b.WriteByte('\n')
	} else if in.HasRun {
		b.WriteString("Zero blind spots, zero false positives, and zero missing-tool errors across all evaluated Raksa L1-L7 scenarios.\n\n")
	}

	if len(g.DoctorTools) > 0 {
		var missing []string
		for _, d := range g.DoctorTools {
			if d.Status != "ready" {
				missing = append(missing, d.Binary+" ("+d.Repository+")")
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(&b, "Missing Raksa Binaries: %s. Build or pass --bin-dir <dir>.\n\n", strings.Join(missing, ", "))
		} else {
			fmt.Fprintf(&b, "Toolchain Doctor: all %d L1-L7 Raksa binaries are ready.\n\n", len(g.DoctorTools))
		}
	}

	if g.Matrix != nil {
		fmt.Fprintf(&b, "MITRE ATT&CK Coverage: %d techniques across %d scenarios (%d benign controls). Detected=%d Gap=%d Unverified=%d (%.1f%% verified).\n\n",
			g.Matrix.TotalTechniques, g.Matrix.TotalScenarios, g.Matrix.BenignControls,
			g.Matrix.DetectedCount, g.Matrix.GapCount, g.Matrix.UnverifiedCount, g.Matrix.CoveragePct)
	}

	if g.LedgerReason != "" {
		fmt.Fprintf(&b, "Ledger Integrity: entries=%d verified=%v (%s).\n\n",
			g.LedgerCount, g.LedgerVerified, g.LedgerReason)
	}

	if containsAny(strings.ToLower(prompt), "layer", "summary", "breakdown") && len(card.LayerStats) > 0 {
		b.WriteString("Layer Breakdown:\n")
		for _, ls := range card.LayerStats {
			fmt.Fprintf(&b, "- %s (%s): %d/%d passed | TPR %.1f%% | FPR %.1f%% | %dms\n",
				strings.ToUpper(ls.Layer), ls.RaksaTool, ls.Passed, ls.Total, ls.DetectionRatePct, ls.FalsePositivePct, ls.AvgLatencyMs)
		}
		b.WriteByte('\n')
	}

	fmt.Fprintf(&b, "Read-Only Guardrail: %d read-only check(s) completed; zero files modified and zero external attacks dispatched.", len(cards))
	return strings.TrimSpace(b.String())
}

func callOllama(ctx context.Context, baseURL, model string, in InputContext, g groundedBundle, prompt string) (string, error) {
	payload := map[string]any{
		"model":  model,
		"stream": false,
		"messages": []map[string]string{
			{"role": "system", "content": buildSystemPrompt(in, g)},
			{"role": "user", "content": prompt},
		},
	}
	target := strings.TrimRight(baseURL, "/") + "/api/chat"
	raw, err := postJSON(ctx, target, "", payload)
	if err != nil {
		return "", err
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode Ollama response: %w", err)
	}
	if out.Error != "" {
		return "", fmt.Errorf("Ollama error: %s", out.Error)
	}
	if strings.TrimSpace(out.Message.Content) == "" {
		return "", fmt.Errorf("empty response from Ollama")
	}
	return strings.TrimSpace(out.Message.Content), nil
}

func callBYOK(ctx context.Context, endpoint, apiKey, model string, in InputContext, g groundedBundle, prompt string) (string, error) {
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": buildSystemPrompt(in, g)},
			{"role": "user", "content": prompt},
		},
		"temperature": 0.2,
	}
	target := strings.TrimRight(endpoint, "/")
	if !strings.HasSuffix(target, "/chat/completions") {
		target += "/v1/chat/completions"
	}
	raw, err := postJSON(ctx, target, apiKey, payload)
	if err != nil {
		return "", err
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decode BYOK response: %w", err)
	}
	if out.Error != nil && out.Error.Message != "" {
		return "", fmt.Errorf("BYOK error: %s", out.Error.Message)
	}
	if len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("empty choices in BYOK response")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

func buildSystemPrompt(in InputContext, g groundedBundle) string {
	var b strings.Builder
	fmt.Fprintf(&b, "You are Ancalagon Purple Advisor (strictly read-only detection engineering assistant). Active campaign=%s grade=%s tpr=%.1f%% fpr=%.1f%%.\n",
		in.Scorecard.Campaign, in.Scorecard.Grade, in.Scorecard.DetectionRatePct, in.Scorecard.FalsePositiveRatePct)
	for _, gap := range g.Gaps {
		fmt.Fprintf(&b, "- GAP [%s] %s (%s) repo=%s fix=%s\n",
			gap.IssueKind, gap.ScenarioID, gap.MitreAttack, gap.TargetRaksaRepo, gap.RecommendedFix)
	}
	if g.Matrix != nil {
		fmt.Fprintf(&b, "- ATT&CK Matrix: %d techniques, %.1f%% verified\n", g.Matrix.TotalTechniques, g.Matrix.CoveragePct)
	}
	if g.LedgerReason != "" {
		fmt.Fprintf(&b, "- Ledger: entries=%d verified=%v (%s)\n", g.LedgerCount, g.LedgerVerified, g.LedgerReason)
	}
	return b.String()
}

func postJSON(ctx context.Context, rawURL, bearer string, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build advisor request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("advisor HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read advisor response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("advisor endpoint returned HTTP %d", resp.StatusCode)
	}
	return raw, nil
}

// validateAdvisorURL blocks non-http(s), embedded credentials, cloud metadata domains, and link-local ranges.
func validateAdvisorURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("endpoint URL cannot be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("embedded URL credentials blocked")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("URL %q missing hostname", raw)
	}
	if host == "metadata.google.internal" || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("cloud metadata / internal domain %q is blocked", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == 169 && ip4[1] == 254 {
			return fmt.Errorf("link-local metadata IP %q is blocked", host)
		}
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf("link-local IP %q is blocked", host)
		}
	}
	return nil
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
