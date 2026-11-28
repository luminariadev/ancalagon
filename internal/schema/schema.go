// Package schema defines Ancalagon's scenario contract, Raksa oracle expectations,
// gap classification statuses, and detection engineering Scorecard models.
package schema

import "strings"

var (
	// Version is the semantic version of ancalagon; overridden at release time via ldflags.
	Version = "0.1.0"
	// Commit is injected via ldflags when built in CI/release pipelines.
	Commit = "dev"
	// BuildDate is injected via ldflags when built in CI/release pipelines.
	BuildDate = "unknown"
)

const (
	// ToolName is the canonical CLI and MCP identifier.
	ToolName = "ancalagon"
	// AliasName is the optional short Nusantara CLI alias.
	AliasName = "bhaya"
	// SchemaVersion is the Ancalagon BAS & Scorecard schema version.
	SchemaVersion = "1.0"
)

// Outcome statuses emitted by the closed-loop Raksa verifier.
const (
	StatusPass          = "PASS"
	StatusBlindSpot     = "BLIND_SPOT"
	StatusFalsePositive = "FALSE_POSITIVE"
	StatusSlowDetection = "SLOW_DETECTION"
	StatusToolMissing   = "TOOL_MISSING"
	StatusToolError     = "TOOL_ERROR"
)

// Scenario mode differentiates positive attack simulations from benign negative controls.
const (
	ModePositive      = "positive"
	ModeBenignControl = "benign_control"
)

// SafetySpec declares non-destructive guardrails enforced prior to scenario execution.
type SafetySpec struct {
	NonDestructive bool   `json:"non_destructive" yaml:"non_destructive"`
	SandboxOnly    bool   `json:"sandbox_only" yaml:"sandbox_only"`
	LoopbackOnly   bool   `json:"loopback_only,omitempty" yaml:"loopback_only,omitempty"`
	Rationale      string `json:"rationale" yaml:"rationale"`
}

// Expectations defines what Raksa findings and latency limits define a passing detection test.
type Expectations struct {
	ExpectedRules  []string `json:"expected_rules,omitempty" yaml:"expected_rules,omitempty"`
	AnyOfRules     []string `json:"any_of_rules,omitempty" yaml:"any_of_rules,omitempty"`
	ForbiddenRules []string `json:"forbidden_rules,omitempty" yaml:"forbidden_rules,omitempty"`
	MaxLatencyMs   int64    `json:"max_latency_ms" yaml:"max_latency_ms"`
	ExpectClean    bool     `json:"expect_clean,omitempty" yaml:"expect_clean,omitempty"`
}

// Scenario describes one atomic authorized BAS simulation or benign control test.
type Scenario struct {
	ID           string            `json:"id" yaml:"id"`
	Name         string            `json:"name" yaml:"name"`
	Layer        string            `json:"layer" yaml:"layer"` // l1..l7
	RaksaTool    string            `json:"raksa_tool" yaml:"raksa_tool"`
	Mode         string            `json:"mode" yaml:"mode"` // positive | benign_control
	Category     string            `json:"category" yaml:"category"`
	MitreAttack  string            `json:"mitre_attack" yaml:"mitre_attack"`
	MitreD3FEND  string            `json:"mitre_d3fend" yaml:"mitre_d3fend"`
	Description  string            `json:"description" yaml:"description"`
	RiskNote     string            `json:"risk_note,omitempty" yaml:"risk_note,omitempty"`
	Tags         []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Safety       SafetySpec        `json:"safety" yaml:"safety"`
	Driver       string            `json:"driver" yaml:"driver"`
	Action       string            `json:"action" yaml:"action"`
	Params       map[string]string `json:"params,omitempty" yaml:"params,omitempty"`
	Expectations Expectations      `json:"expectations" yaml:"expectations"`
}

// ScenarioOutcome records actual execution results and Raksa detection verification for one scenario.
type ScenarioOutcome struct {
	ScenarioID      string   `json:"scenario_id"`
	Name            string   `json:"name"`
	Layer           string   `json:"layer"`
	RaksaTool       string   `json:"raksa_tool"`
	Mode            string   `json:"mode"`
	MitreAttack     string   `json:"mitre_attack"`
	MitreD3FEND     string   `json:"mitre_d3fend"`
	Status          string   `json:"status"`
	TriggeredRules  []string `json:"triggered_rules,omitempty"`
	ExpectedRules   []string `json:"expected_rules,omitempty"`
	MissingRules    []string `json:"missing_rules,omitempty"`
	UnexpectedRules []string `json:"unexpected_rules,omitempty"`
	LatencyMs       int64    `json:"latency_ms"`
	SandboxCleaned  bool     `json:"sandbox_cleaned"`
	FindingsCount   int      `json:"findings_count"`
	Summary         string   `json:"summary"`
	Error           string   `json:"error,omitempty"`
}

// GapItem highlights a blind spot, false positive, latency issue, or missing Raksa dependency.
type GapItem struct {
	ScenarioID      string   `json:"scenario_id"`
	Layer           string   `json:"layer"`
	TargetRaksaRepo string   `json:"target_raksa_repo"`
	RaksaTool       string   `json:"raksa_tool"`
	MitreAttack     string   `json:"mitre_attack"`
	IssueKind       string   `json:"issue_kind"`
	MissingRules    []string `json:"missing_rules,omitempty"`
	UnexpectedRules []string `json:"unexpected_rules,omitempty"`
	LatencyMs       int64    `json:"latency_ms"`
	RecommendedFix  string   `json:"recommended_fix"`
}

// LayerStat summarizes closed-loop accuracy metrics for one defensive layer.
type LayerStat struct {
	Layer            string  `json:"layer"`
	RaksaTool        string  `json:"raksa_tool"`
	Total            int     `json:"total"`
	Passed           int     `json:"passed"`
	PositiveTotal    int     `json:"positive_total"`
	PositiveDetected int     `json:"positive_detected"`
	BenignTotal      int     `json:"benign_total"`
	BenignClean      int     `json:"benign_clean"`
	DetectionRatePct float64 `json:"detection_rate_pct"`
	FalsePositivePct float64 `json:"false_positive_pct"`
	AvgLatencyMs     int64   `json:"avg_latency_ms"`
	MissingToolCount int     `json:"missing_tool_count"`
}

// Scorecard summarizes an entire BAS verification campaign against the Raksa Security Suite.
type Scorecard struct {
	SchemaVersion        string            `json:"schema_version"`
	Tool                 string            `json:"tool"`
	Version              string            `json:"version"`
	Campaign             string            `json:"campaign"`
	GeneratedAt          string            `json:"generated_at"`
	TotalScenarios       int               `json:"total_scenarios"`
	PassedCount          int               `json:"passed_count"`
	PositiveTotal        int               `json:"positive_total"`
	PositiveDetected     int               `json:"positive_detected"`
	BenignTotal          int               `json:"benign_total"`
	BenignClean          int               `json:"benign_clean"`
	ToolMissingCount     int               `json:"tool_missing_count"`
	ToolErrorCount       int               `json:"tool_error_count"`
	GapCount             int               `json:"gap_count"`
	DetectionRatePct     float64           `json:"detection_rate_pct"`
	FalsePositiveRatePct float64           `json:"false_positive_rate_pct"`
	AvgLatencyMs         int64             `json:"avg_latency_ms"`
	Grade                string            `json:"grade"`
	LayerStats           []LayerStat       `json:"layer_stats"`
	Results              []ScenarioOutcome `json:"results"`
	Gaps                 []GapItem         `json:"gaps,omitempty"`
}

// RaksaToolSpec describes each Raksa defensive binary targeted by Ancalagon.
type RaksaToolSpec struct {
	Layer      string `json:"layer"`
	Number     int    `json:"number"`
	Binary     string `json:"binary"`
	Repository string `json:"repository"`
	Language   string `json:"language"`
}

// DoctorToolStatus reports binary readiness and SHA-256 verification for one Raksa tool.
type DoctorToolStatus struct {
	Layer      string `json:"layer"`
	Number     int    `json:"number"`
	Binary     string `json:"binary"`
	Repository string `json:"repository"`
	Installed  bool   `json:"installed"`
	Path       string `json:"path,omitempty"`
	Version    string `json:"version,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Status     string `json:"status"` // ready, missing, error
	Hint       string `json:"hint,omitempty"`
}

// RaksaCatalog returns all seven Raksa suite tools (L1-L7) mapped by Ancalagon.
func RaksaCatalog() []RaksaToolSpec {
	return []RaksaToolSpec{
		{Layer: "l1", Number: 1, Binary: "raksa-netguard", Repository: "luminariadev/raksa-netguard", Language: "Go"},
		{Layer: "l2", Number: 2, Binary: "raksa-hostguard", Repository: "luminariadev/raksa-hostguard", Language: "Rust"},
		{Layer: "l3", Number: 3, Binary: "raksa-webshield", Repository: "luminariadev/raksa-webshield", Language: "Go + TS"},
		{Layer: "l4", Number: 4, Binary: "raksa-pipeguard", Repository: "luminariadev/raksa-pipeguard", Language: "Go"},
		{Layer: "l5", Number: 5, Binary: "raksa-iocscan", Repository: "luminariadev/raksa-iocscan", Language: "Python"},
		{Layer: "l6", Number: 6, Binary: "raksa-siem", Repository: "luminariadev/raksa-siem", Language: "Go + Python"},
		{Layer: "l7", Number: 7, Binary: "raksa", Repository: "luminariadev/raksa", Language: "Go + Rust"},
	}
}

// NormalizeLayer resolves user inputs such as "1", "l1", "netguard", or "raksa-netguard" into "l1".."l7".
func NormalizeLayer(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "l1", "net", "netguard", "raksa-netguard", "network-defense":
		return "l1", true
	case "2", "l2", "host", "hostguard", "raksa-hostguard", "host-hardening":
		return "l2", true
	case "3", "l3", "web", "webshield", "raksa-webshield", "web-defense":
		return "l3", true
	case "4", "l4", "pipe", "pipeguard", "raksa-pipeguard", "devsecops":
		return "l4", true
	case "5", "l5", "ioc", "iocscan", "raksa-iocscan", "ioc-defense":
		return "l5", true
	case "6", "l6", "siem", "raksa-siem", "observability-siem":
		return "l6", true
	case "7", "l7", "raksa", "orchestrator":
		return "l7", true
	default:
		return "", false
	}
}

// RepoForTool maps a Raksa binary name to its GitHub repository slug.
func RepoForTool(binary string) string {
	for _, spec := range RaksaCatalog() {
		if spec.Binary == binary {
			return spec.Repository
		}
	}
	return "luminariadev/raksa"
}

// GradeScorecard computes letter grade from detection rate, false positives, and missing tools.
func GradeScorecard(detectionPct, fprPct float64, toolErrors int) string {
	penalty := fprPct * 2.0
	if toolErrors > 0 {
		penalty += float64(toolErrors) * 5.0
	}
	effective := detectionPct - penalty
	switch {
	case effective >= 97 && fprPct == 0:
		return "A+"
	case effective >= 90:
		return "A"
	case effective >= 80:
		return "B"
	case effective >= 70:
		return "C"
	case effective >= 55:
		return "D"
	default:
		return "F"
	}
}
