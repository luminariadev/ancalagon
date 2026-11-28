package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func renderSARIF(card schema.Scorecard) ([]byte, error) {
	type messageText struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription messageText    `json:"shortDescription"`
		Help             messageText    `json:"help"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type artifactLocation struct {
		URI string `json:"uri"`
	}
	type physicalLocation struct {
		ArtifactLocation artifactLocation `json:"artifactLocation"`
	}
	type sarifLocation struct {
		PhysicalLocation physicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string          `json:"ruleId"`
		Level      string          `json:"level"`
		Message    messageText     `json:"message"`
		Locations  []sarifLocation `json:"locations"`
		Properties map[string]any  `json:"properties,omitempty"`
	}

	seenRules := make(map[string]bool)
	rules := make([]sarifRule, 0, len(card.Gaps))
	results := make([]sarifResult, 0, len(card.Gaps))

	gapByScenario := make(map[string]schema.GapItem, len(card.Gaps))
	for _, g := range card.Gaps {
		gapByScenario[g.ScenarioID] = g
	}

	for _, r := range card.Results {
		if r.Status == schema.StatusPass {
			continue
		}
		gap, hasGap := gapByScenario[r.ScenarioID]
		repo := schema.RepoForTool(r.RaksaTool)
		fix := fmt.Sprintf("Inspect %s rules for scenario %s (%s).", r.RaksaTool, r.ScenarioID, r.MitreAttack)
		issueKind := strings.ToLower(r.Status)
		if hasGap {
			repo = gap.TargetRaksaRepo
			fix = gap.RecommendedFix
			issueKind = gap.IssueKind
		}

		if !seenRules[r.ScenarioID] {
			seenRules[r.ScenarioID] = true
			rules = append(rules, sarifRule{
				ID:               r.ScenarioID,
				Name:             r.Name,
				ShortDescription: messageText{Text: fmt.Sprintf("%s (%s / %s)", r.Name, strings.ToUpper(r.Layer), r.MitreAttack)},
				Help:             messageText{Text: fix},
				Properties: map[string]any{
					"tags":              []string{"purple-team", "bas", strings.ToLower(r.Layer), r.MitreAttack},
					"security-severity": sarifSeverityScore(r.Status),
				},
			})
		}

		level := "error"
		if r.Status == schema.StatusSlowDetection || r.Status == schema.StatusToolMissing {
			level = "warning"
		}
		results = append(results, sarifResult{
			RuleID:  r.ScenarioID,
			Level:   level,
			Message: messageText{Text: fmt.Sprintf("[%s] %s (%s -> %s): %s", r.Status, r.ScenarioID, r.RaksaTool, repo, r.Summary)},
			Locations: []sarifLocation{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: "ancalagon/scenarios/" + strings.ToLower(r.ScenarioID)},
				},
			}},
			Properties: map[string]any{
				"layer":             r.Layer,
				"raksa_tool":        r.RaksaTool,
				"target_raksa_repo": repo,
				"mitre_attack":      r.MitreAttack,
				"issue_kind":        issueKind,
				"latency_ms":        r.LatencyMs,
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           schema.ToolName,
					"version":        fallbackVal(card.Version, schema.Version),
					"informationUri": "https://github.com/luminariadev/ancalagon",
					"rules":          rules,
				},
			},
			"results": results,
			"properties": map[string]any{
				"campaign":           card.Campaign,
				"grade":              card.Grade,
				"detection_rate_pct": card.DetectionRatePct,
				"false_positive_pct": card.FalsePositiveRatePct,
				"total_scenarios":    card.TotalScenarios,
				"passed_count":       card.PassedCount,
				"gap_count":          card.GapCount,
			},
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sarif: %w", err)
	}
	return append(raw, '\n'), nil
}

func sarifSeverityScore(status string) string {
	switch status {
	case schema.StatusBlindSpot, schema.StatusFalsePositive, schema.StatusToolError:
		return "8.0"
	case schema.StatusSlowDetection, schema.StatusToolMissing:
		return "5.0"
	default:
		return "1.0"
	}
}
