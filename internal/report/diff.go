package report

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/luminariadev/ancalagon/internal/schema"
)

// ScenarioDelta captures a single scenario transition between baseline and head Scorecards.
type ScenarioDelta struct {
	ScenarioID string `json:"scenario_id"`
	Layer      string `json:"layer"`
	Mitre      string `json:"mitre_attack"`
	BaseStatus string `json:"base_status"`
	HeadStatus string `json:"head_status"`
	ChangeKind string `json:"change_kind"` // regression | improvement | added | removed
}

// ScorecardDiff summarizes posture and scenario deltas between two BAS Scorecards.
type ScorecardDiff struct {
	BaseCampaign   string          `json:"base_campaign"`
	HeadCampaign   string          `json:"head_campaign"`
	BaseGrade      string          `json:"base_grade"`
	HeadGrade      string          `json:"head_grade"`
	BaseTPR        float64         `json:"base_tpr_pct"`
	HeadTPR        float64         `json:"head_tpr_pct"`
	TPRDelta       float64         `json:"tpr_delta_pct"`
	BaseFPR        float64         `json:"base_fpr_pct"`
	HeadFPR        float64         `json:"head_fpr_pct"`
	FPRDelta       float64         `json:"fpr_delta_pct"`
	LatencyDeltaMs int64           `json:"latency_delta_ms"`
	HasRegressions bool            `json:"has_regressions"`
	Regressions    []ScenarioDelta `json:"regressions,omitempty"`
	Improvements   []ScenarioDelta `json:"improvements,omitempty"`
	Added          []ScenarioDelta `json:"added,omitempty"`
	Removed        []ScenarioDelta `json:"removed,omitempty"`
}

// DiffScorecards compares base against head to detect detection regressions and coverage improvements.
func DiffScorecards(base, head schema.Scorecard) ScorecardDiff {
	baseMap := make(map[string]schema.ScenarioOutcome, len(base.Results))
	for _, r := range base.Results {
		baseMap[r.ScenarioID] = r
	}
	headMap := make(map[string]schema.ScenarioOutcome, len(head.Results))
	for _, r := range head.Results {
		headMap[r.ScenarioID] = r
	}

	seen := make(map[string]bool)
	var ids []string
	for id := range baseMap {
		seen[id] = true
		ids = append(ids, id)
	}
	for id := range headMap {
		if !seen[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)

	diff := ScorecardDiff{
		BaseCampaign:   fallbackVal(base.Campaign, "base"),
		HeadCampaign:   fallbackVal(head.Campaign, "head"),
		BaseGrade:      fallbackVal(base.Grade, "-"),
		HeadGrade:      fallbackVal(head.Grade, "-"),
		BaseTPR:        base.DetectionRatePct,
		HeadTPR:        head.DetectionRatePct,
		TPRDelta:       math.Round((head.DetectionRatePct-base.DetectionRatePct)*10) / 10,
		BaseFPR:        base.FalsePositiveRatePct,
		HeadFPR:        head.FalsePositiveRatePct,
		FPRDelta:       math.Round((head.FalsePositiveRatePct-base.FalsePositiveRatePct)*10) / 10,
		LatencyDeltaMs: head.AvgLatencyMs - base.AvgLatencyMs,
	}

	for _, id := range ids {
		bRes, inBase := baseMap[id]
		hRes, inHead := headMap[id]
		switch {
		case inBase && !inHead:
			diff.Removed = append(diff.Removed, ScenarioDelta{
				ScenarioID: id, Layer: bRes.Layer, Mitre: bRes.MitreAttack,
				BaseStatus: bRes.Status, HeadStatus: "-", ChangeKind: "removed",
			})
		case !inBase && inHead:
			diff.Added = append(diff.Added, ScenarioDelta{
				ScenarioID: id, Layer: hRes.Layer, Mitre: hRes.MitreAttack,
				BaseStatus: "-", HeadStatus: hRes.Status, ChangeKind: "added",
			})
			if hRes.Status != schema.StatusPass {
				diff.HasRegressions = true
			}
		case bRes.Status == schema.StatusPass && hRes.Status != schema.StatusPass:
			diff.Regressions = append(diff.Regressions, ScenarioDelta{
				ScenarioID: id, Layer: hRes.Layer, Mitre: hRes.MitreAttack,
				BaseStatus: bRes.Status, HeadStatus: hRes.Status, ChangeKind: "regression",
			})
			diff.HasRegressions = true
		case bRes.Status != schema.StatusPass && hRes.Status == schema.StatusPass:
			diff.Improvements = append(diff.Improvements, ScenarioDelta{
				ScenarioID: id, Layer: hRes.Layer, Mitre: hRes.MitreAttack,
				BaseStatus: bRes.Status, HeadStatus: hRes.Status, ChangeKind: "improvement",
			})
		}
	}

	if diff.TPRDelta < 0 || diff.FPRDelta > 0 {
		diff.HasRegressions = true
	}
	return diff
}

// RenderDiff formats a ScorecardDiff into table, json, or markdown output.
func RenderDiff(d ScorecardDiff, format Format, noColor bool) ([]byte, error) {
	switch format {
	case FormatJSON:
		raw, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal diff json: %w", err)
		}
		return append(raw, '\n'), nil
	case FormatMarkdown:
		var b strings.Builder
		b.WriteString("# Ancalagon Regression Diff\n\n")
		fmt.Fprintf(&b, "- **Base -> Head:** `%s (%s)` -> `%s (%s)`\n", d.BaseCampaign, d.BaseGrade, d.HeadCampaign, d.HeadGrade)
		fmt.Fprintf(&b, "- **TPR Delta:** `%+.1f%%` (`%.1f%%` -> `%.1f%%`)\n", d.TPRDelta, d.BaseTPR, d.HeadTPR)
		fmt.Fprintf(&b, "- **FPR Delta:** `%+.1f%%` (`%.1f%%` -> `%.1f%%`)\n", d.FPRDelta, d.BaseFPR, d.HeadFPR)
		fmt.Fprintf(&b, "- **Latency Delta:** `%+d ms`\n", d.LatencyDeltaMs)
		fmt.Fprintf(&b, "- **Has Regressions:** `%t` (`%d` regressed, `%d` improved)\n\n", d.HasRegressions, len(d.Regressions), len(d.Improvements))
		writeDiffDeltaMD(&b, "Regressions", d.Regressions)
		writeDiffDeltaMD(&b, "Improvements", d.Improvements)
		return []byte(b.String()), nil
	case FormatTable:
		p := makePalette(EffectiveNoColor(noColor))
		var b strings.Builder
		b.WriteString(p.dim + "╭─ " + p.cyan + p.bold + "Ancalagon Scorecard Regression Diff" + p.reset + p.dim + " ─────────────────────────────────────────╮" + p.reset + "\n")
		fmt.Fprintf(&b, "  Base -> Head  : %s (%s) -> %s (%s)\n", d.BaseCampaign, d.BaseGrade, d.HeadCampaign, d.HeadGrade)
		fmt.Fprintf(&b, "  TPR / FPR     : %+.1f%% (%.1f%% -> %.1f%%) | %+.1f%% (%.1f%% -> %.1f%%)\n",
			d.TPRDelta, d.BaseTPR, d.HeadTPR, d.FPRDelta, d.BaseFPR, d.HeadFPR)
		fmt.Fprintf(&b, "  Regressions   : %d | Improvements: %d | Added: %d | Removed: %d | Latency: %+dms\n",
			len(d.Regressions), len(d.Improvements), len(d.Added), len(d.Removed), d.LatencyDeltaMs)
		for _, r := range d.Regressions {
			fmt.Fprintf(&b, "  %s[REGRESS]%s %-14s %-5s %s -> %s (%s)\n",
				p.red, p.reset, r.ScenarioID, strings.ToUpper(r.Layer), r.BaseStatus, r.HeadStatus, r.Mitre)
		}
		for _, r := range d.Improvements {
			fmt.Fprintf(&b, "  %s[IMPROVE]%s %-14s %-5s %s -> %s (%s)\n",
				p.green, p.reset, r.ScenarioID, strings.ToUpper(r.Layer), r.BaseStatus, r.HeadStatus, r.Mitre)
		}
		b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")
		return []byte(b.String()), nil
	default:
		return nil, fmt.Errorf("unsupported diff format %q (expected table, json, markdown)", format)
	}
}

func writeDiffDeltaMD(b *strings.Builder, heading string, rows []ScenarioDelta) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s (%d)\n\n| Scenario | Layer | MITRE | Base | Head |\n|---|---|---|---|---|\n", heading, len(rows))
	for _, r := range rows {
		fmt.Fprintf(b, "| `%s` | %s | `%s` | `%s` | `%s` |\n", r.ScenarioID, strings.ToUpper(r.Layer), r.Mitre, r.BaseStatus, r.HeadStatus)
	}
	b.WriteByte('\n')
}
