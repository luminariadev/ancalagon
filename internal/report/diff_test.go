package report

import (
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func TestDiffScorecardsAndRender(t *testing.T) {
	base := schema.Scorecard{
		Campaign:             "v0.2.0",
		Grade:                "A+",
		DetectionRatePct:     100.0,
		FalsePositiveRatePct: 0.0,
		AvgLatencyMs:         50,
		Results: []schema.ScenarioOutcome{
			{ScenarioID: "ANC-L1-001", Layer: "l1", MitreAttack: "T1046", Status: schema.StatusPass},
			{ScenarioID: "ANC-L3-001", Layer: "l3", MitreAttack: "T1190", Status: schema.StatusBlindSpot},
		},
	}
	head := schema.Scorecard{
		Campaign:             "v0.3.0",
		Grade:                "B",
		DetectionRatePct:     50.0,
		FalsePositiveRatePct: 0.0,
		AvgLatencyMs:         40,
		Results: []schema.ScenarioOutcome{
			{ScenarioID: "ANC-L1-001", Layer: "l1", MitreAttack: "T1046", Status: schema.StatusBlindSpot},
			{ScenarioID: "ANC-L3-001", Layer: "l3", MitreAttack: "T1190", Status: schema.StatusPass},
		},
	}

	diff := DiffScorecards(base, head)
	if !diff.HasRegressions || len(diff.Regressions) != 1 || len(diff.Improvements) != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	if diff.TPRDelta != -50.0 || diff.LatencyDeltaMs != -10 {
		t.Fatalf("unexpected deltas: %+v", diff)
	}

	tbl, err := RenderDiff(diff, FormatTable, true)
	if err != nil {
		t.Fatalf("RenderDiff table: %v", err)
	}
	if !strings.Contains(string(tbl), "[REGRESS]") || !strings.Contains(string(tbl), "[IMPROVE]") {
		t.Fatalf("unexpected table diff: %s", string(tbl))
	}
	if _, err := RenderDiff(diff, FormatMarkdown, true); err != nil {
		t.Fatalf("RenderDiff markdown: %v", err)
	}
}
