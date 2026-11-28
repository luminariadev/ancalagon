package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func sampleScorecard() schema.Scorecard {
	return schema.Scorecard{
		SchemaVersion:        schema.SchemaVersion,
		Tool:                 schema.ToolName,
		Version:              schema.Version,
		Campaign:             "full",
		GeneratedAt:          "2026-11-28T12:00:00Z",
		TotalScenarios:       2,
		PassedCount:          1,
		PositiveTotal:        1,
		PositiveDetected:     1,
		BenignTotal:          1,
		BenignClean:          0,
		GapCount:             1,
		DetectionRatePct:     100.0,
		FalsePositiveRatePct: 100.0,
		AvgLatencyMs:         18,
		Grade:                "B",
		LayerStats: []schema.LayerStat{
			{
				Layer:            "l3",
				RaksaTool:        "raksa-webshield",
				Total:            2,
				Passed:           1,
				PositiveTotal:    1,
				PositiveDetected: 1,
				BenignTotal:      1,
				BenignClean:      0,
				DetectionRatePct: 100.0,
				FalsePositivePct: 100.0,
				AvgLatencyMs:     18,
			},
		},
		Results: []schema.ScenarioOutcome{
			{
				ScenarioID:     "ANC-L3-001",
				Name:           "Reflected XSS probe",
				Layer:          "l3",
				RaksaTool:      "raksa-webshield",
				Mode:           schema.ModePositive,
				MitreAttack:    "T1190",
				Status:         schema.StatusPass,
				TriggeredRules: []string{"WEB-XSS-001"},
				LatencyMs:      15,
				SandboxCleaned: true,
				Summary:        "expected rules matched",
			},
			{
				ScenarioID:      "ANC-L3-BENIGN",
				Name:            "Benign blog JSON payload",
				Layer:           "l3",
				RaksaTool:       "raksa-webshield",
				Mode:            schema.ModeBenignControl,
				MitreAttack:     "BENIGN",
				Status:          schema.StatusFalsePositive,
				UnexpectedRules: []string{"WEB-SQLI-002"},
				LatencyMs:       21,
				SandboxCleaned:  true,
				Summary:         "false positive on benign traffic",
			},
		},
		Gaps: []schema.GapItem{
			{
				ScenarioID:      "ANC-L3-BENIGN",
				Layer:           "l3",
				TargetRaksaRepo: "luminariadev/raksa-webshield",
				RaksaTool:       "raksa-webshield",
				MitreAttack:     "BENIGN",
				IssueKind:       schema.StatusFalsePositive,
				UnexpectedRules: []string{"WEB-SQLI-002"},
				LatencyMs:       21,
				RecommendedFix:  "Tighten SQLi regex boundaries in raksa-webshield.",
			},
		},
	}
}

func TestParseFormat(t *testing.T) {
	cases := map[string]Format{
		"":         FormatTable,
		"table":    FormatTable,
		"txt":      FormatTable,
		"JSON":     FormatJSON,
		"md":       FormatMarkdown,
		"markdown": FormatMarkdown,
		"html":     FormatHTML,
	}
	for raw, want := range cases {
		got, err := ParseFormat(raw)
		if err != nil {
			t.Fatalf("ParseFormat(%q) unexpected error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("ParseFormat(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := ParseFormat("pdf"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func TestRenderFormatsAndHTMLSafety(t *testing.T) {
	card := sampleScorecard()
	// Inject XSS probe into summary to ensure html/template neutralizes it.
	card.Results[0].Summary = `<script>alert("xss")</script>`

	tableOut, err := Render(card, FormatTable, true)
	if err != nil {
		t.Fatalf("render table: %v", err)
	}
	if strings.Contains(string(tableOut), "\x1b[") {
		t.Fatal("noColor=true leaked ANSI escape sequence")
	}
	if !strings.Contains(string(tableOut), "Ancalagon BAS Closed-Loop Scorecard") || !strings.Contains(string(tableOut), "ANC-L3-BENIGN") {
		t.Fatalf("table output missing expected sections: %s", string(tableOut))
	}

	jsonOut, err := Render(card, FormatJSON, true)
	if err != nil {
		t.Fatalf("render json: %v", err)
	}
	var decoded schema.Scorecard
	if err := json.Unmarshal(jsonOut, &decoded); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if decoded.Grade != "B" || len(decoded.Gaps) != 1 {
		t.Fatalf("unexpected decoded json scorecard: %+v", decoded)
	}

	mdOut, err := Render(card, FormatMarkdown, true)
	if err != nil {
		t.Fatalf("render markdown: %v", err)
	}
	if !strings.Contains(string(mdOut), "## L1-L7 Defense Layer Matrix") || !strings.Contains(string(mdOut), "luminariadev/raksa-webshield") {
		t.Fatalf("markdown output missing sections: %s", string(mdOut))
	}

	htmlOut, err := Render(card, FormatHTML, true)
	if err != nil {
		t.Fatalf("render html: %v", err)
	}
	htmlStr := string(htmlOut)
	if !strings.Contains(htmlStr, "<svg") || !strings.Contains(htmlStr, "Campaign Scorecard: full") {
		t.Fatal("html output missing SVG gauge or title")
	}
	if strings.Contains(htmlStr, "ZgotmplZ") {
		t.Fatal("html/template emitted ZgotmplZ sanitization marker")
	}
	if strings.Contains(htmlStr, `<script>alert`) {
		t.Fatal("html output did not escape script injection payload")
	}
	if strings.Contains(htmlStr, "https://") || strings.Contains(htmlStr, "http://") {
		t.Fatal("html output must be fully offline with zero external URLs")
	}
}

func TestRenderDoctorAndGaps(t *testing.T) {
	statuses := []schema.DoctorToolStatus{
		{Layer: "l1", Number: 1, Binary: "raksa-netguard", Repository: "luminariadev/raksa-netguard", Installed: true, Path: "/bin/raksa-netguard", Version: "0.2.0", SHA256: "abcdef1234567890", Status: "ready"},
		{Layer: "l2", Number: 2, Binary: "raksa-hostguard", Repository: "luminariadev/raksa-hostguard", Installed: false, Status: "missing", Hint: "install raksa-hostguard"},
	}
	out, err := RenderDoctor(statuses, FormatTable, true)
	if err != nil {
		t.Fatalf("render doctor: %v", err)
	}
	if !strings.Contains(string(out), "1/2 ready") || !strings.Contains(string(out), "[missing]") {
		t.Fatalf("unexpected doctor output: %s", string(out))
	}

	gapsOut, err := RenderGaps(sampleScorecard(), FormatJSON, true)
	if err != nil {
		t.Fatalf("render gaps: %v", err)
	}
	if !strings.Contains(string(gapsOut), "ANC-L3-BENIGN") {
		t.Fatalf("gaps output missing scenario ID: %s", string(gapsOut))
	}
}
