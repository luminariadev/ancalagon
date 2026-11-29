package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/store"
)

func TestCLIHelpAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("help exit=%d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "bhaya") || !strings.Contains(out.String(), "Closed-Loop") {
		t.Fatalf("unexpected help output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("version exit=%d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), schema.Version) {
		t.Fatalf("version output missing %s: %s", schema.Version, out.String())
	}
}

func TestCLIListDescribeAndInit(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"list", "--layer", "l4", "--format", "json"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("list exit=%d stderr=%s", code, errBuf.String())
	}
	var listed []schema.Scenario
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("invalid list json: %v", err)
	}
	if len(listed) != 11 {
		t.Fatalf("expected 11 L4 scenarios, got %d", len(listed))
	}

	out.Reset()
	errBuf.Reset()
	// Verify flag reordering works when positional ID comes before flags.
	if code := run([]string{"describe", "ANC-L4-001", "--format", "json"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("describe exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"id": "ANC-L4-001"`) {
		t.Fatalf("describe json missing ANC-L4-001: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	initPath := filepath.Join(t.TempDir(), "custom.yaml")
	if code := run([]string{"init", initPath}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(initPath); err != nil {
		t.Fatalf("init did not create %s: %v", initPath, err)
	}
	// Passing init again without --force must fail cleanly.
	if code := run([]string{"init", initPath}, strings.NewReader(""), &out, &errBuf); code != exitErr {
		t.Fatalf("expected exitErr on duplicate init without --force, got %d", code)
	}
}

func TestCLIScorecardGapsAndHistory(t *testing.T) {
	tmp := t.TempDir()
	cardPath := filepath.Join(tmp, "card.json")
	htmlOut := filepath.Join(tmp, "card.html")

	card := schema.Scorecard{
		SchemaVersion:        schema.SchemaVersion,
		Tool:                 schema.ToolName,
		Version:              schema.Version,
		Campaign:             "quick",
		GeneratedAt:          "2026-11-28T12:00:00Z",
		TotalScenarios:       1,
		PassedCount:          0,
		PositiveTotal:        1,
		PositiveDetected:     0,
		GapCount:             1,
		DetectionRatePct:     0,
		FalsePositiveRatePct: 0,
		Grade:                "F",
		Gaps: []schema.GapItem{
			{
				ScenarioID:      "ANC-L1-001",
				Layer:           "l1",
				TargetRaksaRepo: "luminariadev/raksa-netguard",
				RaksaTool:       "raksa-netguard",
				MitreAttack:     "T1046",
				IssueKind:       schema.StatusBlindSpot,
				MissingRules:    []string{"NET-SCAN-001"},
				RecommendedFix:  "Add scan threshold rule.",
			},
		},
	}
	raw, _ := json.Marshal(card)
	if err := os.WriteFile(cardPath, raw, 0o600); err != nil {
		t.Fatalf("write card fixture: %v", err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"scorecard", "--input", cardPath, "--format", "html", "--output", htmlOut}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("scorecard html exit=%d stderr=%s", code, errBuf.String())
	}
	htmlBytes, err := os.ReadFile(htmlOut)
	if err != nil || !strings.Contains(string(htmlBytes), "ANC-L1-001") {
		t.Fatalf("expected generated html report containing ANC-L1-001")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"gaps", "--input", cardPath, "--fail-on-gap", "--no-color"}, strings.NewReader(""), &out, &errBuf); code != exitGaps {
		t.Fatalf("expected exitGaps (%d), got %d", exitGaps, code)
	}

	histPath := filepath.Join(tmp, "runs.ndjson")
	if _, err := store.Open(histPath).Append(card); err != nil {
		t.Fatalf("append store: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"history", "--history", histPath, "--verify", "--no-color"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("history verify exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "verified=true") {
		t.Fatalf("expected verified=true in history output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"attack-matrix", "--input", cardPath, "--format", "navigator"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("attack-matrix navigator exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"enterprise-attack"`) {
		t.Fatalf("expected navigator json output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scorecard", "--input", cardPath, "--format", "sarif"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("scorecard sarif exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected sarif 2.1.0 output: %s", out.String())
	}

	// Verify TUI piped command sequence cleanly exits zero with zero ANSI.
	out.Reset()
	errBuf.Reset()
	tuiIn := strings.NewReader("/matrix\n/ask summarize posture\n/quit\n")
	if code := run([]string{"tui", "--input", cardPath, "--history", histPath, "--no-color"}, tuiIn, &out, &errBuf); code != exitOK {
		t.Fatalf("tui exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Ancalagon MITRE ATT&CK Matrix") || !strings.Contains(out.String(), "Read-Only Purple Advisor") {
		t.Fatalf("unexpected tui output: %s", out.String())
	}

	// Verify diff detects regression against clean baseline with exitGaps=2.
	cleanPath := filepath.Join(tmp, "clean-base.json")
	cleanCard := schema.Scorecard{
		Campaign:         "base",
		Grade:            "A+",
		DetectionRatePct: 100.0,
		Results: []schema.ScenarioOutcome{
			{ScenarioID: "ANC-L1-001", Layer: "l1", MitreAttack: "T1046", Status: schema.StatusPass},
		},
	}
	cleanRaw, _ := json.Marshal(cleanCard)
	if err := os.WriteFile(cleanPath, cleanRaw, 0o600); err != nil {
		t.Fatalf("write clean base card: %v", err)
	}
	headCard := schema.Scorecard{
		Campaign:         "head",
		Grade:            "F",
		DetectionRatePct: 0.0,
		Results: []schema.ScenarioOutcome{
			{ScenarioID: "ANC-L1-001", Layer: "l1", MitreAttack: "T1046", Status: schema.StatusBlindSpot},
		},
	}
	headRaw, _ := json.Marshal(headCard)
	headPath := filepath.Join(tmp, "head.json")
	if err := os.WriteFile(headPath, headRaw, 0o600); err != nil {
		t.Fatalf("write head card: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", cleanPath, headPath, "--fail-on-regression", "--no-color"}, strings.NewReader(""), &out, &errBuf); code != exitGaps {
		t.Fatalf("expected exitGaps (%d) on regression diff, got %d stderr=%s", exitGaps, code, errBuf.String())
	}
	if code := run([]string{"diff", cleanPath, cleanPath, "--fail-on-regression", "--no-color"}, strings.NewReader(""), &out, &errBuf); code != exitOK {
		t.Fatalf("expected exitOK on identical diff, got %d", code)
	}
}
