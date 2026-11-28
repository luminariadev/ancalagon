package verifier

import (
	"context"
	"testing"
	"time"

	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
)

func TestRunCampaignWithMockedRaksaTools(t *testing.T) {
	all, err := scenarios.LoadAll()
	if err != nil {
		t.Fatal(err)
	}

	mockRes := func(bin, _ string) (string, bool) {
		return "/mock/" + bin, true
	}
	mockExec := func(_ context.Context, binary string, args ...string) ExecResult {
		switch binary {
		case "/mock/raksa-netguard":
			if len(args) > 0 && args[0] == "policy-check" {
				return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"NET-010"},{"rule_id":"NET-011"}]}`)}
			}
			for _, a := range args {
				if contains(a, "benign") {
					return ExecResult{ExitCode: 0, Stdout: []byte(`{"findings":[]}`)}
				}
				if contains(a, "horizontal") {
					return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"NET-102"}]}`)}
				}
				if contains(a, "burst") {
					return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"NET-103"}]}`)}
				}
				if contains(a, "distributed") {
					return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"NET-104"}]}`)}
				}
			}
			return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"NET-101"}]}`)}
		case "/mock/raksa-pipeguard":
			return ExecResult{ExitCode: 2, Stdout: []byte(`{"findings":[{"rule_id":"PIPE-001"}]}`)}
		default:
			return ExecResult{ExitCode: 0, Stdout: []byte(`{"findings":[]}`)}
		}
	}

	l1, err := scenarios.ResolveCampaign(all, "l1")
	if err != nil {
		t.Fatal(err)
	}
	card, err := RunCampaign(context.Background(), Options{
		Campaign:    "l1",
		Scenarios:   l1,
		Concurrency: 2,
		Resolver:    mockRes,
		Exec:        mockExec,
		Now:         time.Unix(1700000000, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("RunCampaign: %v", err)
	}
	if card.TotalScenarios != 8 || card.PassedCount != 8 || card.DetectionRatePct != 100 || card.FalsePositiveRatePct != 0 {
		t.Fatalf("unexpected L1 scorecard: %+v", card)
	}
	if card.Grade != "A+" {
		t.Fatalf("expected A+, got %s", card.Grade)
	}
	for _, r := range card.Results {
		if !r.SandboxCleaned {
			t.Fatalf("expected sandbox cleaned for %s", r.ScenarioID)
		}
	}
}

func TestEvaluateBlindSpotAndFalsePositive(t *testing.T) {
	pos := schema.Scenario{
		ID:           "T-POS",
		Layer:        "l3",
		RaksaTool:    "raksa-webshield",
		Mode:         schema.ModePositive,
		MitreAttack:  "T1190",
		Expectations: schema.Expectations{ExpectedRules: []string{"WEB-302"}, MaxLatencyMs: 5000},
	}
	res, gap := EvaluateExpectations(pos, []string{}, 0, 20, true)
	if res.Status != schema.StatusBlindSpot || gap == nil || gap.IssueKind != "blind_spot" {
		t.Fatalf("expected blind_spot gap, got res=%+v gap=%+v", res, gap)
	}

	benign := schema.Scenario{
		ID:           "T-BEN",
		Layer:        "l3",
		RaksaTool:    "raksa-webshield",
		Mode:         schema.ModeBenignControl,
		MitreAttack:  "BENIGN",
		Expectations: schema.Expectations{ExpectClean: true, MaxLatencyMs: 5000},
	}
	res2, gap2 := EvaluateExpectations(benign, []string{"WEB-301"}, 1, 15, true)
	if res2.Status != schema.StatusFalsePositive || gap2 == nil || gap2.IssueKind != "false_positive" {
		t.Fatalf("expected false_positive gap, got res=%+v gap=%+v", res2, gap2)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || (len(sub) > 0 && findSub(s, sub)))
}

func findSub(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
