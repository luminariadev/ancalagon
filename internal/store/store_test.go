package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func TestStoreAppendVerifyAndTamperDetection(t *testing.T) {
	histPath := filepath.Join(t.TempDir(), "sim-runs.ndjson")
	st := Open(histPath)

	c1 := schema.Scorecard{
		Campaign:         "quick",
		GeneratedAt:      "2026-11-28T06:00:00Z",
		Grade:            "A+",
		DetectionRatePct: 100,
		TotalScenarios:   7,
	}
	c2 := schema.Scorecard{
		Campaign:             "full",
		GeneratedAt:          "2026-11-28T06:05:00Z",
		Grade:                "A",
		DetectionRatePct:     96.5,
		FalsePositiveRatePct: 0,
		TotalScenarios:       37,
		GapCount:             1,
	}

	if _, err := st.Append(c1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(c2); err != nil {
		t.Fatal(err)
	}

	cnt, ok, reason, err := st.VerifyChain()
	if err != nil || !ok || cnt != 2 {
		t.Fatalf("expected verified chain with 2 entries, got cnt=%d ok=%v reason=%q err=%v", cnt, ok, reason, err)
	}

	// Simulate 1-byte tamper in Grade field
	raw, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"grade":"A"`, `"grade":"F"`, 1)
	if err := os.WriteFile(histPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	_, okAfter, _, err := st.VerifyChain()
	if err != nil || okAfter {
		t.Fatalf("expected tamper detection to fail verification, got ok=%v err=%v", okAfter, err)
	}
}
