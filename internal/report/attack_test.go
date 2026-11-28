package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/scenarios"
)

func TestRenderSARIFAndAttackMatrix(t *testing.T) {
	card := sampleScorecard()
	sarifBytes, err := Render(card, FormatSARIF, true)
	if err != nil {
		t.Fatalf("render sarif: %v", err)
	}
	if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) || !strings.Contains(string(sarifBytes), "ANC-L3-BENIGN") {
		t.Fatalf("unexpected sarif content: %s", string(sarifBytes))
	}

	all, err := scenarios.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	mat := BuildAttackMatrix(all, &card)
	if mat.TotalTechniques < 10 || mat.BenignControls != 9 {
		t.Fatalf("unexpected attack matrix stats: %+v", mat)
	}

	navBytes, err := RenderAttackMatrix(mat, "navigator", true)
	if err != nil {
		t.Fatalf("render navigator: %v", err)
	}
	var navDoc map[string]any
	if err := json.Unmarshal(navBytes, &navDoc); err != nil {
		t.Fatalf("invalid navigator json: %v", err)
	}
	if navDoc["domain"] != "enterprise-attack" {
		t.Fatalf("unexpected navigator domain: %v", navDoc["domain"])
	}
}
