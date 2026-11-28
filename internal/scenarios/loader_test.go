package scenarios

import (
	"testing"

	"github.com/luminariadev/ancalagon/internal/schema"
)

func TestLoadAllAndValidateSafety(t *testing.T) {
	all, err := LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(all) != 62 {
		t.Fatalf("expected 62 embedded scenarios, got %d", len(all))
	}

	layersSeen := map[string]int{}
	benignSeen := 0
	for _, sc := range all {
		layersSeen[sc.Layer]++
		if sc.Mode == schema.ModeBenignControl {
			benignSeen++
		}
	}
	for _, l := range []string{"l1", "l2", "l3", "l4", "l5", "l6", "l7"} {
		if layersSeen[l] == 0 {
			t.Fatalf("missing scenarios for layer %s", l)
		}
	}
	if benignSeen != 9 {
		t.Fatalf("expected 9 benign negative control scenarios, got %d", benignSeen)
	}
}

func TestFailClosedUnsafeScenarioRejected(t *testing.T) {
	badYAML := `scenarios:
  - id: BAD-001
    name: Unsafe external target
    layer: l3
    raksa_tool: raksa-webshield
    mode: positive
    safety:
      non_destructive: true
      sandbox_only: false
      rationale: unsafe
    driver: webshield_request
    action: synth_sqli_probe
    expectations:
      expected_rules: [WEB-302]
`
	if _, err := ParseYAML([]byte(badYAML)); err == nil {
		t.Fatalf("expected fail-closed rejection when sandbox_only=false")
	}
}

func TestResolveCampaignAndFilter(t *testing.T) {
	all, err := LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	quick, err := ResolveCampaign(all, "quick")
	if err != nil || len(quick) != 7 {
		t.Fatalf("expected 7 scenarios in quick campaign, got len=%d err=%v", len(quick), err)
	}
	benign, err := ResolveCampaign(all, "benign")
	if err != nil || len(benign) != 9 {
		t.Fatalf("expected 9 benign controls, got len=%d err=%v", len(benign), err)
	}
	evasion, err := ResolveCampaign(all, "evasion")
	if err != nil || len(evasion) == 0 {
		t.Fatalf("expected evasion preset scenarios, got len=%d err=%v", len(evasion), err)
	}
}
