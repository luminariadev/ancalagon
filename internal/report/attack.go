package report

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/luminariadev/ancalagon/internal/schema"
)

// AttackTechnique summarizes scenario coverage and live Raksa verification status for one MITRE ATT&CK ID.
type AttackTechnique struct {
	TechniqueID   string   `json:"technique_id"`
	Layers        []string `json:"layers"`
	RaksaTools    []string `json:"raksa_tools"`
	D3FEND        []string `json:"mitre_d3fend"`
	Scenarios     []string `json:"scenarios"`
	ScenarioCount int      `json:"scenario_count"`
	DetectedCount int      `json:"detected_count"`
	GapCount      int      `json:"gap_count"`
	Status        string   `json:"status"` // detected | blind_spot | partial | unverified
}

// AttackMatrix aggregates ATT&CK coverage and optional live verification posture across embedded/custom scenarios.
type AttackMatrix struct {
	Tool            string            `json:"tool"`
	Version         string            `json:"version"`
	TotalScenarios  int               `json:"total_scenarios"`
	BenignControls  int               `json:"benign_controls"`
	TotalTechniques int               `json:"total_techniques"`
	DetectedCount   int               `json:"detected_count"`
	GapCount        int               `json:"gap_count"`
	UnverifiedCount int               `json:"unverified_count"`
	CoveragePct     float64           `json:"coverage_pct"`
	HasScorecard    bool              `json:"has_scorecard"`
	Techniques      []AttackTechnique `json:"techniques"`
}

// BuildAttackMatrix aggregates scenarios by MITRE ATT&CK technique ID and overlays optional Scorecard outcomes.
func BuildAttackMatrix(all []schema.Scenario, card *schema.Scorecard) AttackMatrix {
	outcomeByID := make(map[string]schema.ScenarioOutcome)
	if card != nil {
		for _, r := range card.Results {
			outcomeByID[strings.ToUpper(r.ScenarioID)] = r
		}
	}

	type acc struct {
		layers    map[string]bool
		tools     map[string]bool
		d3fend    map[string]bool
		scenarios []string
		detected  int
		gaps      int
	}
	byTech := make(map[string]*acc)
	benignCount := 0

	for _, sc := range all {
		if sc.Mode == schema.ModeBenignControl || strings.EqualFold(strings.TrimSpace(sc.MitreAttack), "BENIGN") {
			benignCount++
			continue
		}
		tech := strings.ToUpper(strings.TrimSpace(sc.MitreAttack))
		if tech == "" {
			tech = "UNMAPPED"
		}
		entry, ok := byTech[tech]
		if !ok {
			entry = &acc{
				layers: map[string]bool{},
				tools:  map[string]bool{},
				d3fend: map[string]bool{},
			}
			byTech[tech] = entry
		}
		entry.layers[strings.ToUpper(sc.Layer)] = true
		entry.tools[sc.RaksaTool] = true
		if strings.TrimSpace(sc.MitreD3FEND) != "" {
			entry.d3fend[strings.ToUpper(strings.TrimSpace(sc.MitreD3FEND))] = true
		}
		entry.scenarios = append(entry.scenarios, sc.ID)

		if out, has := outcomeByID[strings.ToUpper(sc.ID)]; has {
			if out.Status == schema.StatusPass {
				entry.detected++
			} else {
				entry.gaps++
			}
		}
	}

	techIDs := make([]string, 0, len(byTech))
	for id := range byTech {
		techIDs = append(techIDs, id)
	}
	slices.Sort(techIDs)

	m := AttackMatrix{
		Tool:            schema.ToolName,
		Version:         schema.Version,
		TotalScenarios:  len(all),
		BenignControls:  benignCount,
		TotalTechniques: len(techIDs),
		HasScorecard:    card != nil,
		Techniques:      make([]AttackTechnique, 0, len(techIDs)),
	}

	for _, id := range techIDs {
		a := byTech[id]
		slices.Sort(a.scenarios)
		status := "unverified"
		if card != nil && (a.detected+a.gaps) > 0 {
			switch {
			case a.gaps == 0 && a.detected > 0:
				status = "detected"
				m.DetectedCount++
			case a.detected == 0 && a.gaps > 0:
				status = "blind_spot"
				m.GapCount++
			default:
				status = "partial"
				m.GapCount++
			}
		} else {
			m.UnverifiedCount++
		}
		m.Techniques = append(m.Techniques, AttackTechnique{
			TechniqueID:   id,
			Layers:        sortedKeys(a.layers),
			RaksaTools:    sortedKeys(a.tools),
			D3FEND:        sortedKeys(a.d3fend),
			Scenarios:     a.scenarios,
			ScenarioCount: len(a.scenarios),
			DetectedCount: a.detected,
			GapCount:      a.gaps,
			Status:        status,
		})
	}

	verifiedTotal := m.DetectedCount + m.GapCount
	if verifiedTotal > 0 {
		m.CoveragePct = math.Round((float64(m.DetectedCount)/float64(verifiedTotal))*1000) / 10
	}
	return m
}

// RenderAttackMatrix renders ATT&CK matrix coverage in table, json, markdown, or navigator v4.5 layer format.
func RenderAttackMatrix(m AttackMatrix, format string, noColor bool) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table", "txt", "text":
		return []byte(renderAttackTable(m, EffectiveNoColor(noColor))), nil
	case "json":
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal attack matrix json: %w", err)
		}
		return append(raw, '\n'), nil
	case "md", "markdown":
		return []byte(renderAttackMarkdown(m)), nil
	case "navigator", "nav":
		return renderNavigatorLayer(m)
	default:
		return nil, fmt.Errorf("unsupported attack-matrix format %q (expected: table, json, markdown, navigator)", format)
	}
}

func renderAttackTable(m AttackMatrix, noColor bool) string {
	p := makePalette(noColor)
	var b strings.Builder

	b.WriteString(p.dim + "╭─ " + p.cyan + p.bold + fmt.Sprintf("Ancalagon MITRE ATT&CK Matrix (%d techniques | %d scenarios + %d benign)", m.TotalTechniques, m.TotalScenarios-m.BenignControls, m.BenignControls) + p.reset + p.dim + " ──╮" + p.reset + "\n")
	if m.HasScorecard {
		fmt.Fprintf(&b, "  Verified Coverage: %.1f%% (%d detected | %d gap | %d unverified)\n",
			m.CoveragePct, m.DetectedCount, m.GapCount, m.UnverifiedCount)
	}
	fmt.Fprintf(&b, "  %-10s %-10s %-14s %-18s %-11s %s\n", "TECHNIQUE", "LAYERS", "D3FEND", "RAKSA TOOLS", "STATUS", "SCENARIOS")
	for _, t := range m.Techniques {
		col := p.cyan
		if t.Status == "detected" {
			col = p.green
		} else if t.Status == "blind_spot" || t.Status == "partial" {
			col = p.red
		}
		fmt.Fprintf(&b, "  %-10s %-10s %-14s %-18s %s%-11s%s %s\n",
			t.TechniqueID,
			truncateStr(strings.Join(t.Layers, ","), 10),
			truncateStr(strings.Join(t.D3FEND, ","), 14),
			truncateStr(strings.Join(t.RaksaTools, ","), 18),
			col, strings.ToUpper(t.Status), p.reset,
			truncateStr(strings.Join(t.Scenarios, ", "), 38))
	}
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")
	return b.String()
}

func renderAttackMarkdown(m AttackMatrix) string {
	var b strings.Builder
	b.WriteString("# Ancalagon MITRE ATT&CK Coverage Matrix\n\n")
	fmt.Fprintf(&b, "- **Techniques Mapped:** `%d` across `%d` attack scenarios (+ `%d` benign controls)\n",
		m.TotalTechniques, m.TotalScenarios-m.BenignControls, m.BenignControls)
	if m.HasScorecard {
		fmt.Fprintf(&b, "- **Verified Coverage:** `%.1f%%` (`%d` detected, `%d` gap, `%d` unverified)\n",
			m.CoveragePct, m.DetectedCount, m.GapCount, m.UnverifiedCount)
	}
	b.WriteString("\n| Technique | Layers | D3FEND | Raksa Tools | Status | Scenarios |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, t := range m.Techniques {
		fmt.Fprintf(&b, "| `%s` | %s | %s | `%s` | **%s** | `%s` |\n",
			t.TechniqueID, strings.Join(t.Layers, ", "), strings.Join(t.D3FEND, ", "),
			strings.Join(t.RaksaTools, ", "), strings.ToUpper(t.Status), strings.Join(t.Scenarios, ", "))
	}
	return b.String()
}

func renderNavigatorLayer(m AttackMatrix) ([]byte, error) {
	techniques := make([]map[string]any, 0, len(m.Techniques))
	for _, t := range m.Techniques {
		if t.TechniqueID == "UNMAPPED" {
			continue
		}
		color := "#38bdf8"
		score := 50
		switch t.Status {
		case "detected":
			color = "#34d399"
			score = 100
		case "blind_spot":
			color = "#f87171"
			score = 10
		case "partial":
			color = "#fbbf24"
			score = 60
		}
		techniques = append(techniques, map[string]any{
			"techniqueID": t.TechniqueID,
			"score":       score,
			"color":       color,
			"enabled":     true,
			"comment": fmt.Sprintf("Raksa tools: %s | Scenarios (%s): %s | Status: %s",
				strings.Join(t.RaksaTools, ", "), strings.Join(t.Layers, ","), strings.Join(t.Scenarios, ", "), t.Status),
		})
	}

	layer := map[string]any{
		"name":        "Ancalagon BAS Coverage for Raksa Suite",
		"domain":      "enterprise-attack",
		"description": fmt.Sprintf("Closed-loop ATT&CK validation coverage across L1-L7 (%d techniques, %d total scenarios).", m.TotalTechniques, m.TotalScenarios),
		"versions": map[string]string{
			"attack":    "15",
			"navigator": "4.5",
			"layer":     "4.5",
		},
		"sorting": 3,
		"layout": map[string]any{
			"layout":                "side",
			"showID":                true,
			"showName":              true,
			"aggregateFunction":     "average",
			"countUnscored":         false,
			"expandedSubtechniques": "annotated",
		},
		"techniques": techniques,
		"legendItems": []map[string]string{
			{"label": "Detected (PASS)", "color": "#34d399"},
			{"label": "Partial Coverage", "color": "#fbbf24"},
			{"label": "Blind Spot / Gap", "color": "#f87171"},
			{"label": "Unverified Baseline", "color": "#38bdf8"},
		},
	}
	raw, err := json.MarshalIndent(layer, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal navigator layer: %w", err)
	}
	return append(raw, '\n'), nil
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
