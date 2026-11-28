// Package scenarios loads, validates, and filters embedded or custom BAS YAML scenario packs.
package scenarios

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/luminariadev/ancalagon/internal/schema"
	embedded "github.com/luminariadev/ancalagon/scenarios"
	"gopkg.in/yaml.v3"
)

type scenarioFile struct {
	Scenarios []schema.Scenario `yaml:"scenarios"`
}

// LoadAll returns all embedded scenarios sorted deterministically by layer and ID.
func LoadAll() ([]schema.Scenario, error) {
	entries, err := fs.ReadDir(embedded.EmbeddedFS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded scenarios: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var out []schema.Scenario
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		raw, err := fs.ReadFile(embedded.EmbeddedFS, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		parsed, err := ParseYAML(raw)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", entry.Name(), err)
		}
		for _, sc := range parsed {
			if seen[sc.ID] {
				return nil, fmt.Errorf("duplicate scenario ID %q", sc.ID)
			}
			seen[sc.ID] = true
			out = append(out, sc)
		}
	}
	return out, nil
}

// LoadFromFile loads and validates custom scenarios from a local YAML file or directory.
func LoadFromFile(path string) ([]schema.Scenario, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return ParseYAML(raw)
	}
	var out []schema.Scenario
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		parsed, perr := ParseYAML(raw)
		if perr != nil {
			return fmt.Errorf("%s: %w", p, perr)
		}
		out = append(out, parsed...)
		return nil
	})
	return out, err
}

// ParseYAML decodes and fail-closed validates a scenario YAML document.
func ParseYAML(raw []byte) ([]schema.Scenario, error) {
	var doc scenarioFile
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode scenario YAML: %w", err)
	}
	for i := range doc.Scenarios {
		sc := &doc.Scenarios[i]
		if err := Validate(*sc); err != nil {
			return nil, err
		}
	}
	return doc.Scenarios, nil
}

// Validate checks mandatory metadata, safe-by-design invariants, and expectation integrity.
func Validate(sc schema.Scenario) error {
	if strings.TrimSpace(sc.ID) == "" {
		return fmt.Errorf("scenario id cannot be empty")
	}
	if strings.TrimSpace(sc.Name) == "" {
		return fmt.Errorf("scenario %s missing name", sc.ID)
	}
	if _, ok := schema.NormalizeLayer(sc.Layer); !ok {
		return fmt.Errorf("scenario %s invalid layer %q", sc.ID, sc.Layer)
	}
	if strings.TrimSpace(sc.RaksaTool) == "" {
		return fmt.Errorf("scenario %s missing raksa_tool", sc.ID)
	}
	if sc.Mode != schema.ModePositive && sc.Mode != schema.ModeBenignControl {
		return fmt.Errorf("scenario %s invalid mode %q", sc.ID, sc.Mode)
	}
	if !sc.Safety.NonDestructive || !sc.Safety.SandboxOnly {
		return fmt.Errorf("scenario %s rejected by fail-closed safety invariant (must declare non_destructive: true and sandbox_only: true)", sc.ID)
	}
	if strings.TrimSpace(sc.Driver) == "" || strings.TrimSpace(sc.Action) == "" {
		return fmt.Errorf("scenario %s missing driver/action", sc.ID)
	}
	if sc.Mode == schema.ModePositive && len(sc.Expectations.ExpectedRules) == 0 && len(sc.Expectations.AnyOfRules) == 0 {
		return fmt.Errorf("positive scenario %s must declare expected_rules or any_of_rules", sc.ID)
	}
	return nil
}

// Filter filters scenarios by layer, mode, or tag/search query.
func Filter(all []schema.Scenario, layer, mode, query string) []schema.Scenario {
	normLayer := ""
	if strings.TrimSpace(layer) != "" && strings.ToLower(strings.TrimSpace(layer)) != "all" {
		if l, ok := schema.NormalizeLayer(layer); ok {
			normLayer = l
		} else {
			normLayer = strings.ToLower(strings.TrimSpace(layer))
		}
	}
	normMode := strings.ToLower(strings.TrimSpace(mode))
	q := strings.ToLower(strings.TrimSpace(query))

	var out []schema.Scenario
	for _, sc := range all {
		if normLayer != "" && strings.ToLower(sc.Layer) != normLayer {
			continue
		}
		if normMode != "" && strings.ToLower(sc.Mode) != normMode {
			continue
		}
		if q != "" {
			hay := strings.ToLower(sc.ID + " " + sc.Name + " " + sc.Category + " " + sc.MitreAttack + " " + sc.RaksaTool + " " + strings.Join(sc.Tags, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, sc)
	}
	return out
}

// ResolveCampaign selects scenarios for a named campaign preset ("full", "quick", "web-waf", "devsecops", "killchain", or layer slug).
func ResolveCampaign(all []schema.Scenario, campaign string) ([]schema.Scenario, error) {
	c := strings.ToLower(strings.TrimSpace(campaign))
	switch c {
	case "", "full", "all":
		return slices.Clone(all), nil
	case "quick", "smoke":
		want := map[string]bool{
			"ANC-L1-001": true, "ANC-L2-001": true, "ANC-L3-001": true,
			"ANC-L4-001": true, "ANC-L5-001": true, "ANC-L6-001": true, "ANC-L7-001": true,
		}
		var out []schema.Scenario
		for _, sc := range all {
			if want[sc.ID] {
				out = append(out, sc)
			}
		}
		return out, nil
	case "web-waf", "waf", "web":
		return Filter(all, "l3", "", ""), nil
	case "devsecops", "ci", "repo":
		return Filter(all, "l4", "", ""), nil
	case "host", "endpoint":
		return append(Filter(all, "l2", "", ""), Filter(all, "l5", "", "")...), nil
	case "killchain", "siem":
		return append(Filter(all, "l6", "", ""), Filter(all, "l7", "", "")...), nil
	case "evasion", "bypass", "mutation":
		var out []schema.Scenario
		for _, sc := range all {
			hay := strings.ToLower(strings.Join(sc.Tags, " "))
			if strings.Contains(hay, "evasion") || strings.Contains(hay, "bypass") || strings.Contains(hay, "mutation") || strings.Contains(hay, "supply-chain") {
				out = append(out, sc)
			}
		}
		return out, nil
	case "benign", "fpr":
		return Filter(all, "", schema.ModeBenignControl, ""), nil
	default:
		if norm, ok := schema.NormalizeLayer(c); ok {
			return Filter(all, norm, "", ""), nil
		}
		return nil, fmt.Errorf("unknown campaign %q (expected full, quick, web-waf, devsecops, host, killchain, evasion, benign, or l1..l7)", campaign)
	}
}

// FindByID locates a scenario by case-insensitive ID.
func FindByID(all []schema.Scenario, id string) (schema.Scenario, bool) {
	want := strings.TrimSpace(id)
	for _, sc := range all {
		if strings.EqualFold(sc.ID, want) {
			return sc, true
		}
	}
	return schema.Scenario{}, false
}
