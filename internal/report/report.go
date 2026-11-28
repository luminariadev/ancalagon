// Package report renders Ancalagon BAS Scorecards, Gap Reports, and Doctor matrices
// in terminal table, JSON, Markdown, and offline self-contained HTML formats.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"os"
	"strings"

	"github.com/luminariadev/ancalagon/internal/schema"
)

// Format identifies supported report output encodings.
type Format string

const (
	FormatTable    Format = "table"
	FormatJSON     Format = "json"
	FormatMarkdown Format = "markdown"
	FormatHTML     Format = "html"
	FormatSARIF    Format = "sarif"
)

// ParseFormat normalizes user-supplied format flags.
func ParseFormat(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "table", "txt", "text":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	case "md", "markdown":
		return FormatMarkdown, nil
	case "html", "htm":
		return FormatHTML, nil
	case "sarif":
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected: table, json, markdown, html, sarif)", raw)
	}
}

// EffectiveNoColor returns true if caller or NO_COLOR disables ANSI escape sequences.
func EffectiveNoColor(noColor bool) bool {
	if noColor {
		return true
	}
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return true
	}
	return false
}

// Render formats a complete BAS Scorecard into the requested output representation.
func Render(card schema.Scorecard, format Format, noColor bool) ([]byte, error) {
	switch format {
	case FormatTable:
		return []byte(renderTable(card, EffectiveNoColor(noColor))), nil
	case FormatJSON:
		raw, err := json.MarshalIndent(card, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal scorecard json: %w", err)
		}
		return append(raw, '\n'), nil
	case FormatMarkdown:
		return []byte(renderMarkdown(card)), nil
	case FormatHTML:
		return renderHTML(card)
	case FormatSARIF:
		return renderSARIF(card)
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

// RenderGaps formats focused GapItems from card (for `ancalagon gaps`).
func RenderGaps(card schema.Scorecard, format Format, noColor bool) ([]byte, error) {
	switch format {
	case FormatJSON:
		payload := struct {
			Campaign    string           `json:"campaign"`
			GeneratedAt string           `json:"generated_at"`
			Grade       string           `json:"grade"`
			GapCount    int              `json:"gap_count"`
			Gaps        []schema.GapItem `json:"gaps"`
		}{
			Campaign:    card.Campaign,
			GeneratedAt: card.GeneratedAt,
			Grade:       card.Grade,
			GapCount:    card.GapCount,
			Gaps:        card.Gaps,
		}
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal gaps json: %w", err)
		}
		return append(raw, '\n'), nil
	case FormatMarkdown:
		var b strings.Builder
		fmt.Fprintf(&b, "# Ancalagon Gap Report (%s)\n\n", card.Campaign)
		fmt.Fprintf(&b, "- **Generated At:** `%s`\n", card.GeneratedAt)
		fmt.Fprintf(&b, "- **Scorecard Grade:** `%s` (Detection %.1f%%, FPR %.1f%%)\n", card.Grade, card.DetectionRatePct, card.FalsePositiveRatePct)
		fmt.Fprintf(&b, "- **Open Gaps:** `%d`\n\n", len(card.Gaps))
		writeMarkdownGaps(&b, card.Gaps)
		return []byte(b.String()), nil
	case FormatHTML:
		return renderHTML(card)
	case FormatTable:
		return []byte(renderGapTable(card, EffectiveNoColor(noColor))), nil
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

// RenderDoctor formats L1-L7 Raksa readiness diagnostics.
func RenderDoctor(statuses []schema.DoctorToolStatus, format Format, noColor bool) ([]byte, error) {
	switch format {
	case FormatJSON:
		raw, err := json.MarshalIndent(statuses, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal doctor json: %w", err)
		}
		return append(raw, '\n'), nil
	case FormatMarkdown:
		var b strings.Builder
		b.WriteString("# Ancalagon Doctor (Raksa L1-L7 Readiness)\n\n")
		b.WriteString("| Layer | Binary | Repository | Status | Version | Path |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, s := range statuses {
			ver := fallbackDash(s.Version)
			p := fallbackDash(s.Path)
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` |\n",
				strings.ToUpper(s.Layer), s.Binary, s.Repository, strings.ToUpper(s.Status), ver, p)
		}
		return []byte(b.String()), nil
	case FormatTable:
		return []byte(renderDoctorTable(statuses, EffectiveNoColor(noColor))), nil
	case FormatHTML:
		var b strings.Builder
		b.WriteString("<pre>" + template.HTMLEscapeString(renderDoctorTable(statuses, true)) + "</pre>\n")
		return []byte(b.String()), nil
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

type palette struct {
	reset string
	bold  string
	dim   string
	cyan  string
	blue  string
	green string
	amber string
	red   string
}

func makePalette(noColor bool) palette {
	if noColor {
		return palette{}
	}
	return palette{
		reset: "\x1b[0m",
		bold:  "\x1b[1m",
		dim:   "\x1b[38;2;138;152;178m",
		cyan:  "\x1b[38;2;56;189;248m",
		blue:  "\x1b[38;2;96;165;250m",
		green: "\x1b[38;2;52;211;153m",
		amber: "\x1b[38;2;251;191;36m",
		red:   "\x1b[38;2;248;113;113m",
	}
}

func renderTable(card schema.Scorecard, noColor bool) string {
	p := makePalette(noColor)
	var b strings.Builder

	gradeColor := p.green
	switch card.Grade {
	case "C", "D":
		gradeColor = p.amber
	case "F":
		gradeColor = p.red
	}

	b.WriteString(p.dim + "╭─ " + p.cyan + p.bold + "Ancalagon BAS Closed-Loop Scorecard v" + fallbackVal(card.Version, schema.Version) + p.reset + p.dim + " ────────────────────────────────────────╮" + p.reset + "\n")
	fmt.Fprintf(&b, "%s│%s  Campaign   : %s%-18s%s Grade    : %s%s%s%s (%d/%d passed)\n",
		p.dim, p.reset, p.bold, card.Campaign, p.reset, gradeColor+p.bold, card.Grade, p.reset, p.dim, card.PassedCount, card.TotalScenarios)
	fmt.Fprintf(&b, "%s│%s  Detection  : %s%6.1f%%%s (%d/%d pos)  FalsePos : %s%5.1f%%%s (%d/%d benign clean)\n",
		p.dim, p.reset, p.green, card.DetectionRatePct, p.reset, card.PositiveDetected, card.PositiveTotal,
		colorForFPR(card.FalsePositiveRatePct, p), card.FalsePositiveRatePct, p.reset, card.BenignClean, card.BenignTotal)
	fmt.Fprintf(&b, "%s│%s  AvgLatency : %s%4d ms%s              Gaps     : %s%d%s   MissingTools: %d   Errors: %d\n",
		p.dim, p.reset, p.blue, card.AvgLatencyMs, p.reset, colorForGaps(card.GapCount, p), card.GapCount, p.reset, card.ToolMissingCount, card.ToolErrorCount)
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n\n")

	b.WriteString(p.dim + "╭─ " + p.blue + p.bold + "L1-L7 Defense Layer Matrix" + p.reset + p.dim + " ──────────────────────────────────────────────────────╮" + p.reset + "\n")
	fmt.Fprintf(&b, "  %-5s %-18s %-7s %-8s %-8s %-9s %-8s\n",
		"LAYER", "RAKSA TOOL", "PASSED", "TPR", "FPR", "LATENCY", "MISSING")
	for _, ls := range card.LayerStats {
		tprColor := p.green
		if ls.DetectionRatePct < 90 {
			tprColor = p.amber
		}
		if ls.DetectionRatePct < 60 && ls.PositiveTotal > 0 {
			tprColor = p.red
		}
		fmt.Fprintf(&b, "  %-5s %-18s %2d/%-4d %s%6.1f%%%s %s%6.1f%%%s %6dms  %d\n",
			strings.ToUpper(ls.Layer), ls.RaksaTool, ls.Passed, ls.Total,
			tprColor, ls.DetectionRatePct, p.reset,
			colorForFPR(ls.FalsePositivePct, p), ls.FalsePositivePct, p.reset,
			ls.AvgLatencyMs, ls.MissingToolCount)
	}
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n\n")

	b.WriteString(p.dim + "╭─ " + p.cyan + p.bold + "Scenario Outcomes" + p.reset + p.dim + " ───────────────────────────────────────────────────────────────╮" + p.reset + "\n")
	fmt.Fprintf(&b, "  %-14s %-5s %-16s %-15s %-8s %s\n",
		"SCENARIO", "LAYER", "MITRE", "STATUS", "LATENCY", "SUMMARY")
	for _, r := range card.Results {
		stColor := statusColor(r.Status, p)
		fmt.Fprintf(&b, "  %-14s %-5s %-16s %s%-15s%s %6dms  %s\n",
			r.ScenarioID, strings.ToUpper(r.Layer), truncateStr(r.MitreAttack, 16),
			stColor, "["+r.Status+"]", p.reset, r.LatencyMs, truncateStr(r.Summary, 46))
	}
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")

	if len(card.Gaps) > 0 {
		b.WriteString("\n")
		b.WriteString(renderGapTable(card, noColor))
	} else {
		b.WriteString("\n  " + p.green + "[OK] Zero detection gaps or false positives reported across all scenarios." + p.reset + "\n")
	}

	return b.String()
}

func renderGapTable(card schema.Scorecard, noColor bool) string {
	p := makePalette(noColor)
	var b strings.Builder

	b.WriteString(p.dim + "╭─ " + p.red + p.bold + fmt.Sprintf("Raksa Gap Report (%d open)", len(card.Gaps)) + p.reset + p.dim + " ──────────────────────────────────────────────────────╮" + p.reset + "\n")
	if len(card.Gaps) == 0 {
		b.WriteString("  " + p.green + "No gaps detected. Raksa suite satisfied every scenario oracle." + p.reset + "\n")
		b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")
		return b.String()
	}
	for i, g := range card.Gaps {
		fmt.Fprintf(&b, "  %d. %s%s%s [%s] -> %s (%s)\n",
			i+1, p.amber+p.bold, g.ScenarioID, p.reset, g.IssueKind, g.TargetRaksaRepo, g.MitreAttack)
		if len(g.MissingRules) > 0 {
			fmt.Fprintf(&b, "     Missing Rules    : %s\n", strings.Join(g.MissingRules, ", "))
		}
		if len(g.UnexpectedRules) > 0 {
			fmt.Fprintf(&b, "     Unexpected Rules : %s\n", strings.Join(g.UnexpectedRules, ", "))
		}
		fmt.Fprintf(&b, "     Recommended Fix  : %s\n", g.RecommendedFix)
	}
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")
	return b.String()
}

func renderDoctorTable(statuses []schema.DoctorToolStatus, noColor bool) string {
	p := makePalette(noColor)
	var b strings.Builder

	readyCount := 0
	for _, s := range statuses {
		if s.Status == "ready" {
			readyCount++
		}
	}

	b.WriteString(p.dim + "╭─ " + p.cyan + p.bold + fmt.Sprintf("Ancalagon Doctor (Raksa Readiness: %d/%d ready)", readyCount, len(statuses)) + p.reset + p.dim + " ──────────────────────────────╮" + p.reset + "\n")
	for _, s := range statuses {
		badge := p.red + "[missing]" + p.reset
		if s.Status == "ready" {
			badge = p.green + "[ready  ]" + p.reset
		} else if s.Status == "error" {
			badge = p.amber + "[error  ]" + p.reset
		}
		detail := s.Hint
		if s.Status == "ready" {
			detail = fmt.Sprintf("ver=%s sha256=%s path=%s", fallbackDash(s.Version), truncateStr(s.SHA256, 12), s.Path)
		}
		fmt.Fprintf(&b, "  %-3s %-16s %s  %s\n",
			strings.ToUpper(s.Layer), s.Binary, badge, detail)
	}
	b.WriteString(p.dim + "╰───────────────────────────────────────────────────────────────────────────────────╯" + p.reset + "\n")
	return b.String()
}

func renderMarkdown(card schema.Scorecard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Ancalagon Closed-Loop BAS Scorecard (%s)\n\n", card.Campaign)
	fmt.Fprintf(&b, "- **Version:** `%s` (schema `%s`)\n", fallbackVal(card.Version, schema.Version), fallbackVal(card.SchemaVersion, schema.SchemaVersion))
	fmt.Fprintf(&b, "- **Generated At:** `%s`\n", card.GeneratedAt)
	fmt.Fprintf(&b, "- **Overall Grade:** `%s` (**%d / %d** scenarios passed)\n", card.Grade, card.PassedCount, card.TotalScenarios)
	fmt.Fprintf(&b, "- **True Positive Detection Rate:** `%.1f%%` (`%d/%d`)\n", card.DetectionRatePct, card.PositiveDetected, card.PositiveTotal)
	fmt.Fprintf(&b, "- **False Positive Rate:** `%.1f%%` (`%d/%d` benign controls clean)\n", card.FalsePositiveRatePct, card.BenignClean, card.BenignTotal)
	fmt.Fprintf(&b, "- **Average Latency:** `%d ms`\n", card.AvgLatencyMs)
	fmt.Fprintf(&b, "- **Open Gaps / Tool Missing / Tool Error:** `%d` / `%d` / `%d`\n\n", card.GapCount, card.ToolMissingCount, card.ToolErrorCount)

	b.WriteString("## L1-L7 Defense Layer Matrix\n\n")
	b.WriteString("| Layer | Raksa Tool | Passed | Detection Rate | False Positive Rate | Avg Latency | Missing Tools |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|\n")
	for _, ls := range card.LayerStats {
		fmt.Fprintf(&b, "| %s | `%s` | %d/%d | %.1f%% | %.1f%% | %d ms | %d |\n",
			strings.ToUpper(ls.Layer), ls.RaksaTool, ls.Passed, ls.Total, ls.DetectionRatePct, ls.FalsePositivePct, ls.AvgLatencyMs, ls.MissingToolCount)
	}

	b.WriteString("\n## Scenario Outcomes\n\n")
	b.WriteString("| ID | Layer | Mode | MITRE ATT&CK | Status | Triggered Rules | Latency | Summary |\n")
	b.WriteString("|---|---|---|---|---|---|---:|---|\n")
	for _, r := range card.Results {
		rules := "-"
		if len(r.TriggeredRules) > 0 {
			rules = "`" + strings.Join(r.TriggeredRules, "`, `") + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | `%s` | **%s** | %s | %d ms | %s |\n",
			r.ScenarioID, strings.ToUpper(r.Layer), r.Mode, r.MitreAttack, r.Status, rules, r.LatencyMs, escapeMarkdownCell(r.Summary))
	}

	b.WriteString("\n## Raksa Gap Report\n\n")
	writeMarkdownGaps(&b, card.Gaps)
	return b.String()
}

func writeMarkdownGaps(b *strings.Builder, gaps []schema.GapItem) {
	if len(gaps) == 0 {
		b.WriteString("No gaps reported. All executed Raksa layers passed scenario expectations.\n")
		return
	}
	b.WriteString("| Scenario | Layer | Target Raksa Repo | Issue Kind | Missing / Unexpected Rules | Recommended Fix |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, g := range gaps {
		var notes []string
		if len(g.MissingRules) > 0 {
			notes = append(notes, "missing: "+strings.Join(g.MissingRules, ", "))
		}
		if len(g.UnexpectedRules) > 0 {
			notes = append(notes, "unexpected: "+strings.Join(g.UnexpectedRules, ", "))
		}
		if len(notes) == 0 {
			notes = append(notes, "-")
		}
		fmt.Fprintf(b, "| `%s` | %s | `%s` | `%s` | %s | %s |\n",
			g.ScenarioID, strings.ToUpper(g.Layer), g.TargetRaksaRepo, g.IssueKind,
			escapeMarkdownCell(strings.Join(notes, "; ")), escapeMarkdownCell(g.RecommendedFix))
	}
}

type htmlLayerRow struct {
	LayerLabel string
	RaksaTool  string
	Passed     int
	Total      int
	TPR        string
	FPR        string
	BarWidth   int
	AvgLatency int64
	Missing    int
}

type htmlResultRow struct {
	ScenarioID  string
	Name        string
	LayerLabel  string
	RaksaTool   string
	Mode        string
	MitreAttack string
	MitreD3FEND string
	Status      string
	StatusClass string
	RulesText   string
	LatencyMs   int64
	Summary     string
}

type htmlScorecardData struct {
	Card         schema.Scorecard
	GradeClass   string
	GaugeStroke  string
	GaugeOffset  string
	TPRFormatted string
	FPRFormatted string
	Layers       []htmlLayerRow
	Results      []htmlResultRow
	HasGaps      bool
}

var htmlScorecardTmpl = template.Must(template.New("scorecard").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ancalagon BAS Scorecard - {{.Card.Campaign}}</title>
<style>
  :root {
    --bg: #070b14;
    --bg-accent: #0f172a;
    --glass: rgba(15, 23, 42, 0.72);
    --border: rgba(148, 163, 184, 0.18);
    --text: #e2e8f0;
    --muted: #94a3b8;
    --cyan: #38bdf8;
    --blue: #60a5fa;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 20px 56px;
    font-family: var(--sans);
    color: var(--text);
    background:
      radial-gradient(circle at 12% 8%, rgba(56, 189, 248, 0.14), transparent 36%),
      radial-gradient(circle at 88% 12%, rgba(96, 165, 250, 0.12), transparent 38%),
      var(--bg);
    line-height: 1.5;
  }
  .wrap { max-width: 1180px; margin: 0 auto; display: grid; gap: 20px; }
  .card {
    background: var(--glass);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 22px 24px;
    backdrop-filter: blur(18px);
    box-shadow: 0 18px 48px rgba(2, 6, 23, 0.45);
  }
  .hero { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 24px; }
  .eyebrow {
    display: inline-block;
    font-family: var(--mono);
    font-size: 12px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--cyan);
    margin-bottom: 6px;
  }
  h1 { margin: 0 0 6px; font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }
  h2 { margin: 0 0 14px; font-size: 16px; font-weight: 600; color: #f8fafc; }
  .meta { color: var(--muted); font-size: 13px; font-family: var(--mono); }
  .gauge-wrap { display: flex; align-items: center; gap: 18px; }
  .grade-pill {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 64px;
    height: 64px;
    border-radius: 16px;
    font-size: 30px;
    font-weight: 800;
    border: 1px solid var(--border);
  }
  .grade-pass { color: var(--green); background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.35); }
  .grade-warn { color: var(--amber); background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.35); }
  .grade-fail { color: var(--red); background: rgba(248, 113, 113, 0.12); border-color: rgba(248, 113, 113, 0.35); }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 14px; }
  .kpi {
    background: rgba(15, 23, 42, 0.55);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 14px 16px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-val { font-size: 24px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left;
    color: var(--muted);
    font-weight: 600;
    font-size: 11px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 10px 10px;
    border-bottom: 1px solid var(--border);
  }
  td { padding: 10px 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.08); vertical-align: top; }
  code { font-family: var(--mono); font-size: 12px; color: #cbd5e1; }
  .bar-track {
    width: 110px;
    height: 7px;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.16);
    overflow: hidden;
    display: inline-block;
    vertical-align: middle;
    margin-right: 8px;
  }
  .bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--cyan), var(--green)); }
  .badge {
    display: inline-block;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .st-pass { color: var(--green); background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.35); }
  .st-warn { color: var(--amber); background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.35); }
  .st-fail { color: var(--red); background: rgba(248, 113, 113, 0.12); border-color: rgba(248, 113, 113, 0.35); }
  .clean-banner {
    padding: 14px 16px;
    border-radius: 12px;
    background: rgba(52, 211, 153, 0.10);
    border: 1px solid rgba(52, 211, 153, 0.30);
    color: var(--green);
    font-size: 14px;
  }
</style>
</head>
<body>
<div class="wrap">
  <section class="card hero">
    <div>
      <div class="eyebrow">Ancalagon Authorized BAS &amp; Closed-Loop Purple Team Suite</div>
      <h1>Campaign Scorecard: {{.Card.Campaign}}</h1>
      <div class="meta">Version {{.Card.Version}} | Schema {{.Card.SchemaVersion}} | Generated {{.Card.GeneratedAt}}</div>
    </div>
    <div class="gauge-wrap">
      <svg width="96" height="96" viewBox="0 0 100 100" aria-label="Detection rate gauge">
        <circle cx="50" cy="50" r="40" fill="none" stroke="rgba(148,163,184,0.18)" stroke-width="10"/>
        <circle cx="50" cy="50" r="40" fill="none" stroke="{{.GaugeStroke}}" stroke-width="10"
          stroke-linecap="round" stroke-dasharray="251.2" stroke-dashoffset="{{.GaugeOffset}}"
          transform="rotate(-90 50 50)"/>
        <text x="50" y="54" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="700" font-family="ui-monospace, monospace">{{.TPRFormatted}}%</text>
      </svg>
      <div class="grade-pill {{.GradeClass}}">{{.Card.Grade}}</div>
    </div>
  </section>

  <section class="kpis">
    <div class="kpi">
      <div class="kpi-label">Scenarios Passed</div>
      <div class="kpi-val">{{.Card.PassedCount}} / {{.Card.TotalScenarios}}</div>
      <div class="kpi-sub">All positive + benign controls</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">True Positive Rate</div>
      <div class="kpi-val">{{.TPRFormatted}}%</div>
      <div class="kpi-sub">{{.Card.PositiveDetected}} of {{.Card.PositiveTotal}} attacks caught</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">False Positive Rate</div>
      <div class="kpi-val">{{.FPRFormatted}}%</div>
      <div class="kpi-sub">{{.Card.BenignClean}} of {{.Card.BenignTotal}} benign clean</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Mean Detection Latency</div>
      <div class="kpi-val">{{.Card.AvgLatencyMs}} ms</div>
      <div class="kpi-sub">Open gaps: {{.Card.GapCount}} | Missing: {{.Card.ToolMissingCount}}</div>
    </div>
  </section>

  <section class="card">
    <h2>L1-L7 Raksa Layer Coverage</h2>
    <table>
      <thead>
        <tr>
          <th>Layer</th><th>Raksa Binary</th><th>Passed</th><th>Detection Rate</th><th>FPR</th><th>Avg Latency</th><th>Missing</th>
        </tr>
      </thead>
      <tbody>
        {{range .Layers}}
        <tr>
          <td><code>{{.LayerLabel}}</code></td>
          <td><code>{{.RaksaTool}}</code></td>
          <td>{{.Passed}} / {{.Total}}</td>
          <td><span class="bar-track"><span class="bar-fill" style="width: {{.BarWidth}}%"></span></span><code>{{.TPR}}%</code></td>
          <td><code>{{.FPR}}%</code></td>
          <td><code>{{.AvgLatency}} ms</code></td>
          <td>{{.Missing}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>

  <section class="card">
    <h2>Closed-Loop Raksa Gap Report</h2>
    {{if .HasGaps}}
    <table>
      <thead>
        <tr><th>Scenario</th><th>Layer</th><th>Target Repo</th><th>Issue</th><th>Recommended Fix</th></tr>
      </thead>
      <tbody>
        {{range .Card.Gaps}}
        <tr>
          <td><code>{{.ScenarioID}}</code></td>
          <td><code>{{.Layer}}</code></td>
          <td><code>{{.TargetRaksaRepo}}</code></td>
          <td><span class="badge st-fail">{{.IssueKind}}</span></td>
          <td>{{.RecommendedFix}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}
    <div class="clean-banner">Zero blind spots, zero false positives, and zero missing binaries across all verified Raksa layers.</div>
    {{end}}
  </section>

  <section class="card">
    <h2>Scenario Execution Matrix ({{.Card.TotalScenarios}} Scenarios)</h2>
    <table>
      <thead>
        <tr><th>Scenario</th><th>Layer</th><th>MITRE</th><th>Mode</th><th>Status</th><th>Triggered Rules</th><th>Latency</th><th>Summary</th></tr>
      </thead>
      <tbody>
        {{range .Results}}
        <tr>
          <td><code>{{.ScenarioID}}</code><br><span class="meta">{{.Name}}</span></td>
          <td><code>{{.LayerLabel}}</code></td>
          <td><code>{{.MitreAttack}}</code></td>
          <td><code>{{.Mode}}</code></td>
          <td><span class="badge {{.StatusClass}}">{{.Status}}</span></td>
          <td><code>{{.RulesText}}</code></td>
          <td><code>{{.LatencyMs}} ms</code></td>
          <td>{{.Summary}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>
</div>
</body>
</html>
`))

func renderHTML(card schema.Scorecard) ([]byte, error) {
	gradeClass := "grade-pass"
	switch card.Grade {
	case "C", "D":
		gradeClass = "grade-warn"
	case "F":
		gradeClass = "grade-fail"
	}

	gaugeStroke := "#34d399"
	if card.DetectionRatePct < 90 {
		gaugeStroke = "#fbbf24"
	}
	if card.DetectionRatePct < 60 {
		gaugeStroke = "#f87171"
	}

	pct := math.Max(0, math.Min(100, card.DetectionRatePct))
	circumference := 251.2
	offset := circumference * (1.0 - pct/100.0)

	layers := make([]htmlLayerRow, 0, len(card.LayerStats))
	for _, ls := range card.LayerStats {
		w := int(math.Round(math.Max(0, math.Min(100, ls.DetectionRatePct))))
		layers = append(layers, htmlLayerRow{
			LayerLabel: strings.ToUpper(ls.Layer),
			RaksaTool:  ls.RaksaTool,
			Passed:     ls.Passed,
			Total:      ls.Total,
			TPR:        fmt.Sprintf("%.1f", ls.DetectionRatePct),
			FPR:        fmt.Sprintf("%.1f", ls.FalsePositivePct),
			BarWidth:   w,
			AvgLatency: ls.AvgLatencyMs,
			Missing:    ls.MissingToolCount,
		})
	}

	results := make([]htmlResultRow, 0, len(card.Results))
	for _, r := range card.Results {
		rulesText := "-"
		if len(r.TriggeredRules) > 0 {
			rulesText = strings.Join(r.TriggeredRules, ", ")
		}
		results = append(results, htmlResultRow{
			ScenarioID:  r.ScenarioID,
			Name:        r.Name,
			LayerLabel:  strings.ToUpper(r.Layer),
			RaksaTool:   r.RaksaTool,
			Mode:        r.Mode,
			MitreAttack: r.MitreAttack,
			MitreD3FEND: r.MitreD3FEND,
			Status:      r.Status,
			StatusClass: htmlStatusClass(r.Status),
			RulesText:   rulesText,
			LatencyMs:   r.LatencyMs,
			Summary:     r.Summary,
		})
	}

	data := htmlScorecardData{
		Card:         card,
		GradeClass:   gradeClass,
		GaugeStroke:  gaugeStroke,
		GaugeOffset:  fmt.Sprintf("%.1f", offset),
		TPRFormatted: fmt.Sprintf("%.1f", card.DetectionRatePct),
		FPRFormatted: fmt.Sprintf("%.1f", card.FalsePositiveRatePct),
		Layers:       layers,
		Results:      results,
		HasGaps:      len(card.Gaps) > 0,
	}

	var buf bytes.Buffer
	if err := htmlScorecardTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render html scorecard: %w", err)
	}
	return buf.Bytes(), nil
}

func htmlStatusClass(status string) string {
	switch status {
	case schema.StatusPass:
		return "st-pass"
	case schema.StatusSlowDetection, schema.StatusToolMissing:
		return "st-warn"
	default:
		return "st-fail"
	}
}

func statusColor(status string, p palette) string {
	switch status {
	case schema.StatusPass:
		return p.green
	case schema.StatusSlowDetection, schema.StatusToolMissing:
		return p.amber
	default:
		return p.red
	}
}

func colorForFPR(fpr float64, p palette) string {
	if fpr == 0 {
		return p.green
	}
	if fpr <= 10 {
		return p.amber
	}
	return p.red
}

func colorForGaps(gaps int, p palette) string {
	if gaps == 0 {
		return p.green
	}
	return p.red
}

func truncateStr(s string, max int) string {
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func fallbackVal(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func fallbackDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
