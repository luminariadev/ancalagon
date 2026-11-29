// Ancalagon (optional short CLI alias: bhaya) is an authorized Breach & Attack Simulation
// and closed-loop Purple Team validation CLI built for the Raksa Security Suite (L1-L7).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/luminariadev/ancalagon/internal/mcphub"
	"github.com/luminariadev/ancalagon/internal/report"
	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/server"
	"github.com/luminariadev/ancalagon/internal/store"
	"github.com/luminariadev/ancalagon/internal/tui"
	"github.com/luminariadev/ancalagon/internal/verifier"
)

const (
	exitOK   = 0
	exitErr  = 1
	exitGaps = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return exitOK
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		printHelp(stdout)
		return exitOK
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "%s v%s (alias: %s) commit=%s built=%s schema=%s\n",
			schema.ToolName, schema.Version, schema.AliasName, schema.Commit, schema.BuildDate, schema.SchemaVersion)
		return exitOK
	case "list":
		return cmdList(rest, stdout, stderr)
	case "describe":
		return cmdDescribe(rest, stdout, stderr)
	case "run":
		return cmdRun(rest, stdout, stderr)
	case "campaign":
		return cmdCampaign(rest, "quick", stdout, stderr)
	case "verify":
		return cmdCampaign(rest, "full", stdout, stderr)
	case "scorecard":
		return cmdScorecard(rest, false, stdout, stderr)
	case "gaps":
		return cmdScorecard(rest, true, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "attack-matrix", "matrix":
		return cmdAttackMatrix(rest, stdout, stderr)
	case "ui", "web", "serve":
		return cmdUI(rest, stdout, stderr)
	case "tui":
		return cmdTUI(rest, stdin, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "history":
		return cmdHistory(rest, stdout, stderr)
	case "mcp":
		return cmdMCP(rest, stdin, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q (run `%s help` for usage)\n", args[0], schema.ToolName)
		return exitErr
	}
}

func commonValueFlags() map[string]bool {
	return map[string]bool{
		"-layer":        true,
		"--layer":       true,
		"-mode":         true,
		"--mode":        true,
		"-query":        true,
		"--query":       true,
		"-custom":       true,
		"--custom":      true,
		"-scenario":     true,
		"--scenario":    true,
		"-campaign":     true,
		"--campaign":    true,
		"-bin-dir":      true,
		"--bin-dir":     true,
		"-format":       true,
		"--format":      true,
		"-output":       true,
		"--output":      true,
		"-input":        true,
		"--input":       true,
		"-base":         true,
		"--base":        true,
		"-head":         true,
		"--head":        true,
		"-history":      true,
		"--history":     true,
		"-listen":       true,
		"--listen":      true,
		"-token":        true,
		"--token":       true,
		"-token-env":    true,
		"--token-env":   true,
		"-concurrency":  true,
		"--concurrency": true,
		"-timeout":      true,
		"--timeout":     true,
		"-max-gaps":     true,
		"--max-gaps":    true,
		"-limit":        true,
		"--limit":       true,
		"-out":          true,
		"--out":         true,
	}
}

// reorderArgs moves flags (and their values) before positional arguments so Go's flag.FlagSet parses any order cleanly.
func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			posPart = append(posPart, args[i:]...)
			break
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			flagsPart = append(flagsPart, tok)
			if !strings.Contains(tok, "=") && valueFlags[tok] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, tok)
	}
	return append(flagsPart, posPart...)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func loadScenarioPool(customPath string) ([]schema.Scenario, error) {
	base, err := scenarios.LoadAll()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(customPath) == "" {
		return base, nil
	}
	extra, err := scenarios.LoadFromFile(customPath)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(base))
	for _, sc := range base {
		seen[sc.ID] = true
	}
	for _, sc := range extra {
		if seen[sc.ID] {
			return nil, fmt.Errorf("custom scenario duplicates embedded ID %q", sc.ID)
		}
		seen[sc.ID] = true
		base = append(base, sc)
	}
	return base, nil
}

func writeOutputBytes(data []byte, outPath string, stdout io.Writer) error {
	if strings.TrimSpace(outPath) == "" {
		_, err := stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	return os.WriteFile(outPath, data, 0o600)
}

func resolveGapExitCode(card schema.Scorecard, failOnGap bool, maxGaps int) int {
	if maxGaps >= 0 && card.GapCount > maxGaps {
		return exitGaps
	}
	if failOnGap && card.GapCount > 0 {
		return exitGaps
	}
	return exitOK
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", stderr)
	layer := fs.String("layer", "", "Filter by defense layer (l1..l7 or tool name)")
	mode := fs.String("mode", "", "Filter by mode (positive | benign_control)")
	query := fs.String("query", "", "Filter by keyword across ID, name, MITRE, tags, description")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown)")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	pool, err := loadScenarioPool(*custom)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	matched := scenarios.Filter(pool, *layer, *mode, *query)
	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	switch fmtKind {
	case report.FormatJSON:
		raw, err := json.MarshalIndent(matched, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitErr
		}
		fmt.Fprintln(stdout, string(raw))
	case report.FormatMarkdown:
		fmt.Fprintf(stdout, "# Ancalagon Scenarios (%d matched)\n\n", len(matched))
		fmt.Fprintln(stdout, "| ID | Layer | Tool | Mode | MITRE | Name |")
		fmt.Fprintln(stdout, "|---|---|---|---|---|---|")
		for _, sc := range matched {
			fmt.Fprintf(stdout, "| `%s` | %s | `%s` | `%s` | `%s` | %s |\n",
				sc.ID, strings.ToUpper(sc.Layer), sc.RaksaTool, sc.Mode, sc.MitreAttack, sc.Name)
		}
	default:
		nc := report.EffectiveNoColor(*noColor)
		dim, reset, cyan, green, amber := "", "", "", "", ""
		if !nc {
			dim = "\x1b[38;2;138;152;178m"
			reset = "\x1b[0m"
			cyan = "\x1b[38;2;56;189;248m"
			green = "\x1b[38;2;52;211;153m"
			amber = "\x1b[38;2;251;191;36m"
		}
		fmt.Fprintf(stdout, "%s╭─ %sAncalagon Scenario Catalog (%d scenarios)%s ─────────────────────────────────────────╮%s\n",
			dim, cyan, len(matched), dim, reset)
		fmt.Fprintf(stdout, "  %-14s %-5s %-16s %-15s %-16s %s\n", "ID", "LAYER", "RAKSA TOOL", "MODE", "MITRE", "NAME")
		for _, sc := range matched {
			modeCol := amber
			if sc.Mode == schema.ModeBenignControl {
				modeCol = green
			}
			fmt.Fprintf(stdout, "  %-14s %-5s %-16s %s%-15s%s %-16s %s\n",
				sc.ID, strings.ToUpper(sc.Layer), sc.RaksaTool, modeCol, sc.Mode, reset, sc.MitreAttack, sc.Name)
		}
		fmt.Fprintf(stdout, "%s╰───────────────────────────────────────────────────────────────────────────────────╯%s\n", dim, reset)
	}
	return exitOK
}

func cmdDescribe(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("describe", stderr)
	scenarioFlag := fs.String("scenario", "", "Scenario ID to inspect")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown)")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}
	id := strings.TrimSpace(*scenarioFlag)
	if id == "" && fs.NArg() > 0 {
		id = strings.TrimSpace(fs.Arg(0))
	}
	if id == "" {
		fmt.Fprintln(stderr, "error: scenario ID is required (usage: ancalagon describe <scenario-id>)")
		return exitErr
	}

	pool, err := loadScenarioPool(*custom)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	sc, ok := scenarios.FindByID(pool, id)
	if !ok {
		fmt.Fprintf(stderr, "error: scenario %q not found\n", id)
		return exitErr
	}

	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	switch fmtKind {
	case report.FormatJSON:
		raw, _ := json.MarshalIndent(sc, "", "  ")
		fmt.Fprintln(stdout, string(raw))
	default:
		fmt.Fprintf(stdout, "ID             : %s\n", sc.ID)
		fmt.Fprintf(stdout, "Name           : %s\n", sc.Name)
		fmt.Fprintf(stdout, "Layer / Tool   : %s / %s\n", strings.ToUpper(sc.Layer), sc.RaksaTool)
		fmt.Fprintf(stdout, "Mode / Cat     : %s / %s\n", sc.Mode, sc.Category)
		fmt.Fprintf(stdout, "MITRE ATT&CK   : %s | D3FEND: %s\n", sc.MitreAttack, sc.MitreD3FEND)
		fmt.Fprintf(stdout, "Driver / Action: %s / %s\n", sc.Driver, sc.Action)
		fmt.Fprintf(stdout, "Safety         : non_destructive=%t sandbox_only=%t loopback_only=%t\n",
			sc.Safety.NonDestructive, sc.Safety.SandboxOnly, sc.Safety.LoopbackOnly)
		fmt.Fprintf(stdout, "Rationale      : %s\n", sc.Safety.Rationale)
		fmt.Fprintf(stdout, "Description    : %s\n", sc.Description)
		if sc.RiskNote != "" {
			fmt.Fprintf(stdout, "Risk Note      : %s\n", sc.RiskNote)
		}
		fmt.Fprintf(stdout, "Expectations   : expect_clean=%t expected=%v any_of=%v forbidden=%v max_latency_ms=%d\n",
			sc.Expectations.ExpectClean, sc.Expectations.ExpectedRules, sc.Expectations.AnyOfRules,
			sc.Expectations.ForbiddenRules, sc.Expectations.MaxLatencyMs)
	}
	return exitOK
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("run", stderr)
	scenarioFlag := fs.String("scenario", "", "Scenario ID to execute")
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown | html)")
	outPath := fs.String("output", "", "Optional output file path")
	failOnGap := fs.Bool("fail-on-gap", false, "Exit with code 2 when any gap or blind spot occurs")
	maxGaps := fs.Int("max-gaps", -1, "Fail with exit code 2 if gap_count exceeds this threshold (-1 disabled)")
	timeout := fs.Duration("timeout", 20*time.Second, "Per-scenario verification timeout")
	historyPath := fs.String("history", "", "Custom history store path (default ~/.ancalagon/sim-runs.ndjson)")
	noHistory := fs.Bool("no-history", false, "Do not append run entry to hash-chained history store")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}
	id := strings.TrimSpace(*scenarioFlag)
	if id == "" && fs.NArg() > 0 {
		id = strings.TrimSpace(fs.Arg(0))
	}
	if id == "" {
		fmt.Fprintln(stderr, "error: scenario ID is required (usage: ancalagon run <scenario-id>)")
		return exitErr
	}

	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	pool, err := loadScenarioPool(*custom)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	sc, ok := scenarios.FindByID(pool, id)
	if !ok {
		fmt.Fprintf(stderr, "error: scenario %q not found\n", id)
		return exitErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	card, err := verifier.RunCampaign(ctx, verifier.Options{
		Campaign:    "scenario:" + sc.ID,
		Scenarios:   []schema.Scenario{sc},
		BinDir:      *binDir,
		Concurrency: 1,
		Timeout:     *timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	if !*noHistory {
		if _, herr := store.Open(*historyPath).Append(card); herr != nil {
			fmt.Fprintf(stderr, "warning: failed to persist history: %v\n", herr)
		}
	}

	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	rendered, err := report.Render(card, fmtKind, effectiveNoColor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	return resolveGapExitCode(card, *failOnGap, *maxGaps)
}

func cmdCampaign(args []string, defaultCampaign string, stdout, stderr io.Writer) int {
	fs := newFlagSet(defaultCampaign, stderr)
	campaignFlag := fs.String("campaign", defaultCampaign, "Campaign preset (full, quick, web-waf, devsecops, host, killchain, benign, or l1..l7)")
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	concurrency := fs.Int("concurrency", 4, "Concurrent sandbox verification workers")
	timeout := fs.Duration("timeout", 20*time.Second, "Per-scenario verification timeout")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown | html)")
	outPath := fs.String("output", "", "Optional output file path")
	failOnGap := fs.Bool("fail-on-gap", false, "Exit with code 2 when any gap or blind spot occurs")
	maxGaps := fs.Int("max-gaps", -1, "Fail with exit code 2 if gap_count exceeds this threshold (-1 disabled)")
	historyPath := fs.String("history", "", "Custom history store path (default ~/.ancalagon/sim-runs.ndjson)")
	noHistory := fs.Bool("no-history", false, "Do not append run entry to hash-chained history store")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}
	campaign := strings.TrimSpace(*campaignFlag)
	if fs.NArg() > 0 {
		campaign = strings.TrimSpace(fs.Arg(0))
	}

	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	pool, err := loadScenarioPool(*custom)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	selected, err := scenarios.ResolveCampaign(pool, campaign)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	card, err := verifier.RunCampaign(ctx, verifier.Options{
		Campaign:    campaign,
		Scenarios:   selected,
		BinDir:      *binDir,
		Concurrency: *concurrency,
		Timeout:     *timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	if !*noHistory {
		if _, herr := store.Open(*historyPath).Append(card); herr != nil {
			fmt.Fprintf(stderr, "warning: failed to persist history: %v\n", herr)
		}
	}

	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	rendered, err := report.Render(card, fmtKind, effectiveNoColor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	return resolveGapExitCode(card, *failOnGap, *maxGaps)
}

func cmdScorecard(args []string, gapsOnly bool, stdout, stderr io.Writer) int {
	name := "scorecard"
	if gapsOnly {
		name = "gaps"
	}
	fs := newFlagSet(name, stderr)
	inputPath := fs.String("input", "", "Existing JSON Scorecard file to render without re-running scenarios")
	campaign := fs.String("campaign", "quick", "Campaign to run if --input is omitted")
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	concurrency := fs.Int("concurrency", 4, "Concurrent workers when running live")
	timeout := fs.Duration("timeout", 20*time.Second, "Per-scenario timeout when running live")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown | html)")
	outPath := fs.String("output", "", "Optional output file path")
	failOnGap := fs.Bool("fail-on-gap", false, "Exit with code 2 when any gap or blind spot occurs")
	maxGaps := fs.Int("max-gaps", -1, "Fail with exit code 2 if gap_count exceeds this threshold (-1 disabled)")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	var card schema.Scorecard
	if strings.TrimSpace(*inputPath) != "" {
		raw, rerr := os.ReadFile(*inputPath)
		if rerr != nil {
			fmt.Fprintf(stderr, "error: read %s: %v\n", *inputPath, rerr)
			return exitErr
		}
		if uerr := json.Unmarshal(raw, &card); uerr != nil {
			fmt.Fprintf(stderr, "error: parse scorecard json %s: %v\n", *inputPath, uerr)
			return exitErr
		}
	} else {
		pool, lerr := loadScenarioPool(*custom)
		if lerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", lerr)
			return exitErr
		}
		selected, cerr := scenarios.ResolveCampaign(pool, *campaign)
		if cerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", cerr)
			return exitErr
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		card, err = verifier.RunCampaign(ctx, verifier.Options{
			Campaign:    *campaign,
			Scenarios:   selected,
			BinDir:      *binDir,
			Concurrency: *concurrency,
			Timeout:     *timeout,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitErr
		}
	}

	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	var rendered []byte
	if gapsOnly {
		rendered, err = report.RenderGaps(card, fmtKind, effectiveNoColor)
	} else {
		rendered, err = report.Render(card, fmtKind, effectiveNoColor)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	return resolveGapExitCode(card, *failOnGap, *maxGaps)
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown | html)")
	outPath := fs.String("output", "", "Optional output file path")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}
	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	statuses := verifier.Doctor(ctx, *binDir, nil, nil)

	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	rendered, err := report.RenderDoctor(statuses, fmtKind, effectiveNoColor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	return exitOK
}

func cmdHistory(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("history", stderr)
	historyPath := fs.String("history", "", "Path to sim-runs.ndjson (defaults to ~/.ancalagon/sim-runs.ndjson)")
	limit := fs.Int("limit", 15, "Maximum recent entries to show")
	verify := fs.Bool("verify", false, "Verify SHA-256 hash chain and return non-zero on tamper")
	formatStr := fs.String("format", "table", "Output format (table | json)")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	st := store.Open(*historyPath)
	count, ok, reason, err := st.VerifyChain()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	entries, err := st.List(*limit)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	if strings.EqualFold(strings.TrimSpace(*formatStr), "json") {
		payload := map[string]any{
			"entries":  count,
			"verified": ok,
			"reason":   reason,
			"runs":     entries,
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(stdout, string(raw))
	} else {
		nc := report.EffectiveNoColor(*noColor)
		green, red, dim, reset := "", "", "", ""
		if !nc {
			green = "\x1b[38;2;52;211;153m"
			red = "\x1b[38;2;248;113;113m"
			dim = "\x1b[38;2;138;152;178m"
			reset = "\x1b[0m"
		}
		badge := green + "verified=true" + reset
		if !ok {
			badge = red + "verified=false" + reset
		}
		fmt.Fprintf(stdout, "%s╭─ Ancalagon Simulation Ledger (%d entries | %s | %s) ─╮%s\n",
			dim, count, badge, reason, reset)
		if len(entries) == 0 {
			fmt.Fprintln(stdout, "  No BAS runs recorded yet. Run `ancalagon verify --campaign full` first.")
		} else {
			fmt.Fprintf(stdout, "  %-4s %-22s %-16s %-5s %-8s %-8s %-6s\n", "SEQ", "TIMESTAMP", "CAMPAIGN", "GRADE", "TPR", "FPR", "GAPS")
			for _, e := range entries {
				fmt.Fprintf(stdout, "  %-4d %-22s %-16s %-5s %6.1f%%  %6.1f%%  %d\n",
					e.Seq, e.Timestamp, e.Campaign, e.Grade, e.DetectionRate, e.FalsePosRate, e.GapCount)
			}
		}
		fmt.Fprintf(stdout, "%s╰───────────────────────────────────────────────────────────────────────────────────╯%s\n", dim, reset)
	}

	if *verify && !ok {
		fmt.Fprintf(stderr, "error: ledger verification failed: %s\n", reason)
		return exitErr
	}
	return exitOK
}

func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("mcp", stderr)
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	historyPath := fs.String("history", "", "History store path")
	concurrency := fs.Int("concurrency", 4, "Default campaign concurrency")
	timeout := fs.Duration("timeout", 20*time.Second, "Default per-scenario verification timeout")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	hub := mcphub.New(mcphub.Config{
		BinDir:      *binDir,
		CustomPath:  *custom,
		HistoryPath: *historyPath,
		Concurrency: *concurrency,
		Timeout:     *timeout,
	})
	if err := hub.Serve(ctx, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "error: mcp server stopped: %v\n", err)
		return exitErr
	}
	return exitOK
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init", stderr)
	outPath := fs.String("out", "ancalagon.custom.yaml", "Output path for starter custom scenario pack")
	force := fs.Bool("force", false, "Overwrite output file if it already exists")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}
	target := strings.TrimSpace(*outPath)
	if fs.NArg() > 0 && target == "ancalagon.custom.yaml" {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if !*force {
		if _, err := os.Stat(target); err == nil {
			fmt.Fprintf(stderr, "error: %s already exists (pass --force to overwrite)\n", target)
			return exitErr
		}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		fmt.Fprintf(stderr, "error: create directory: %v\n", err)
		return exitErr
	}

	var buf bytes.Buffer
	buf.WriteString(`scenarios:
  - id: CUSTOM-L3-001
    name: Custom sandbox SQL tautology check
    layer: l3
    raksa_tool: raksa-webshield
    mode: positive
    category: web-sqli
    mitre_attack: T1190
    mitre_d3fend: D3-WAF
    description: Evaluates custom SQL tautology pattern through raksa-webshield inspect-request inside an ephemeral sandbox.
    risk_note: Non-destructive synthetic query string evaluated offline; never transmitted outside local sandbox.
    tags: [custom, web, sqli]
    safety:
      non_destructive: true
      sandbox_only: true
      loopback_only: true
      rationale: Passed directly as an offline request inspection string without network side effects.
    driver: webshield_request
    action: inspect
    params:
      payload: "/search?q=' OR 1=1--"
    expectations:
      expected_rules: [WEB-302]
      max_latency_ms: 5000
`)
	if err := os.WriteFile(target, buf.Bytes(), 0o600); err != nil {
		fmt.Fprintf(stderr, "error: write starter pack: %v\n", err)
		return exitErr
	}
	fmt.Fprintf(stdout, "Created starter custom scenario pack at %s\nNext: %s run CUSTOM-L3-001 --custom %s\n",
		target, schema.ToolName, target)
	return exitOK
}

func cmdAttackMatrix(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("attack-matrix", stderr)
	inputPath := fs.String("input", "", "Optional Scorecard JSON file to overlay verified PASS/BLIND_SPOT status")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown | navigator)")
	outPath := fs.String("output", "", "Optional output file path")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	pool, err := loadScenarioPool(*custom)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	var cardPtr *schema.Scorecard
	if strings.TrimSpace(*inputPath) != "" {
		raw, rerr := os.ReadFile(*inputPath)
		if rerr != nil {
			fmt.Fprintf(stderr, "error: read %s: %v\n", *inputPath, rerr)
			return exitErr
		}
		var card schema.Scorecard
		if uerr := json.Unmarshal(raw, &card); uerr != nil {
			fmt.Fprintf(stderr, "error: parse scorecard %s: %v\n", *inputPath, uerr)
			return exitErr
		}
		cardPtr = &card
	}

	mat := report.BuildAttackMatrix(pool, cardPtr)
	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	rendered, err := report.RenderAttackMatrix(mat, *formatStr, effectiveNoColor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	return exitOK
}

func cmdUI(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("ui", stderr)
	listen := fs.String("listen", "127.0.0.1:18792", "Loopback bind address for Web UI")
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	historyPath := fs.String("history", "", "Custom history store path (default ~/.ancalagon/sim-runs.ndjson)")
	inputPath := fs.String("input", "", "Optional JSON Scorecard file to preload into the UI")
	token := fs.String("token", "", "Explicit session bearer token (auto-generated when omitted)")
	tokenEnv := fs.String("token-env", "", "Environment variable holding session bearer token")
	noAuth := fs.Bool("no-auth", false, "Disable token authentication for local single-user preview")
	allowRemote := fs.Bool("allow-remote", false, "Allow non-loopback listen address")
	noOpen := fs.Bool("no-open", false, "Do not launch system browser automatically")
	concurrency := fs.Int("concurrency", 4, "Concurrent BAS execution workers")
	timeout := fs.Duration("timeout", 20*time.Second, "Per-scenario verification timeout")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	resolvedToken := strings.TrimSpace(*token)
	if resolvedToken == "" && strings.TrimSpace(*tokenEnv) != "" {
		resolvedToken = strings.TrimSpace(os.Getenv(strings.TrimSpace(*tokenEnv)))
	}

	srv, err := server.New(server.Config{
		ListenAddr:  *listen,
		BinDir:      *binDir,
		CustomPath:  *custom,
		HistoryPath: *historyPath,
		InputCard:   *inputPath,
		Token:       resolvedToken,
		NoAuth:      *noAuth,
		AllowRemote: *allowRemote,
		Concurrency: *concurrency,
		Timeout:     *timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}

	url := "http://" + srv.ListenAddr() + "/"
	fmt.Fprintf(stdout, "Ancalagon Glass Web UI v%s listening at %s\n", schema.Version, url)
	if srv.Token() != "" {
		fmt.Fprintf(stdout, "Session Token: %s\n", srv.Token())
	} else {
		fmt.Fprintln(stdout, "Auth: disabled (--no-auth local preview mode)")
	}

	if !*noOpen {
		openLocalBrowser(url)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintf(stderr, "error: ui server failed: %v\n", err)
		return exitErr
	}
	return exitOK
}

func cmdTUI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("tui", stderr)
	binDir := fs.String("bin-dir", "", "Directory containing compiled Raksa binaries")
	custom := fs.String("custom", "", "Optional custom YAML scenario file or directory")
	inputPath := fs.String("input", "", "Optional JSON Scorecard file to preload")
	historyPath := fs.String("history", "", "Custom history store path")
	concurrency := fs.Int("concurrency", 4, "Concurrent BAS execution workers")
	timeout := fs.Duration("timeout", 20*time.Second, "Per-scenario verification timeout")
	noColor := fs.Bool("no-color", false, "Disable ANSI TrueColor output")
	forceColor := fs.Bool("color", false, "Force ANSI TrueColor output")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := tui.Run(ctx, tui.Options{
		BinDir:      *binDir,
		CustomPath:  *custom,
		InputPath:   *inputPath,
		HistoryPath: *historyPath,
		Concurrency: *concurrency,
		Timeout:     *timeout,
		NoColor:     *noColor,
		ForceColor:  *forceColor,
	}, stdin, stdout)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "error: tui failed: %v\n", err)
		return exitErr
	}
	return exitOK
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	baseFlag := fs.String("base", "", "Baseline JSON Scorecard path")
	headFlag := fs.String("head", "", "Head JSON Scorecard path")
	formatStr := fs.String("format", "table", "Output format (table | json | markdown)")
	outPath := fs.String("output", "", "Optional output file path")
	failOnRegression := fs.Bool("fail-on-regression", false, "Exit with code 2 when any scenario regresses or TPR drops")
	noColor := fs.Bool("no-color", false, "Disable ANSI terminal colors")
	_ = fs.Bool("color", false, "Enable ANSI terminal colors when supported")

	if err := fs.Parse(reorderArgs(args, commonValueFlags())); err != nil {
		return exitErr
	}

	basePath := strings.TrimSpace(*baseFlag)
	headPath := strings.TrimSpace(*headFlag)
	if basePath == "" && fs.NArg() > 0 {
		basePath = strings.TrimSpace(fs.Arg(0))
	}
	if headPath == "" && fs.NArg() > 1 {
		headPath = strings.TrimSpace(fs.Arg(1))
	}
	if basePath == "" || headPath == "" {
		fmt.Fprintln(stderr, "error: base and head Scorecard JSON paths are required (usage: ancalagon diff <base.json> <head.json>)")
		return exitErr
	}

	baseRaw, err := os.ReadFile(basePath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read base %s: %v\n", basePath, err)
		return exitErr
	}
	headRaw, err := os.ReadFile(headPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read head %s: %v\n", headPath, err)
		return exitErr
	}
	var baseCard, headCard schema.Scorecard
	if err := json.Unmarshal(baseRaw, &baseCard); err != nil {
		fmt.Fprintf(stderr, "error: parse base %s: %v\n", basePath, err)
		return exitErr
	}
	if err := json.Unmarshal(headRaw, &headCard); err != nil {
		fmt.Fprintf(stderr, "error: parse head %s: %v\n", headPath, err)
		return exitErr
	}

	fmtKind, err := report.ParseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	diff := report.DiffScorecards(baseCard, headCard)
	effectiveNoColor := *noColor || strings.TrimSpace(*outPath) != ""
	rendered, err := report.RenderDiff(diff, fmtKind, effectiveNoColor)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if err := writeOutputBytes(rendered, *outPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitErr
	}
	if *failOnRegression && diff.HasRegressions {
		return exitGaps
	}
	return exitOK
}

func openLocalBrowser(targetURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", targetURL)
	case "darwin":
		cmd = exec.Command("open", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	_ = cmd.Start()
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `%s v%s (short alias: %s)
Authorized Breach & Attack Simulation (BAS) & Closed-Loop Purple Team Validator (L1-L7)

USAGE:
  ancalagon <command> [flags]
  bhaya <command> [flags]      (optional short alias)

COMMANDS:
  doctor         Check availability & SHA-256 of Raksa L1-L7 binaries
  list           List embedded and custom BAS scenarios (L1-L7)
  describe       Show full details, MITRE tags, and safety guardrails for one scenario
  run            Execute one isolated BAS scenario and verify Raksa detection
  campaign       Execute a curated campaign (quick, web-waf, devsecops, host, killchain, evasion, benign, l1..l7)
  verify         Run full closed-loop L1-L7 BAS verification against Raksa
  scorecard      Render a Scorecard (live or --input json) in table/json/markdown/html/sarif
  gaps           Display Raksa detection gaps mapped to target repositories
  diff           Compare two Scorecard JSON reports for detection regressions (--fail-on-regression)
  attack-matrix  Export MITRE ATT&CK coverage heatmap or Navigator v4.5 layer JSON
  ui             Launch embedded Apple Liquid Glass Web Workbench (Simple, Pro, Guide, Purple Advisor)
  tui            Launch interactive Rounded TrueColor terminal workbench (Simple + Pro + Advisor)
  history        Show and verify SHA-256 hash-chained BAS simulation runs
  mcp            Start the 14-tool stdio JSON-RPC 2.0 MCP server
  init           Generate a starter custom BAS YAML scenario file
  version        Show version metadata
  help           Show this help screen

EXIT CODES:
  0  Verification passed cleanly (or --fail-on-gap / --fail-on-regression not triggered)
  1  Usage, safety guardrail, or runtime execution error
  2  Open detection gaps or regressions exceeded threshold

EXAMPLES:
  ancalagon doctor
  ancalagon verify --campaign full --format sarif --output scorecard.sarif
  ancalagon diff base.json head.json --fail-on-regression
  ancalagon tui
  ancalagon ui --no-auth
`, schema.ToolName, schema.Version, schema.AliasName)
}
