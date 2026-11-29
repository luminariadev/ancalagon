// Package tui implements Ancalagon's zero-dependency rounded TrueColor terminal workbench (`ancalagon tui`).
package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/luminariadev/ancalagon/internal/advisor"
	"github.com/luminariadev/ancalagon/internal/report"
	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/store"
	"github.com/luminariadev/ancalagon/internal/verifier"
)

const tuiBoxWidth = 76

// Options configures the interactive BAS terminal session.
type Options struct {
	BinDir      string
	CustomPath  string
	InputPath   string
	HistoryPath string
	NoColor     bool
	ForceColor  bool
	Concurrency int
	Timeout     time.Duration
	Resolver    verifier.BinaryResolver
	Exec        verifier.CommandRunner
}

type ansiTheme struct {
	enabled bool
}

func resolveTheme(opts Options, w io.Writer) ansiTheme {
	if opts.NoColor || strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return ansiTheme{enabled: false}
	}
	if opts.ForceColor {
		return ansiTheme{enabled: true}
	}
	f, ok := w.(*os.File)
	if !ok {
		return ansiTheme{enabled: false}
	}
	info, err := f.Stat()
	if err != nil {
		return ansiTheme{enabled: false}
	}
	return ansiTheme{enabled: info.Mode()&os.ModeCharDevice != 0}
}

func (t ansiTheme) paint(code, s string) string {
	if !t.enabled || s == "" {
		return s
	}
	return code + s + "\x1b[0m"
}

func (t ansiTheme) cyan(s string) string   { return t.paint("\x1b[38;2;56;189;248m", s) }
func (t ansiTheme) blue(s string) string   { return t.paint("\x1b[38;2;96;165;250m", s) }
func (t ansiTheme) green(s string) string  { return t.paint("\x1b[38;2;52;211;153m", s) }
func (t ansiTheme) amber(s string) string  { return t.paint("\x1b[38;2;251;191;36m", s) }
func (t ansiTheme) red(s string) string    { return t.paint("\x1b[38;2;248;113;113m", s) }
func (t ansiTheme) muted(s string) string  { return t.paint("\x1b[38;2;138;152;178m", s) }
func (t ansiTheme) border(s string) string { return t.paint("\x1b[38;2;99;114;138m", s) }
func (t ansiTheme) bright(s string) string { return t.paint("\x1b[1;38;2;241;245;249m", s) }

func (t ansiTheme) gradeColor(grade, text string) string {
	switch grade {
	case "A+", "A":
		return t.green(text)
	case "B", "C":
		return t.amber(text)
	case "-":
		return t.cyan(text)
	default:
		return t.red(text)
	}
}

// Run executes the interactive Simple/Pro BAS TUI session over stdin/stdout.
func Run(ctx context.Context, opts Options, stdin io.Reader, stdout io.Writer) error {
	if strings.TrimSpace(opts.HistoryPath) == "" {
		opts.HistoryPath = store.DefaultHistoryPath()
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}

	pool, err := loadPool(opts.CustomPath)
	if err != nil {
		return err
	}

	var (
		active schema.Scorecard
		hasRun bool
	)
	if strings.TrimSpace(opts.InputPath) != "" {
		raw, rerr := os.ReadFile(opts.InputPath)
		if rerr != nil {
			return fmt.Errorf("read input scorecard %s: %w", opts.InputPath, rerr)
		}
		if uerr := json.Unmarshal(raw, &active); uerr != nil {
			return fmt.Errorf("parse scorecard %s: %w", opts.InputPath, uerr)
		}
		hasRun = true
	} else {
		active = schema.Scorecard{
			SchemaVersion:  schema.SchemaVersion,
			Tool:           schema.ToolName,
			Version:        schema.Version,
			Campaign:       "baseline",
			TotalScenarios: len(pool),
			Grade:          "-",
		}
	}

	th := resolveTheme(opts, stdout)
	proMode := false

	printBanner(stdout, th, active, hasRun, proMode)
	printSimpleMenu(stdout, th)

	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)

	for {
		modeLabel := "simple"
		if proMode {
			modeLabel = "pro"
		}
		badge := th.gradeColor(active.Grade, fmt.Sprintf("[%d/%d %s]", active.PassedCount, active.TotalScenarios, active.Grade))
		fmt.Fprintf(stdout, "\n%s %s %s %s ", th.cyan("ancalagon"), th.muted("("+modeLabel+")"), badge, th.blue(">"))
		if !sc.Scan() {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}

		cmd, arg := splitCommand(line)
		cmd = resolveShortcut(cmd, proMode)

		switch cmd {
		case "0", "/quit", "/exit", "quit", "exit":
			fmt.Fprintln(stdout, th.muted("Exiting ancalagon interactive workbench."))
			return nil
		case "help", "/help", "?":
			if proMode {
				printProMenu(stdout, th)
			} else {
				printSimpleMenu(stdout, th)
			}
		case "/simple", "simple":
			proMode = false
			printSimpleMenu(stdout, th)
		case "/pro", "pro":
			proMode = true
			printProMenu(stdout, th)
		case "/guide", "guide":
			printQuickGuide(stdout, th)
		case "/quick":
			active, hasRun = runCampaignAction(ctx, opts, pool, "quick", th, stdout)
		case "/verify":
			target := arg
			if target == "" {
				target = "full"
			}
			active, hasRun = runCampaignAction(ctx, opts, pool, target, th, stdout)
		case "/run":
			if arg == "" {
				fmt.Fprint(stdout, th.cyan("Enter scenario ID (e.g. ANC-L4-001): "))
				if !sc.Scan() {
					return nil
				}
				arg = strings.TrimSpace(sc.Text())
			}
			if arg == "" {
				fmt.Fprintln(stdout, th.muted("Skipped: no scenario ID entered."))
				continue
			}
			item, ok := scenarios.FindByID(pool, arg)
			if !ok {
				fmt.Fprintf(stdout, "%s scenario %q not found\n", th.red("error:"), arg)
				continue
			}
			active, hasRun = runScenarioSlice(ctx, opts, "scenario:"+item.ID, []schema.Scenario{item}, th, stdout)
		case "/doctor":
			statuses := verifier.Doctor(ctx, opts.BinDir, opts.Resolver, opts.Exec)
			out, _ := report.RenderDoctor(statuses, report.FormatTable, !th.enabled)
			fmt.Fprint(stdout, string(out))
		case "/matrix":
			var cardPtr *schema.Scorecard
			if hasRun {
				c := active
				cardPtr = &c
			}
			mat := report.BuildAttackMatrix(pool, cardPtr)
			out, _ := report.RenderAttackMatrix(mat, "table", !th.enabled)
			fmt.Fprint(stdout, string(out))
		case "/gaps":
			if !hasRun {
				fmt.Fprintln(stdout, th.muted("No verification run executed yet. Running 'quick' first..."))
				active, hasRun = runCampaignAction(ctx, opts, pool, "quick", th, stdout)
			}
			out, _ := report.RenderGaps(active, report.FormatTable, !th.enabled)
			fmt.Fprint(stdout, string(out))
		case "/history":
			st := store.Open(opts.HistoryPath)
			cnt, ok, reason, herr := st.VerifyChain()
			if herr != nil {
				fmt.Fprintf(stdout, "%s %v\n", th.red("error:"), herr)
				continue
			}
			printSectionHeader(stdout, th, "SHA-256 Hash-Chained BAS Ledger", tuiBoxWidth)
			fmt.Fprintf(stdout, "  Ledger (%s): entries=%d verified=%t (%s)\n", opts.HistoryPath, cnt, ok, reason)
			runs, _ := st.List(5)
			for _, r := range runs {
				fmt.Fprintf(stdout, "  #%d  %-16s %-4s TPR=%.1f%% FPR=%.1f%% Gaps=%d (%s)\n",
					r.Seq, r.Campaign, r.Grade, r.DetectionRate, r.FalsePosRate, r.GapCount, r.Timestamp)
			}
			printSectionFooter(stdout, th, tuiBoxWidth)
		case "/ask":
			if arg == "" {
				fmt.Fprint(stdout, th.cyan("Ask Purple Advisor: "))
				if !sc.Scan() {
					return nil
				}
				arg = strings.TrimSpace(sc.Text())
			}
			if arg == "" {
				continue
			}
			resp, aerr := advisor.Ask(ctx, advisor.ChatRequest{Prompt: arg, Mode: "local"}, advisor.InputContext{
				Scorecard:   active,
				HasRun:      hasRun,
				BinDir:      opts.BinDir,
				CustomPath:  opts.CustomPath,
				HistoryPath: opts.HistoryPath,
				Resolver:    opts.Resolver,
				Exec:        opts.Exec,
			})
			if aerr != nil {
				fmt.Fprintf(stdout, "%s %v\n", th.red("error:"), aerr)
				continue
			}
			printSectionHeader(stdout, th, "Read-Only Purple Advisor ("+resp.Mode+")", tuiBoxWidth)
			for _, tc := range resp.ToolCalls {
				fmt.Fprintf(stdout, "  [%s] %s: %s\n", tc.Status, tc.Name, tc.Summary)
			}
			fmt.Fprintln(stdout)
			for _, ln := range strings.Split(resp.Reply, "\n") {
				fmt.Fprintln(stdout, "  "+ln)
			}
			printSectionFooter(stdout, th, tuiBoxWidth)
		case "/ui":
			fmt.Fprintln(stdout, th.cyan("Launch embedded Apple Liquid Glass Web UI:"))
			fmt.Fprintln(stdout, "  ancalagon ui --listen 127.0.0.1:18792")
		default:
			fmt.Fprintf(stdout, "%s unknown command %q (type /help for options)\n", th.amber("note:"), line)
		}
	}
	return sc.Err()
}

func runCampaignAction(ctx context.Context, opts Options, pool []schema.Scenario, campaign string, th ansiTheme, stdout io.Writer) (schema.Scorecard, bool) {
	selected, err := scenarios.ResolveCampaign(pool, campaign)
	if err != nil {
		fmt.Fprintf(stdout, "%s %v\n", th.red("error:"), err)
		return schema.Scorecard{}, false
	}
	return runScenarioSlice(ctx, opts, campaign, selected, th, stdout)
}

func runScenarioSlice(ctx context.Context, opts Options, campaign string, selected []schema.Scenario, th ansiTheme, stdout io.Writer) (schema.Scorecard, bool) {
	fmt.Fprintf(stdout, "%s %s (%d scenarios)...\n", th.muted("Running"), th.bright(campaign), len(selected))
	card, err := verifier.RunCampaign(ctx, verifier.Options{
		Campaign:    campaign,
		Scenarios:   selected,
		BinDir:      opts.BinDir,
		Concurrency: opts.Concurrency,
		Timeout:     opts.Timeout,
		Resolver:    opts.Resolver,
		Exec:        opts.Exec,
	})
	if err != nil {
		fmt.Fprintf(stdout, "%s %v\n", th.red("error:"), err)
		return schema.Scorecard{}, false
	}
	_, _ = store.Open(opts.HistoryPath).Append(card)
	out, _ := report.Render(card, report.FormatTable, !th.enabled)
	fmt.Fprint(stdout, string(out))
	return card, true
}

func loadPool(customPath string) ([]schema.Scenario, error) {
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
	return append(base, extra...), nil
}

func splitCommand(line string) (string, string) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return "", ""
	}
	cmd := strings.ToLower(parts[0])
	arg := strings.TrimSpace(strings.TrimPrefix(line, parts[0]))
	return cmd, arg
}

func resolveShortcut(cmd string, proMode bool) string {
	if !proMode {
		switch cmd {
		case "1":
			return "/verify"
		case "2":
			return "/quick"
		case "3":
			return "/gaps"
		case "4":
			return "/ask"
		case "5":
			return "/pro"
		case "6":
			return "/guide"
		}
		return cmd
	}
	switch cmd {
	case "1":
		return "/verify"
	case "2":
		return "/run"
	case "3":
		return "/doctor"
	case "4":
		return "/matrix"
	case "5":
		return "/gaps"
	case "6":
		return "/history"
	case "7":
		return "/ask"
	case "8":
		return "/ui"
	case "9":
		return "/simple"
	}
	return cmd
}

func printBanner(w io.Writer, th ansiTheme, card schema.Scorecard, hasRun, proMode bool) {
	dots := "* * *"
	if th.enabled {
		dots = th.red("o") + " " + th.amber("o") + " " + th.green("o")
	}
	printSectionHeader(w, th, "Ancalagon Interactive Purple Workbench v"+schema.Version+" (alias: "+schema.AliasName+")", tuiBoxWidth)
	modeName := "Simple"
	if proMode {
		modeName = "Pro"
	}
	status := fmt.Sprintf("Baseline (%d scenarios ready)", card.TotalScenarios)
	if hasRun {
		status = fmt.Sprintf("Campaign %s | Grade %s | %d/%d passed | TPR %.1f%% | FPR %.1f%%",
			card.Campaign, card.Grade, card.PassedCount, card.TotalScenarios, card.DetectionRatePct, card.FalsePositiveRatePct)
	}
	fmt.Fprintf(w, "  %s  Mode: %s\n", dots, th.bright(modeName))
	fmt.Fprintf(w, "  Status: %s\n", status)
	printSectionFooter(w, th, tuiBoxWidth)
}

func printSimpleMenu(w io.Writer, th ansiTheme) {
	printSectionHeader(w, th, "Simple Quick Menu", tuiBoxWidth)
	items := [][2]string{
		{"[1] /verify", "Run full L1-L7 Raksa Suite Audit (all scenarios)"},
		{"[2] /quick", "Fast smoke verification across L1-L7"},
		{"[3] /gaps", "Show prioritized detection gaps & Raksa fixes"},
		{"[4] /ask <q>", "Ask read-only Purple Advisor about posture"},
		{"[5] /pro", "Switch to Pro Mode (ATT&CK matrix, single-run, ledger)"},
		{"[6] /guide", "Show beginner-friendly guide"},
		{"[0] /quit", "Exit interactive session"},
	}
	for _, it := range items {
		fmt.Fprintf(w, "  %-14s %s\n", th.cyan(it[0]), it[1])
	}
	printSectionFooter(w, th, tuiBoxWidth)
}

func printProMenu(w io.Writer, th ansiTheme) {
	printSectionHeader(w, th, "Pro Purple Workbench Menu (L1-L7)", tuiBoxWidth)
	items := [][2]string{
		{"[1] /verify [name]", "Run campaign (full, quick, evasion, web-waf, host, l1..l7)"},
		{"[2] /run <id>", "Execute one scenario inside isolated ephemeral sandbox"},
		{"[3] /doctor", "Inspect readiness & SHA-256 of Raksa L1-L7 binaries"},
		{"[4] /matrix", "Display MITRE ATT&CK coverage matrix"},
		{"[5] /gaps", "Display open gaps mapped to target Raksa repositories"},
		{"[6] /history", "Verify SHA-256 hash-chained simulation ledger"},
		{"[7] /ask <q>", "Query read-only Purple Advisor grounded in telemetry"},
		{"[8] /ui", "Show command to launch embedded Liquid Glass Web UI"},
		{"[9] /simple", "Switch back to Simple Quick Menu"},
		{"[0] /quit", "Exit interactive session"},
	}
	for _, it := range items {
		fmt.Fprintf(w, "  %-18s %s\n", th.blue(it[0]), it[1])
	}
	printSectionFooter(w, th, tuiBoxWidth)
}

func printQuickGuide(w io.Writer, th ansiTheme) {
	printSectionHeader(w, th, "Ancalagon Quick Guide", tuiBoxWidth)
	fmt.Fprintln(w, "  1. Positive scenarios generate safe runtime fixtures in temporary folders and verify Raksa detection.")
	fmt.Fprintln(w, "  2. Benign control scenarios verify normal inputs stay clean (0.0% False Positive Rate).")
	fmt.Fprintln(w, "  3. Type /verify to test all L1-L7 layers, /gaps to inspect misses, or /ui for Glass Web UI.")
	printSectionFooter(w, th, tuiBoxWidth)
}

func printSectionHeader(w io.Writer, th ansiTheme, title string, width int) {
	titleLen := utf8.RuneCountInString(title)
	pad := width - titleLen - 4
	if pad < 2 {
		pad = 2
	}
	fmt.Fprintf(w, "%s %s %s\n",
		th.border("╭─"), th.bright(title), th.border(strings.Repeat("─", pad)+"╮"))
}

func printSectionFooter(w io.Writer, th ansiTheme, width int) {
	fmt.Fprintln(w, th.border("╰"+strings.Repeat("─", width-1)+"╯"))
}
