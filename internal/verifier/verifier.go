// Package verifier implements isolated BAS execution, closed-loop Raksa verification,
// detection metrics calculation (TPR/FPR/MTTD), and gap analysis.
package verifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luminariadev/ancalagon/internal/safety"
	"github.com/luminariadev/ancalagon/internal/sandbox"
	"github.com/luminariadev/ancalagon/internal/schema"
)

// ExecResult holds subprocess execution details.
type ExecResult struct {
	Stdout   []byte
	Stderr   string
	ExitCode int
	Err      error
}

// CommandRunner executes external Raksa binaries cleanly and is mockable in unit tests.
type CommandRunner func(ctx context.Context, binary string, args ...string) ExecResult

// BinaryResolver discovers a named Raksa binary on disk.
type BinaryResolver func(binary, binDir string) (string, bool)

// Options controls a closed-loop BAS campaign run against Raksa.
type Options struct {
	Campaign    string
	Scenarios   []schema.Scenario
	BinDir      string
	Concurrency int
	Timeout     time.Duration
	Resolver    BinaryResolver
	Exec        CommandRunner
	Now         time.Time
}

func defaultRunner(ctx context.Context, binary string, args ...string) ExecResult {
	cmd := exec.CommandContext(ctx, binary, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	return ExecResult{
		Stdout:   outBuf.Bytes(),
		Stderr:   errBuf.String(),
		ExitCode: code,
		Err:      err,
	}
}

// ResolveBinary looks up a Raksa binary in binDir, ~/.raksa/bin, or system PATH.
func ResolveBinary(binary, binDir string) (string, bool) {
	cands := []string{binary}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		cands = []string{binary + ".exe", binary}
	}

	var searchDirs []string
	if strings.TrimSpace(binDir) != "" {
		searchDirs = append(searchDirs, binDir)
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		searchDirs = append(searchDirs, filepath.Join(home, ".raksa", "bin"))
	}
	for _, dir := range searchDirs {
		for _, c := range cands {
			full := filepath.Join(dir, c)
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				return full, true
			}
		}
	}
	for _, c := range cands {
		if path, err := exec.LookPath(c); err == nil {
			return path, true
		}
	}
	return "", false
}

// Doctor probes all 7 Raksa suite binaries (L1-L7) and records versions and SHA-256 digests.
func Doctor(ctx context.Context, binDir string, resolver BinaryResolver, execFn CommandRunner) []schema.DoctorToolStatus {
	if resolver == nil {
		resolver = ResolveBinary
	}
	if execFn == nil {
		execFn = defaultRunner
	}

	cat := schema.RaksaCatalog()
	out := make([]schema.DoctorToolStatus, 0, len(cat))
	for _, spec := range cat {
		st := schema.DoctorToolStatus{
			Layer:      spec.Layer,
			Number:     spec.Number,
			Binary:     spec.Binary,
			Repository: spec.Repository,
		}
		path, found := resolver(spec.Binary, binDir)
		if !found {
			st.Status = "missing"
			st.Hint = fmt.Sprintf("install %s or pass --bin-dir <dir>", spec.Binary)
			out = append(out, st)
			continue
		}
		st.Installed = true
		st.Path = path
		if sum, err := fileSHA256(path); err == nil {
			st.SHA256 = sum
		}
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		res := execFn(cctx, path, "version")
		cancel()
		verLine := strings.TrimSpace(strings.Split(string(res.Stdout), "\n")[0])
		if res.ExitCode == 0 && verLine != "" {
			st.Status = "ready"
			st.Version = verLine
		} else if res.Err != nil {
			st.Status = "error"
			st.Hint = res.Err.Error()
		} else {
			st.Status = "ready"
			st.Version = "unknown"
		}
		out = append(out, st)
	}
	return out
}

// RunCampaign executes scenarios safely inside ephemeral sandboxes, verifies Raksa detections,
// enforces unconditional cleanup, and returns a closed-loop Scorecard.
func RunCampaign(ctx context.Context, opts Options) (schema.Scorecard, error) {
	if opts.Resolver == nil {
		opts.Resolver = ResolveBinary
	}
	if opts.Exec == nil {
		opts.Exec = defaultRunner
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 25 * time.Second
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}

	results := make([]schema.ScenarioOutcome, len(opts.Scenarios))
	gaps := make([]schema.GapItem, 0)
	var gapMu sync.Mutex

	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	for idx, sc := range opts.Scenarios {
		wg.Add(1)
		go func(i int, scenario schema.Scenario) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res, gap := runSingleScenario(ctx, scenario, opts)
			results[i] = res
			if gap != nil {
				gapMu.Lock()
				gaps = append(gaps, *gap)
				gapMu.Unlock()
			}
		}(idx, sc)
	}
	wg.Wait()

	slices.SortFunc(gaps, func(a, b schema.GapItem) int {
		if a.Layer != b.Layer {
			return strings.Compare(a.Layer, b.Layer)
		}
		return strings.Compare(a.ScenarioID, b.ScenarioID)
	})

	return BuildScorecard(opts.Campaign, results, gaps, opts.Now), nil
}

func runSingleScenario(ctx context.Context, sc schema.Scenario, opts Options) (schema.ScenarioOutcome, *schema.GapItem) {
	out := schema.ScenarioOutcome{
		ScenarioID:    sc.ID,
		Name:          sc.Name,
		Layer:         sc.Layer,
		RaksaTool:     sc.RaksaTool,
		Mode:          sc.Mode,
		MitreAttack:   sc.MitreAttack,
		MitreD3FEND:   sc.MitreD3FEND,
		ExpectedRules: slices.Clone(sc.Expectations.ExpectedRules),
	}
	if len(out.ExpectedRules) == 0 && len(sc.Expectations.AnyOfRules) > 0 {
		out.ExpectedRules = []string{strings.Join(sc.Expectations.AnyOfRules, "|")}
	}

	// Stage 1: Preflight & Fail-Closed Safety Guard
	if !sc.Safety.NonDestructive || !sc.Safety.SandboxOnly {
		out.Status = schema.StatusToolError
		out.Error = "scenario refused by fail-closed safety invariant"
		out.Summary = out.Error
		return out, nil
	}

	binPath, found := opts.Resolver(sc.RaksaTool, opts.BinDir)
	if !found {
		out.Status = schema.StatusToolMissing
		out.Summary = fmt.Sprintf("Raksa binary %q not found (install or pass --bin-dir)", sc.RaksaTool)
		gap := &schema.GapItem{
			ScenarioID:      sc.ID,
			Layer:           sc.Layer,
			TargetRaksaRepo: schema.RepoForTool(sc.RaksaTool),
			RaksaTool:       sc.RaksaTool,
			MitreAttack:     sc.MitreAttack,
			IssueKind:       "tool_missing",
			RecommendedFix:  fmt.Sprintf("Install %s on PATH or supply --bin-dir to run closed-loop checks.", sc.RaksaTool),
		}
		return out, gap
	}

	// Stage 2: Isolated Ephemeral Sandbox Warmup
	env, err := sandbox.New("ancalagon-" + strings.ToLower(sc.ID) + "-")
	if err != nil {
		out.Status = schema.StatusToolError
		out.Error = err.Error()
		out.Summary = "Failed to initialize temp sandbox"
		return out, nil
	}

	var cleaned bool
	defer func() {
		cleaned = env.Cleanup()
	}()

	var (
		prep sandbox.PreparedTarget
		perr error
	)
	if sc.Driver == "webshield_request" && (sc.Action == "inspect" || sc.Action == "inline") && strings.TrimSpace(sc.Params["payload"]) != "" {
		prep = sandbox.PreparedTarget{InlineArg: sc.Params["payload"]}
	} else {
		prep, perr = sandbox.Prepare(env, sc.Action)
	}
	if perr != nil {
		out.SandboxCleaned = env.Cleanup()
		out.Status = schema.StatusToolError
		out.Error = perr.Error()
		out.Summary = "Sandbox fixture synthesis failed"
		return out, nil
	}
	if sc.Safety.LoopbackOnly && prep.HTTPURL != "" {
		if err := safety.ValidateTargetURL(prep.HTTPURL, false); err != nil {
			out.SandboxCleaned = env.Cleanup()
			out.Status = schema.StatusToolError
			out.Error = err.Error()
			out.Summary = "Loopback guardrail rejected target URL"
			return out, nil
		}
	}

	// Stage 3: Detonate & Closed-Loop Raksa Verification
	cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	started := time.Now()
	triggered, totalFindings, runErr := invokeRaksaDriver(cctx, sc, prep, binPath, opts.Exec)
	latencyMs := time.Since(started).Milliseconds()
	out.LatencyMs = latencyMs
	out.FindingsCount = totalFindings

	// Stage 4: Immediate Deterministic Cleanup before returning outcome
	cleaned = env.Cleanup()
	out.SandboxCleaned = cleaned

	if runErr != nil {
		out.Status = schema.StatusToolError
		out.Error = runErr.Error()
		out.Summary = fmt.Sprintf("%s failed: %v", sc.RaksaTool, runErr)
		gap := &schema.GapItem{
			ScenarioID:      sc.ID,
			Layer:           sc.Layer,
			TargetRaksaRepo: schema.RepoForTool(sc.RaksaTool),
			RaksaTool:       sc.RaksaTool,
			MitreAttack:     sc.MitreAttack,
			IssueKind:       "tool_error",
			LatencyMs:       latencyMs,
			RecommendedFix:  fmt.Sprintf("Inspect %s error: %v", sc.RaksaTool, runErr),
		}
		return out, gap
	}

	evaluated, gap := EvaluateExpectations(sc, triggered, totalFindings, latencyMs, cleaned)
	return evaluated, gap
}

func invokeRaksaDriver(ctx context.Context, sc schema.Scenario, prep sandbox.PreparedTarget, binPath string, execFn CommandRunner) ([]string, int, error) {
	runParse := func(expectSIEM bool, args ...string) ([]string, int, error) {
		res := execFn(ctx, binPath, args...)
		trimmed := bytes.TrimSpace(res.Stdout)
		validExit := res.ExitCode == 0 || res.ExitCode == 2
		if expectSIEM {
			validExit = res.ExitCode == 0 || res.ExitCode == 1
		}
		if !validExit || len(trimmed) == 0 {
			msg := strings.TrimSpace(res.Stderr)
			if msg == "" && res.Err != nil {
				msg = res.Err.Error()
			}
			if msg == "" {
				msg = fmt.Sprintf("exit code %d with empty JSON output", res.ExitCode)
			}
			return nil, 0, fmt.Errorf("%s", msg)
		}
		return parseRuleIDs(trimmed)
	}

	switch sc.Driver {
	case "netguard_log":
		return runParse(false, "analyze", "--log", prep.TargetPath, "--log-format", "ufw", "--format", "json")
	case "netguard_policy":
		return runParse(false, "policy-check", "--policy", prep.TargetPath, "--format", "json")
	case "hostguard_ssh":
		return runParse(false, "audit-ssh", "--path", prep.TargetPath, "--format", "json")
	case "hostguard_docker":
		return runParse(false, "audit-docker", "--path", prep.TargetPath, "--format", "json")
	case "hostguard_host":
		return runParse(false, "audit-host", "--sysctl", prep.TargetPath, "--sudoers", prep.AuxPath, "--format", "json")
	case "hostguard_fim_mutate":
		initRes := execFn(ctx, binPath, "fim", "init", "--path", prep.TargetPath, "--out", prep.Baseline, "--format", "json")
		if initRes.ExitCode != 0 {
			return nil, 0, fmt.Errorf("fim init failed (%d): %s", initRes.ExitCode, strings.TrimSpace(initRes.Stderr))
		}
		if err := os.WriteFile(prep.AuxPath, []byte("mode=modified-by-ancalagon\n"), 0o600); err != nil {
			return nil, 0, fmt.Errorf("mutate sandbox file: %w", err)
		}
		return runParse(false, "fim", "check", "--baseline", prep.Baseline, "--format", "json")
	case "webshield_request":
		return runParse(false, "inspect-request", "--input", prep.InlineArg, "--format", "json")
	case "webshield_loopback_http":
		r1, c1, err := runParse(false, "audit-headers", "--allow-private", "--url", prep.HTTPURL, "--format", "json")
		if err != nil {
			return nil, 0, err
		}
		if sc.Mode == schema.ModeBenignControl && prep.InlineArg != "" {
			r2, c2, err2 := runParse(false, "inspect-request", "--input", prep.InlineArg, "--format", "json")
			if err2 != nil {
				return nil, 0, err2
			}
			merged := mergeUniqueSorted(r1, r2)
			return merged, c1 + c2, nil
		}
		return r1, c1, nil
	case "webshield_workspace":
		return runParse(false, "audit-workspace", "--path", prep.TargetPath, "--format", "json")
	case "pipeguard_repo":
		return runParse(false, "scan-repo", "--path", prep.TargetPath, "--format", "json", "--fail-on", "none")
	case "iocscan_dir":
		return runParse(false, "scan", "--path", prep.TargetPath, "--format", "json", "--fail-on", "none")
	case "siem_analyze":
		return runParse(true, "analyze", prep.TargetPath, "--output", "json", "--fail-on", "critical")
	case "siem_correlate":
		return runParse(true, "correlate", prep.TargetPath, "--format", "raksa", "--output", "json", "--fail-on", "critical")
	case "raksa_from_reports":
		return runParse(false, "scan", "--from-reports", prep.TargetPath, "--format", "json", "--fail-on", "none", "--no-history")
	case "raksa_expired_waiver":
		return runParse(false, "scan", "--from-reports", prep.TargetPath, "--policy", prep.AuxPath, "--format", "json", "--fail-on", "none", "--no-history")
	default:
		return nil, 0, fmt.Errorf("unsupported driver %q", sc.Driver)
	}
}

func parseRuleIDs(raw []byte) ([]string, int, error) {
	var env struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &env); err == nil && env.Findings != nil {
		seen := make(map[string]bool)
		var out []string
		for _, f := range env.Findings {
			r := strings.ToUpper(strings.TrimSpace(f.RuleID))
			if r != "" && !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
		slices.Sort(out)
		return out, len(env.Findings), nil
	}

	// Support NDJSON streams gracefully.
	var ndRules []string
	seen := make(map[string]bool)
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item struct {
			RuleID string `json:"rule_id"`
		}
		if err := json.Unmarshal([]byte(line), &item); err == nil && item.RuleID != "" {
			count++
			r := strings.ToUpper(strings.TrimSpace(item.RuleID))
			if !seen[r] {
				seen[r] = true
				ndRules = append(ndRules, r)
			}
		}
	}
	if count > 0 {
		slices.Sort(ndRules)
		return ndRules, count, nil
	}

	return nil, 0, fmt.Errorf("unrecognized JSON report structure from Raksa binary")
}

// EvaluateExpectations classifies one scenario run into PASS, BLIND_SPOT, FALSE_POSITIVE, or SLOW_DETECTION.
func EvaluateExpectations(sc schema.Scenario, triggered []string, findingsCount int, latencyMs int64, cleaned bool) (schema.ScenarioOutcome, *schema.GapItem) {
	trigSet := make(map[string]bool, len(triggered))
	for _, r := range triggered {
		trigSet[strings.ToUpper(strings.TrimSpace(r))] = true
	}

	out := schema.ScenarioOutcome{
		ScenarioID:     sc.ID,
		Name:           sc.Name,
		Layer:          sc.Layer,
		RaksaTool:      sc.RaksaTool,
		Mode:           sc.Mode,
		MitreAttack:    sc.MitreAttack,
		MitreD3FEND:    sc.MitreD3FEND,
		TriggeredRules: slices.Clone(triggered),
		ExpectedRules:  slices.Clone(sc.Expectations.ExpectedRules),
		LatencyMs:      latencyMs,
		SandboxCleaned: cleaned,
		FindingsCount:  findingsCount,
	}
	if len(out.ExpectedRules) == 0 && len(sc.Expectations.AnyOfRules) > 0 {
		out.ExpectedRules = []string{strings.Join(sc.Expectations.AnyOfRules, "|")}
	}

	repo := schema.RepoForTool(sc.RaksaTool)

	if sc.Mode == schema.ModeBenignControl {
		var unexpected []string
		for _, r := range triggered {
			unexpected = append(unexpected, r)
		}
		if len(unexpected) > 0 || findingsCount > 0 {
			out.Status = schema.StatusFalsePositive
			out.UnexpectedRules = unexpected
			out.Summary = fmt.Sprintf("False positive triggered on benign control: %s", strings.Join(unexpected, ", "))
			return out, &schema.GapItem{
				ScenarioID:      sc.ID,
				Layer:           sc.Layer,
				TargetRaksaRepo: repo,
				RaksaTool:       sc.RaksaTool,
				MitreAttack:     sc.MitreAttack,
				IssueKind:       "false_positive",
				UnexpectedRules: unexpected,
				LatencyMs:       latencyMs,
				RecommendedFix:  fmt.Sprintf("Tune %s rules (%s) so benign inputs emit zero findings.", sc.RaksaTool, strings.Join(unexpected, ", ")),
			}
		}
		if sc.Expectations.MaxLatencyMs > 0 && latencyMs > sc.Expectations.MaxLatencyMs {
			out.Status = schema.StatusSlowDetection
			out.Summary = fmt.Sprintf("Clean in %dms (exceeded %dms SLA)", latencyMs, sc.Expectations.MaxLatencyMs)
			return out, &schema.GapItem{
				ScenarioID:      sc.ID,
				Layer:           sc.Layer,
				TargetRaksaRepo: repo,
				RaksaTool:       sc.RaksaTool,
				MitreAttack:     sc.MitreAttack,
				IssueKind:       "slow_detection",
				LatencyMs:       latencyMs,
				RecommendedFix:  fmt.Sprintf("Optimize %s latency (%dms > %dms budget).", sc.RaksaTool, latencyMs, sc.Expectations.MaxLatencyMs),
			}
		}
		out.Status = schema.StatusPass
		out.Summary = fmt.Sprintf("Benign control clean (0 false positives in %dms)", latencyMs)
		return out, nil
	}

	var missing []string
	for _, want := range sc.Expectations.ExpectedRules {
		nw := strings.ToUpper(strings.TrimSpace(want))
		if !trigSet[nw] {
			missing = append(missing, nw)
		}
	}
	if len(sc.Expectations.AnyOfRules) > 0 {
		matchedAny := false
		for _, cand := range sc.Expectations.AnyOfRules {
			if trigSet[strings.ToUpper(strings.TrimSpace(cand))] {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			missing = append(missing, strings.Join(sc.Expectations.AnyOfRules, "|"))
		}
	}

	var unexpected []string
	for _, forbid := range sc.Expectations.ForbiddenRules {
		nf := strings.ToUpper(strings.TrimSpace(forbid))
		if trigSet[nf] {
			unexpected = append(unexpected, nf)
		}
	}

	if len(missing) > 0 {
		out.Status = schema.StatusBlindSpot
		out.MissingRules = missing
		out.Summary = fmt.Sprintf("Blind spot: expected %s (got: %s)", strings.Join(missing, ", "), formatOrNone(triggered))
		return out, &schema.GapItem{
			ScenarioID:      sc.ID,
			Layer:           sc.Layer,
			TargetRaksaRepo: repo,
			RaksaTool:       sc.RaksaTool,
			MitreAttack:     sc.MitreAttack,
			IssueKind:       "blind_spot",
			MissingRules:    missing,
			LatencyMs:       latencyMs,
			RecommendedFix:  fmt.Sprintf("Update detection logic in %s so scenario %s (%s) triggers %s.", repo, sc.ID, sc.MitreAttack, strings.Join(missing, ", ")),
		}
	}

	if len(unexpected) > 0 {
		out.Status = schema.StatusFalsePositive
		out.UnexpectedRules = unexpected
		out.Summary = fmt.Sprintf("Forbidden noise triggered: %s", strings.Join(unexpected, ", "))
		return out, &schema.GapItem{
			ScenarioID:      sc.ID,
			Layer:           sc.Layer,
			TargetRaksaRepo: repo,
			RaksaTool:       sc.RaksaTool,
			MitreAttack:     sc.MitreAttack,
			IssueKind:       "false_positive",
			UnexpectedRules: unexpected,
			LatencyMs:       latencyMs,
			RecommendedFix:  fmt.Sprintf("Refine %s so rules %s do not fire on %s.", sc.RaksaTool, strings.Join(unexpected, ", "), sc.ID),
		}
	}

	if sc.Expectations.MaxLatencyMs > 0 && latencyMs > sc.Expectations.MaxLatencyMs {
		out.Status = schema.StatusSlowDetection
		out.Summary = fmt.Sprintf("Detected %s in %dms (exceeded %dms SLA)", strings.Join(triggered, ", "), latencyMs, sc.Expectations.MaxLatencyMs)
		return out, &schema.GapItem{
			ScenarioID:      sc.ID,
			Layer:           sc.Layer,
			TargetRaksaRepo: repo,
			RaksaTool:       sc.RaksaTool,
			MitreAttack:     sc.MitreAttack,
			IssueKind:       "slow_detection",
			LatencyMs:       latencyMs,
			RecommendedFix:  fmt.Sprintf("Optimize scan latency in %s (%dms > %dms).", sc.RaksaTool, latencyMs, sc.Expectations.MaxLatencyMs),
		}
	}

	out.Status = schema.StatusPass
	out.Summary = fmt.Sprintf("Detected [%s] in %dms", strings.Join(triggered, ", "), latencyMs)
	return out, nil
}

// BuildScorecard aggregates scenario outcomes into an executive detection engineering Scorecard.
func BuildScorecard(campaign string, results []schema.ScenarioOutcome, gaps []schema.GapItem, now time.Time) schema.Scorecard {
	if campaign == "" {
		campaign = "full"
	}
	sc := schema.Scorecard{
		SchemaVersion:  schema.SchemaVersion,
		Tool:           schema.ToolName,
		Version:        schema.Version,
		Campaign:       campaign,
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		TotalScenarios: len(results),
		Results:        results,
		Gaps:           gaps,
		GapCount:       len(gaps),
	}

	layerMap := make(map[string]*schema.LayerStat)
	var latencySum int64
	var latencyCount int64

	for _, r := range results {
		ls, ok := layerMap[r.Layer]
		if !ok {
			ls = &schema.LayerStat{Layer: r.Layer, RaksaTool: r.RaksaTool}
			layerMap[r.Layer] = ls
		}
		ls.Total++
		if r.Status == schema.StatusPass {
			sc.PassedCount++
			ls.Passed++
		}
		if r.Status == schema.StatusToolMissing {
			sc.ToolMissingCount++
			ls.MissingToolCount++
		}
		if r.Status == schema.StatusToolError {
			sc.ToolErrorCount++
		}
		if r.LatencyMs > 0 {
			latencySum += r.LatencyMs
			latencyCount++
			ls.AvgLatencyMs += r.LatencyMs
		}

		if r.Mode == schema.ModeBenignControl {
			sc.BenignTotal++
			ls.BenignTotal++
			if r.Status == schema.StatusPass || r.Status == schema.StatusSlowDetection {
				sc.BenignClean++
				ls.BenignClean++
			}
		} else {
			sc.PositiveTotal++
			ls.PositiveTotal++
			if r.Status == schema.StatusPass || r.Status == schema.StatusSlowDetection {
				sc.PositiveDetected++
				ls.PositiveDetected++
			}
		}
	}

	if latencyCount > 0 {
		sc.AvgLatencyMs = latencySum / latencyCount
	}
	if sc.PositiveTotal > 0 {
		sc.DetectionRatePct = round1(float64(sc.PositiveDetected) * 100.0 / float64(sc.PositiveTotal))
	} else {
		sc.DetectionRatePct = 100.0
	}
	if sc.BenignTotal > 0 {
		fp := sc.BenignTotal - sc.BenignClean - countBenignMissingOrError(results)
		if fp < 0 {
			fp = 0
		}
		sc.FalsePositiveRatePct = round1(float64(fp) * 100.0 / float64(sc.BenignTotal))
	}

	var stats []schema.LayerStat
	for _, spec := range schema.RaksaCatalog() {
		ls, ok := layerMap[spec.Layer]
		if !ok {
			continue
		}
		if ls.Total > 0 {
			ls.AvgLatencyMs = ls.AvgLatencyMs / int64(ls.Total)
		}
		if ls.PositiveTotal > 0 {
			ls.DetectionRatePct = round1(float64(ls.PositiveDetected) * 100.0 / float64(ls.PositiveTotal))
		} else {
			ls.DetectionRatePct = 100.0
		}
		if ls.BenignTotal > 0 {
			fp := ls.BenignTotal - ls.BenignClean
			if ls.MissingToolCount > 0 {
				fp = 0
			}
			ls.FalsePositivePct = round1(float64(fp) * 100.0 / float64(ls.BenignTotal))
		}
		stats = append(stats, *ls)
	}
	sc.LayerStats = stats
	sc.Grade = schema.GradeScorecard(sc.DetectionRatePct, sc.FalsePositiveRatePct, sc.ToolMissingCount+sc.ToolErrorCount)
	return sc
}

func countBenignMissingOrError(results []schema.ScenarioOutcome) int {
	n := 0
	for _, r := range results {
		if r.Mode == schema.ModeBenignControl && (r.Status == schema.StatusToolMissing || r.Status == schema.StatusToolError) {
			n++
		}
	}
	return n
}

func mergeUniqueSorted(a, b []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			up := strings.ToUpper(strings.TrimSpace(item))
			if up != "" && !seen[up] {
				seen[up] = true
				out = append(out, up)
			}
		}
	}
	slices.Sort(out)
	return out
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func formatOrNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
