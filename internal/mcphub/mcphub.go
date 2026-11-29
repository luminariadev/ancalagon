// Package mcphub implements Ancalagon's stdio JSON-RPC 2.0 Model Context Protocol (MCP) server,
// exposing 14 safe-by-design BAS & closed-loop Raksa verification tools.
package mcphub

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/luminariadev/ancalagon/internal/advisor"
	"github.com/luminariadev/ancalagon/internal/report"
	"github.com/luminariadev/ancalagon/internal/safety"
	"github.com/luminariadev/ancalagon/internal/scenarios"
	"github.com/luminariadev/ancalagon/internal/schema"
	"github.com/luminariadev/ancalagon/internal/store"
	"github.com/luminariadev/ancalagon/internal/verifier"
)

const (
	// MaxLineBytes caps incoming JSON-RPC messages at 2 MiB to prevent unbounded allocations.
	MaxLineBytes = 2 * 1024 * 1024
	// DefaultProtocolVersion matches standard MCP 2025-03-26 negotiation.
	DefaultProtocolVersion = "2025-03-26"
)

// Config configures binary resolution, history persistence, and testable subprocess injection.
type Config struct {
	BinDir      string
	HistoryPath string
	CustomPath  string
	Concurrency int
	Timeout     time.Duration
	Resolver    verifier.BinaryResolver
	Exec        verifier.CommandRunner
}

// Hub hosts the stateful stdio MCP JSON-RPC 2.0 server and caches the latest Scorecard.
type Hub struct {
	cfg           Config
	mu            sync.Mutex
	lastScorecard *schema.Scorecard
}

// New constructs a Hub with safe defaults.
func New(cfg Config) *Hub {
	if strings.TrimSpace(cfg.HistoryPath) == "" {
		cfg.HistoryPath = store.DefaultHistoryPath()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	return &Hub{cfg: cfg}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content           []textContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}

// Serve runs the bounded line-delimited JSON-RPC 2.0 loop over r and writes replies to w.
func (h *Hub) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex

	writeResp := func(resp rpcResponse) error {
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = w.Write(append(raw, '\n'))
		return err
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, tooLarge, err := readBoundedLine(br, MaxLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if tooLarge {
			if werr := writeResp(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "request exceeds 2 MiB maximum line size"},
			}); werr != nil {
				return werr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			var req rpcRequest
			if uerr := json.Unmarshal([]byte(trimmed), &req); uerr != nil {
				if werr := writeResp(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32700, Message: "invalid JSON payload"},
				}); werr != nil {
					return werr
				}
			} else if resp, hasResp := h.handleRequest(ctx, req); hasResp {
				if werr := writeResp(resp); werr != nil {
					return werr
				}
			}
		}

		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func readBoundedLine(br *bufio.Reader, limit int) (string, bool, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > limit {
				// Drain remaining bytes of oversized line before returning cleanly.
				for isPrefix && err == nil {
					_, isPrefix, err = br.ReadLine()
				}
				return "", true, err
			}
			buf = append(buf, frag...)
		}
		if !isPrefix {
			return string(buf), false, err
		}
		if err != nil {
			return string(buf), false, err
		}
	}
}

func (h *Hub) handleRequest(ctx context.Context, req rpcRequest) (rpcResponse, bool) {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "jsonrpc version must be 2.0"},
		}, true
	}

	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		proto := strings.TrimSpace(initParams.ProtocolVersion)
		if proto == "" {
			proto = DefaultProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    schema.ToolName,
					"version": schema.Version,
				},
			},
		}, true

	case "notifications/initialized", "initialized":
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "ping":
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": ToolDefinitions(),
			},
		}, true

	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call parameters"},
			}, true
		}
		res := h.DispatchTool(ctx, p.Name, p.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}, true

	default:
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

// ToolDefinitions returns all 14 Ancalagon MCP tools exposed over JSON-RPC.
func ToolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "ancalagon_doctor",
			Description: "Inspect readiness, binary path, version, and SHA-256 of Raksa L1-L7 defense binaries.",
			InputSchema: objectSchema(map[string]any{
				"bin_dir": stringProp("Optional directory containing compiled Raksa L1-L7 binaries."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_list_scenarios",
			Description: "List embedded and optional custom non-destructive BAS scenarios across L1-L7.",
			InputSchema: objectSchema(map[string]any{
				"layer":       stringProp("Optional layer filter (l1..l7 or Raksa tool name)."),
				"mode":        stringProp("Optional mode filter: positive or benign_control."),
				"query":       stringProp("Optional keyword search across ID, name, MITRE ATT&CK, tags, or description."),
				"custom_path": stringProp("Optional local YAML file or directory of custom scenarios."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_describe_scenario",
			Description: "Return complete details, safety rationale, MITRE mapping, and expected rules for one scenario.",
			InputSchema: objectSchemaRequired(map[string]any{
				"scenario_id": stringProp("Scenario identifier such as ANC-L1-001 or ANC-L4-002."),
				"custom_path": stringProp("Optional local YAML file or directory of custom scenarios."),
			}, "scenario_id"),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_check_scope",
			Description: "Validate whether a URL or local path is permitted under Ancalagon's fail-closed safety guardrails.",
			InputSchema: objectSchemaRequired(map[string]any{
				"target":    stringProp("Loopback HTTP URL or local sandbox path to evaluate."),
				"allow_lab": boolProp("Allow private RFC1918 lab ranges (cloud metadata and public hosts remain blocked)."),
			}, "target"),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_run_scenario",
			Description: "Run one authorized BAS scenario in an ephemeral sandbox and verify Raksa L1-L7 detection.",
			InputSchema: objectSchemaRequired(map[string]any{
				"scenario_id":  stringProp("Scenario identifier to execute."),
				"bin_dir":      stringProp("Optional directory containing Raksa binaries."),
				"custom_path":  stringProp("Optional custom scenario YAML path."),
				"save_history": boolProp("Persist Scorecard summary into the SHA-256 hash-chained history store."),
			}, "scenario_id"),
			Annotations: toolAnnotations{
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_run_campaign",
			Description: "Run an isolated BAS campaign (full, quick, web-waf, devsecops, host, killchain, benign, or l1..l7) and grade Raksa telemetry.",
			InputSchema: objectSchema(map[string]any{
				"campaign":     stringProp("Campaign preset or layer name (default: quick)."),
				"bin_dir":      stringProp("Optional directory containing Raksa binaries."),
				"custom_path":  stringProp("Optional custom scenario YAML path."),
				"concurrency":  intProp("Worker count (1-8, default 4)."),
				"save_history": boolProp("Persist Scorecard into the SHA-256 hash-chained store (default: false)."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_verify_raksa",
			Description: "Execute closed-loop BAS verification against the full Raksa L1-L7 suite and append the hash-chained run record.",
			InputSchema: objectSchema(map[string]any{
				"campaign":     stringProp("Campaign preset or layer (default: full)."),
				"bin_dir":      stringProp("Optional directory containing Raksa binaries."),
				"custom_path":  stringProp("Optional custom scenario YAML path."),
				"concurrency":  intProp("Worker count (1-8, default 4)."),
				"save_history": boolProp("Persist run record into hash-chained ledger (default: true)."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    false,
				DestructiveHint: false,
				IdempotentHint:  false,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_scorecard",
			Description: "Render the latest BAS Scorecard in json, markdown, or table format (optionally running quick if empty).",
			InputSchema: objectSchema(map[string]any{
				"format":       stringProp("Output format: json, markdown, or table (default: json)."),
				"run_if_empty": boolProp("Run quick campaign automatically if no Scorecard is cached yet."),
				"bin_dir":      stringProp("Optional directory containing Raksa binaries if run_if_empty triggers."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_gap_report",
			Description: "Return structured detection gaps (BLIND_SPOT, FALSE_POSITIVE, SLOW_DETECTION, TOOL_MISSING) mapped to target Raksa repos.",
			InputSchema: objectSchema(map[string]any{
				"campaign": stringProp("Optional campaign to execute if no Scorecard is cached yet."),
				"bin_dir":  stringProp("Optional directory containing Raksa binaries if campaign runs."),
				"format":   stringProp("Output format: json, markdown, or table (default: json)."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_verify_history",
			Description: "Verify SHA-256 prev_hash/entry_hash integrity of the BAS simulation ledger and list recent runs.",
			InputSchema: objectSchema(map[string]any{
				"history_path": stringProp("Optional path to sim-runs.ndjson (defaults to ~/.ancalagon/sim-runs.ndjson)."),
				"limit":        intProp("Maximum recent runs to return (default: 10)."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_attack_matrix",
			Description: "Build MITRE ATT&CK technique coverage matrix (table, json, markdown, or Navigator v4.5 layer JSON) joined with active verification outcomes.",
			InputSchema: objectSchema(map[string]any{
				"format":               stringProp("Output format: json, table, markdown, or navigator (default: json)."),
				"custom_path":          stringProp("Optional local YAML file or directory of custom scenarios."),
				"use_cached_scorecard": boolProp("Overlay cached verification status onto techniques (default: true)."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_export_sarif",
			Description: "Export BAS verification gaps and findings as OASIS SARIF 2.1.0 JSON for GitHub Code Scanning and L7 orchestrators.",
			InputSchema: objectSchema(map[string]any{
				"campaign":    stringProp("Optional campaign preset to run if no Scorecard is cached yet (default: quick)."),
				"bin_dir":     stringProp("Optional directory containing compiled Raksa binaries."),
				"custom_path": stringProp("Optional custom scenario YAML path."),
			}),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:        "ancalagon_advisor_ask",
			Description: "Ask Ancalagon's strictly read-only Purple Advisor (Offline, Ollama, or BYOK) grounded in live Scorecard and ATT&CK diagnostics.",
			InputSchema: objectSchemaRequired(map[string]any{
				"prompt":   stringProp("Question about active BAS Scorecard, Raksa gaps, or ATT&CK coverage."),
				"mode":     stringProp("Advisor provider mode: local (default), ollama, or byok."),
				"model":    stringProp("Optional model override for ollama/byok."),
				"endpoint": stringProp("Optional http/https endpoint override for ollama/byok."),
			}, "prompt"),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   true,
			},
		},
		{
			Name:        "ancalagon_diff_scorecards",
			Description: "Compare a baseline Scorecard JSON file against a head Scorecard JSON file (or active cached Scorecard) to spot regressions.",
			InputSchema: objectSchemaRequired(map[string]any{
				"base_path": stringProp("Path to baseline JSON Scorecard file."),
				"head_path": stringProp("Optional path to head JSON Scorecard file (defaults to active cached Scorecard)."),
				"format":    stringProp("Output format: json (default), markdown, or table."),
			}, "base_path"),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
	}
}

// DispatchTool executes one named MCP tool safely without throwing panics.
func (h *Hub) DispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) callToolResult {
	switch strings.TrimSpace(name) {
	case "ancalagon_doctor":
		return h.toolDoctor(ctx, rawArgs)
	case "ancalagon_list_scenarios":
		return h.toolListScenarios(rawArgs)
	case "ancalagon_describe_scenario":
		return h.toolDescribeScenario(rawArgs)
	case "ancalagon_check_scope":
		return h.toolCheckScope(rawArgs)
	case "ancalagon_run_scenario":
		return h.toolRunScenario(ctx, rawArgs)
	case "ancalagon_run_campaign":
		return h.toolRunCampaign(ctx, rawArgs)
	case "ancalagon_verify_raksa":
		return h.toolVerifyRaksa(ctx, rawArgs)
	case "ancalagon_scorecard":
		return h.toolScorecard(ctx, rawArgs)
	case "ancalagon_gap_report":
		return h.toolGapReport(ctx, rawArgs)
	case "ancalagon_verify_history":
		return h.toolVerifyHistory(rawArgs)
	case "ancalagon_attack_matrix":
		return h.toolAttackMatrix(rawArgs)
	case "ancalagon_export_sarif":
		return h.toolExportSARIF(ctx, rawArgs)
	case "ancalagon_advisor_ask":
		return h.toolAdvisorAsk(ctx, rawArgs)
	case "ancalagon_diff_scorecards":
		return h.toolDiffScorecards(rawArgs)
	default:
		return errToolResult(fmt.Sprintf("unknown MCP tool %q", name))
	}
}

func (h *Hub) toolDoctor(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		BinDir string `json:"bin_dir"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	binDir := coalesceStr(args.BinDir, h.cfg.BinDir)
	statuses := verifier.Doctor(ctx, binDir, h.cfg.Resolver, h.cfg.Exec)
	ready := 0
	for _, s := range statuses {
		if s.Status == "ready" {
			ready++
		}
	}
	return okToolResult(fmt.Sprintf("Raksa readiness: %d/%d binaries ready", ready, len(statuses)), map[string]any{
		"ready_count": ready,
		"total":       len(statuses),
		"tools":       statuses,
	})
}

func (h *Hub) toolListScenarios(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Layer      string `json:"layer"`
		Mode       string `json:"mode"`
		Query      string `json:"query"`
		CustomPath string `json:"custom_path"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	all, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	filtered := scenarios.Filter(all, args.Layer, args.Mode, args.Query)
	return okToolResult(fmt.Sprintf("Matched %d of %d scenarios", len(filtered), len(all)), map[string]any{
		"count":     len(filtered),
		"scenarios": filtered,
	})
}

func (h *Hub) toolDescribeScenario(rawArgs json.RawMessage) callToolResult {
	var args struct {
		ScenarioID string `json:"scenario_id"`
		CustomPath string `json:"custom_path"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	if strings.TrimSpace(args.ScenarioID) == "" {
		return errToolResult("scenario_id is required")
	}
	all, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	sc, ok := scenarios.FindByID(all, args.ScenarioID)
	if !ok {
		return errToolResult(fmt.Sprintf("scenario %q not found", args.ScenarioID))
	}
	return okToolResult(fmt.Sprintf("%s (%s / %s): %s", sc.ID, strings.ToUpper(sc.Layer), sc.MitreAttack, sc.Name), sc)
}

func (h *Hub) toolCheckScope(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Target   string `json:"target"`
		AllowLab bool   `json:"allow_lab"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	if strings.TrimSpace(args.Target) == "" {
		return errToolResult("target is required")
	}
	res := safety.CheckScope(args.Target, args.AllowLab)
	status := "ALLOWED"
	if !res.Allowed {
		status = "BLOCKED"
	}
	return okToolResult(fmt.Sprintf("[%s] %s (%s): %s", status, res.Target, res.Kind, res.Reason), res)
}

func (h *Hub) toolRunScenario(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		ScenarioID  string `json:"scenario_id"`
		BinDir      string `json:"bin_dir"`
		CustomPath  string `json:"custom_path"`
		SaveHistory bool   `json:"save_history"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	if strings.TrimSpace(args.ScenarioID) == "" {
		return errToolResult("scenario_id is required")
	}
	all, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	sc, ok := scenarios.FindByID(all, args.ScenarioID)
	if !ok {
		return errToolResult(fmt.Sprintf("scenario %q not found", args.ScenarioID))
	}
	return h.executeAndCache(ctx, "scenario:"+sc.ID, []schema.Scenario{sc}, args.BinDir, 1, args.SaveHistory)
}

func (h *Hub) toolRunCampaign(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Campaign    string `json:"campaign"`
		BinDir      string `json:"bin_dir"`
		CustomPath  string `json:"custom_path"`
		Concurrency int    `json:"concurrency"`
		SaveHistory bool   `json:"save_history"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	campaign := coalesceStr(args.Campaign, "quick")
	all, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	selected, err := scenarios.ResolveCampaign(all, campaign)
	if err != nil {
		return errToolResult(err.Error())
	}
	return h.executeAndCache(ctx, campaign, selected, args.BinDir, args.Concurrency, args.SaveHistory)
}

func (h *Hub) toolVerifyRaksa(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Campaign    string `json:"campaign"`
		BinDir      string `json:"bin_dir"`
		CustomPath  string `json:"custom_path"`
		Concurrency int    `json:"concurrency"`
		SaveHistory *bool  `json:"save_history"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	campaign := coalesceStr(args.Campaign, "full")
	saveHistory := true
	if args.SaveHistory != nil {
		saveHistory = *args.SaveHistory
	}
	all, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	selected, err := scenarios.ResolveCampaign(all, campaign)
	if err != nil {
		return errToolResult(err.Error())
	}
	return h.executeAndCache(ctx, campaign, selected, args.BinDir, args.Concurrency, saveHistory)
}

func (h *Hub) toolScorecard(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Format     string `json:"format"`
		RunIfEmpty bool   `json:"run_if_empty"`
		BinDir     string `json:"bin_dir"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	fmtKind, err := report.ParseFormat(coalesceStr(args.Format, "json"))
	if err != nil {
		return errToolResult(err.Error())
	}
	card, ok := h.cachedScorecard()
	if !ok {
		if !args.RunIfEmpty {
			return errToolResult("no scorecard cached yet; call ancalagon_verify_raksa or ancalagon_run_campaign first (or pass run_if_empty=true)")
		}
		all, lerr := h.loadScenarioPool("")
		if lerr != nil {
			return errToolResult(lerr.Error())
		}
		selected, cerr := scenarios.ResolveCampaign(all, "quick")
		if cerr != nil {
			return errToolResult(cerr.Error())
		}
		res := h.executeAndCache(ctx, "quick", selected, args.BinDir, h.cfg.Concurrency, false)
		if res.IsError {
			return res
		}
		card, _ = h.cachedScorecard()
	}

	rendered, err := report.Render(card, fmtKind, true)
	if err != nil {
		return errToolResult(err.Error())
	}
	return callToolResult{
		Content:           []textContent{{Type: "text", Text: string(rendered)}},
		StructuredContent: card,
	}
}

func (h *Hub) toolGapReport(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Campaign string `json:"campaign"`
		BinDir   string `json:"bin_dir"`
		Format   string `json:"format"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	fmtKind, err := report.ParseFormat(coalesceStr(args.Format, "json"))
	if err != nil {
		return errToolResult(err.Error())
	}
	card, ok := h.cachedScorecard()
	if !ok || strings.TrimSpace(args.Campaign) != "" {
		campaign := coalesceStr(args.Campaign, "quick")
		all, lerr := h.loadScenarioPool("")
		if lerr != nil {
			return errToolResult(lerr.Error())
		}
		selected, cerr := scenarios.ResolveCampaign(all, campaign)
		if cerr != nil {
			return errToolResult(cerr.Error())
		}
		res := h.executeAndCache(ctx, campaign, selected, args.BinDir, h.cfg.Concurrency, false)
		if res.IsError {
			return res
		}
		card, _ = h.cachedScorecard()
	}
	rendered, err := report.RenderGaps(card, fmtKind, true)
	if err != nil {
		return errToolResult(err.Error())
	}
	return callToolResult{
		Content: []textContent{{Type: "text", Text: string(rendered)}},
		StructuredContent: map[string]any{
			"campaign":  card.Campaign,
			"grade":     card.Grade,
			"gap_count": card.GapCount,
			"gaps":      card.Gaps,
		},
	}
}

func (h *Hub) toolVerifyHistory(rawArgs json.RawMessage) callToolResult {
	var args struct {
		HistoryPath string `json:"history_path"`
		Limit       int    `json:"limit"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 10
	}
	histPath := coalesceStr(args.HistoryPath, h.cfg.HistoryPath)
	st := store.Open(histPath)
	count, verified, reason, err := st.VerifyChain()
	if err != nil {
		return errToolResult(err.Error())
	}
	entries, err := st.List(limit)
	if err != nil {
		return errToolResult(err.Error())
	}
	return okToolResult(fmt.Sprintf("Ledger %s: entries=%d verified=%t (%s)", histPath, count, verified, reason), map[string]any{
		"history_path": histPath,
		"entries":      count,
		"verified":     verified,
		"reason":       reason,
		"recent_runs":  entries,
	})
}

func (h *Hub) toolAttackMatrix(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Format             string `json:"format"`
		CustomPath         string `json:"custom_path"`
		UseCachedScorecard *bool  `json:"use_cached_scorecard"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	pool, err := h.loadScenarioPool(args.CustomPath)
	if err != nil {
		return errToolResult(err.Error())
	}
	useCached := true
	if args.UseCachedScorecard != nil {
		useCached = *args.UseCachedScorecard
	}
	var cardPtr *schema.Scorecard
	if useCached {
		if card, ok := h.cachedScorecard(); ok {
			cardPtr = &card
		}
	}
	mat := report.BuildAttackMatrix(pool, cardPtr)
	fmtStr := coalesceStr(args.Format, "json")
	rendered, err := report.RenderAttackMatrix(mat, fmtStr, true)
	if err != nil {
		return errToolResult(err.Error())
	}
	var structured any = mat
	if strings.EqualFold(fmtStr, "navigator") || strings.EqualFold(fmtStr, "nav") {
		var navObj map[string]any
		if jerr := json.Unmarshal(rendered, &navObj); jerr == nil {
			structured = navObj
		}
	}
	return callToolResult{
		Content:           []textContent{{Type: "text", Text: string(rendered)}},
		StructuredContent: structured,
	}
}

func (h *Hub) toolExportSARIF(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Campaign   string `json:"campaign"`
		BinDir     string `json:"bin_dir"`
		CustomPath string `json:"custom_path"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	card, ok := h.cachedScorecard()
	if !ok || strings.TrimSpace(args.Campaign) != "" {
		campaign := coalesceStr(args.Campaign, "quick")
		pool, lerr := h.loadScenarioPool(args.CustomPath)
		if lerr != nil {
			return errToolResult(lerr.Error())
		}
		selected, cerr := scenarios.ResolveCampaign(pool, campaign)
		if cerr != nil {
			return errToolResult(cerr.Error())
		}
		res := h.executeAndCache(ctx, campaign, selected, args.BinDir, h.cfg.Concurrency, false)
		if res.IsError {
			return res
		}
		card, _ = h.cachedScorecard()
	}
	sarifBytes, err := report.Render(card, report.FormatSARIF, true)
	if err != nil {
		return errToolResult(err.Error())
	}
	var sarifObj map[string]any
	_ = json.Unmarshal(sarifBytes, &sarifObj)
	return callToolResult{
		Content:           []textContent{{Type: "text", Text: string(sarifBytes)}},
		StructuredContent: sarifObj,
	}
}

func (h *Hub) toolAdvisorAsk(ctx context.Context, rawArgs json.RawMessage) callToolResult {
	var args struct {
		Prompt   string `json:"prompt"`
		Mode     string `json:"mode"`
		Model    string `json:"model"`
		Endpoint string `json:"endpoint"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	card, ok := h.cachedScorecard()
	if !ok {
		card = schema.Scorecard{
			SchemaVersion: schema.SchemaVersion,
			Tool:          schema.ToolName,
			Version:       schema.Version,
			Campaign:      "baseline",
			Grade:         "-",
		}
	}
	resp, err := advisor.Ask(ctx, advisor.ChatRequest{
		Prompt:   args.Prompt,
		Mode:     args.Mode,
		Model:    args.Model,
		Endpoint: args.Endpoint,
	}, advisor.InputContext{
		Scorecard:   card,
		HasRun:      ok,
		BinDir:      h.cfg.BinDir,
		CustomPath:  h.cfg.CustomPath,
		HistoryPath: h.cfg.HistoryPath,
		Resolver:    h.cfg.Resolver,
		Exec:        h.cfg.Exec,
	})
	if err != nil {
		return errToolResult(err.Error())
	}
	return okToolResult(resp.Reply, resp)
}

func (h *Hub) toolDiffScorecards(rawArgs json.RawMessage) callToolResult {
	var args struct {
		BasePath string `json:"base_path"`
		HeadPath string `json:"head_path"`
		Format   string `json:"format"`
	}
	if err := decodeArgs(rawArgs, &args); err != nil {
		return errToolResult(err.Error())
	}
	if strings.TrimSpace(args.BasePath) == "" {
		return errToolResult("base_path is required")
	}
	baseRaw, err := os.ReadFile(args.BasePath)
	if err != nil {
		return errToolResult(fmt.Sprintf("read base_path: %v", err))
	}
	var baseCard schema.Scorecard
	if err := json.Unmarshal(baseRaw, &baseCard); err != nil {
		return errToolResult(fmt.Sprintf("parse base_path json: %v", err))
	}

	var headCard schema.Scorecard
	if strings.TrimSpace(args.HeadPath) != "" {
		headRaw, herr := os.ReadFile(args.HeadPath)
		if herr != nil {
			return errToolResult(fmt.Sprintf("read head_path: %v", herr))
		}
		if herr := json.Unmarshal(headRaw, &headCard); herr != nil {
			return errToolResult(fmt.Sprintf("parse head_path json: %v", herr))
		}
	} else {
		cached, ok := h.cachedScorecard()
		if !ok {
			return errToolResult("no head_path supplied and no scorecard cached yet; call ancalagon_verify_raksa or pass head_path")
		}
		headCard = cached
	}

	fmtKind, err := report.ParseFormat(coalesceStr(args.Format, "json"))
	if err != nil {
		return errToolResult(err.Error())
	}
	diff := report.DiffScorecards(baseCard, headCard)
	rendered, err := report.RenderDiff(diff, fmtKind, true)
	if err != nil {
		return errToolResult(err.Error())
	}
	return callToolResult{
		Content:           []textContent{{Type: "text", Text: string(rendered)}},
		StructuredContent: diff,
	}
}

func (h *Hub) executeAndCache(ctx context.Context, campaign string, selected []schema.Scenario, binDir string, concurrency int, saveHistory bool) callToolResult {
	conc := concurrency
	if conc <= 0 {
		conc = h.cfg.Concurrency
	}
	card, err := verifier.RunCampaign(ctx, verifier.Options{
		Campaign:    campaign,
		Scenarios:   selected,
		BinDir:      coalesceStr(binDir, h.cfg.BinDir),
		Concurrency: conc,
		Timeout:     h.cfg.Timeout,
		Resolver:    h.cfg.Resolver,
		Exec:        h.cfg.Exec,
	})
	if err != nil {
		return errToolResult(err.Error())
	}

	h.mu.Lock()
	copyCard := card
	h.lastScorecard = &copyCard
	h.mu.Unlock()

	var historyNote string
	if saveHistory {
		st := store.Open(h.cfg.HistoryPath)
		entry, herr := st.Append(card)
		if herr != nil {
			return errToolResult(fmt.Sprintf("campaign finished (grade %s) but failed saving history: %v", card.Grade, herr))
		}
		historyNote = fmt.Sprintf(" (ledger seq #%d)", entry.Seq)
	}

	summary := fmt.Sprintf("Campaign %s: Grade %s | Passed %d/%d | TPR %.1f%% | FPR %.1f%% | Gaps %d%s",
		card.Campaign, card.Grade, card.PassedCount, card.TotalScenarios,
		card.DetectionRatePct, card.FalsePositiveRatePct, card.GapCount, historyNote)
	return okToolResult(summary, card)
}

func (h *Hub) cachedScorecard() (schema.Scorecard, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lastScorecard == nil {
		return schema.Scorecard{}, false
	}
	return *h.lastScorecard, true
}

func (h *Hub) loadScenarioPool(customPath string) ([]schema.Scenario, error) {
	base, err := scenarios.LoadAll()
	if err != nil {
		return nil, err
	}
	cp := coalesceStr(customPath, h.cfg.CustomPath)
	if cp == "" {
		return base, nil
	}
	extra, err := scenarios.LoadFromFile(cp)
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

func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	return nil
}

func coalesceStr(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return strings.TrimSpace(primary)
	}
	return strings.TrimSpace(fallback)
}

func okToolResult(summary string, payload any) callToolResult {
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return errToolResult(err.Error())
	}
	text := summary + "\n\n" + string(raw)
	return callToolResult{
		Content:           []textContent{{Type: "text", Text: text}},
		StructuredContent: payload,
	}
}

func errToolResult(msg string) callToolResult {
	return callToolResult{
		Content: []textContent{{Type: "text", Text: "ERROR: " + msg}},
		IsError: true,
	}
}

func objectSchema(props map[string]any) map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": props,
	}
}

func objectSchemaRequired(props map[string]any, required ...string) map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": props,
		"required":   required,
	}
}

func stringProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
