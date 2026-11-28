package mcphub

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/verifier"
)

func mockResolver(binary, _ string) (string, bool) {
	return "/mock/" + binary, true
}

func mockExec(_ context.Context, binary string, _ ...string) verifier.ExecResult {
	switch filepath.Base(binary) {
	case "raksa-netguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"NET-SCAN-001"},{"rule_id":"NET-BRUTE-002"},{"rule_id":"NET-BEACON-003"},{"rule_id":"NET-FLOOD-004"},{"rule_id":"NET-POL-001"}]}`)}
	case "raksa-hostguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"HOST-SSH-001"},{"rule_id":"HOST-CNT-001"},{"rule_id":"HOST-SYS-003"},{"rule_id":"HOST-MAC-002"}]}`)}
	case "raksa-webshield":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"WEB-SQLI-001"},{"rule_id":"WEB-XSS-001"},{"rule_id":"WEB-TRAV-001"},{"rule_id":"WEB-SSRF-001"},{"rule_id":"WEB-HDR-001"},{"rule_id":"WEB-CONF-001"}]}`)}
	case "raksa-pipeguard":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"PG-SEC-001"},{"rule_id":"PG-CICD-001"},{"rule_id":"PG-CICD-005"},{"rule_id":"PG-K8S-001"},{"rule_id":"PG-TF-001"}]}`)}
	case "raksa-iocscan":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"IOC-102"},{"rule_id":"IOC-001"},{"rule_id":"IOC-301"},{"rule_id":"IOC-401"}]}`)}
	case "raksa-siem":
		return verifier.ExecResult{Stdout: []byte(`{"alerts":[{"rule_id":"SIEM-101"},{"rule_id":"SIEM-301"},{"rule_id":"SIEM-302"},{"rule_id":"SIEM-501"}]}`)}
	case "raksa":
		return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"POSTURE-EXPOSURE"},{"rule_id":"WAIVER-EXPIRED"}]}`)}
	default:
		return verifier.ExecResult{ExitCode: 1, Stderr: "unknown mock binary"}
	}
}

func TestServeInitializeListAndAll10Tools(t *testing.T) {
	defs := ToolDefinitions()
	if len(defs) != 12 {
		t.Fatalf("ToolDefinitions() = %d tools, want 12", len(defs))
	}

	histPath := filepath.Join(t.TempDir(), "sim-runs.ndjson")
	hub := New(Config{
		HistoryPath: histPath,
		Resolver:    mockResolver,
		Exec:        mockExec,
	})

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ancalagon_doctor","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ancalagon_list_scenarios","arguments":{"layer":"l4"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ancalagon_describe_scenario","arguments":{"scenario_id":"ANC-L4-001"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ancalagon_check_scope","arguments":{"target":"http://169.254.169.254/latest/meta-data"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ancalagon_run_scenario","arguments":{"scenario_id":"ANC-L4-001"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ancalagon_run_campaign","arguments":{"campaign":"quick"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ancalagon_verify_raksa","arguments":{"campaign":"l4"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ancalagon_scorecard","arguments":{"format":"markdown"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ancalagon_gap_report","arguments":{"format":"json"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ancalagon_verify_history","arguments":{"limit":5}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ancalagon_attack_matrix","arguments":{"format":"navigator"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"ancalagon_export_sarif","arguments":{}}}`,
	}

	var out bytes.Buffer
	if err := hub.Serve(context.Background(), strings.NewReader(strings.Join(requests, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 15 responses (notifications/initialized omits response)
	if len(lines) != 15 {
		t.Fatalf("got %d JSON-RPC responses, want 15\noutput:\n%s", len(lines), out.String())
	}

	for idx, line := range lines {
		var resp struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *rpcError       `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("line %d invalid json: %v", idx, err)
		}
		if resp.Error != nil {
			t.Fatalf("line %d unexpected rpc error: %+v", idx, resp.Error)
		}
	}

	// Verify scope check blocked AWS IMDS (id=7, response index 6), history recorded seq=1 (id=13, response index 12),
	// attack_matrix returned Navigator layer (id=14, response index 13), and export_sarif returned SARIF 2.1.0 (id=15, response index 14).
	if !strings.Contains(lines[6], `"allowed":false`) {
		t.Fatalf("expected IMDS check_scope to be blocked, got: %s", lines[6])
	}
	if !strings.Contains(lines[12], `"verified":true`) || !strings.Contains(lines[12], `"entries":1`) {
		t.Fatalf("expected verified history entry=1, got: %s", lines[12])
	}
	if !strings.Contains(lines[13], `"enterprise-attack"`) {
		t.Fatalf("expected navigator enterprise-attack payload, got: %s", lines[13])
	}
	if !strings.Contains(lines[14], `"2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0 payload, got: %s", lines[14])
	}
}

func TestServeRejectsOversizedLine(t *testing.T) {
	hub := New(Config{HistoryPath: filepath.Join(t.TempDir(), "runs.ndjson")})
	huge := strings.Repeat("a", MaxLineBytes+128) + "\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"

	var out bytes.Buffer
	if err := hub.Serve(context.Background(), strings.NewReader(huge), &out); err != nil {
		t.Fatalf("Serve returned err: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses (oversized error + valid ping), got %d", len(lines))
	}
	if !strings.Contains(lines[0], "maximum line size") {
		t.Fatalf("expected max line size error on line 0, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":1`) {
		t.Fatalf("expected loop recovery for subsequent ping, got: %s", lines[1])
	}
}
