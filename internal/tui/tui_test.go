package tui

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminariadev/ancalagon/internal/verifier"
)

func TestTUISimpleProCommandsAndNoColor(t *testing.T) {
	mockRes := func(bin, _ string) (string, bool) { return "/mock/" + bin, true }
	mockExec := func(_ context.Context, binary string, _ ...string) verifier.ExecResult {
		switch filepath.Base(binary) {
		case "raksa-netguard":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"NET-101"}]}`)}
		case "raksa-hostguard":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"HOST-101"},{"rule_id":"HOST-102"}]}`)}
		case "raksa-webshield":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"WEB-302"}]}`)}
		case "raksa-pipeguard":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"PIPE-001"}]}`)}
		case "raksa-iocscan":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"IOC-102"}]}`)}
		case "raksa-siem":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"SIEM-001"},{"rule_id":"SIEM-002"}]}`)}
		case "raksa":
			return verifier.ExecResult{Stdout: []byte(`{"findings":[{"rule_id":"NET-001"},{"rule_id":"HOST-101"},{"rule_id":"PIPE-001"}]}`)}
		default:
			return verifier.ExecResult{Stdout: []byte(`{}`)}
		}
	}

	input := strings.Join([]string{
		"/doctor",
		"/matrix",
		"/gaps",
		"/ask summarize posture",
		"/pro",
		"/history",
		"/simple",
		"/quit",
	}, "\n") + "\n"

	var out bytes.Buffer
	err := Run(context.Background(), Options{
		HistoryPath: filepath.Join(t.TempDir(), "runs.ndjson"),
		NoColor:     true,
		Resolver:    mockRes,
		Exec:        mockExec,
	}, strings.NewReader(input), &out)
	if err != nil {
		t.Fatalf("tui.Run failed: %v", err)
	}

	text := out.String()
	if strings.Contains(text, "\x1b[") {
		t.Fatal("NoColor=true leaked ANSI escape sequence")
	}
	for _, want := range []string{
		"Simple Quick Menu",
		"Ancalagon Doctor (Raksa Readiness: 7/7 ready)",
		"Ancalagon MITRE ATT&CK Matrix",
		"Read-Only Purple Advisor (local)",
		"Pro Purple Workbench Menu",
		"SHA-256 Hash-Chained BAS Ledger",
		"Exiting ancalagon interactive workbench.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing expected section %q in TUI output:\n%s", want, text)
		}
	}
}
