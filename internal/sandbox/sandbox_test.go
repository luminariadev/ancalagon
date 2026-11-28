package sandbox

import (
	"net/http"
	"os"
	"testing"
)

func TestSandboxLifecycleAndCleanup(t *testing.T) {
	env, err := New("anc-test-")
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	root := env.RootDir

	prep, err := Prepare(env, "synth_zip_slip")
	if err != nil {
		t.Fatalf("Prepare synth_zip_slip: %v", err)
	}
	if _, err := os.Stat(prep.TargetPath); err != nil {
		t.Fatalf("expected sandbox dir to exist: %v", err)
	}

	if !env.Cleanup() {
		t.Fatalf("expected sandbox.Cleanup to return true")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("expected sandbox root %q deleted after Cleanup", root)
	}
}

func TestLoopbackHTTPServer(t *testing.T) {
	env, err := New("anc-http-")
	if err != nil {
		t.Fatal(err)
	}
	defer env.Cleanup()

	prep, err := Prepare(env, "synth_hardened_http_server")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(prep.HTTPURL)
	if err != nil {
		t.Fatalf("GET loopback server: %v", err)
	}
	resp.Body.Close()
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("expected hardened CSP header on loopback server")
	}
}
