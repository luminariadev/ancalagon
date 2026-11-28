package safety

import (
	"path/filepath"
	"testing"
)

func TestValidateSandboxPath(t *testing.T) {
	base := t.TempDir()

	p, err := ValidateSandboxPath(base, "sub/file.txt")
	if err != nil {
		t.Fatalf("expected valid sandbox path, got %v", err)
	}
	want := filepath.Join(base, "sub", "file.txt")
	if p != want {
		t.Fatalf("got %q want %q", p, want)
	}

	for _, bad := range []string{
		"",
		"../outside.txt",
		"sub/../../escape.txt",
		"/etc/passwd",
		"C:\\Windows\\System32\\cmd.exe",
	} {
		if _, err := ValidateSandboxPath(base, bad); err == nil {
			t.Fatalf("expected error for unsafe path %q", bad)
		}
	}
}

func TestValidateTargetURL(t *testing.T) {
	for _, okURL := range []string{
		"http://127.0.0.1:8080/healthz",
		"http://localhost:18789/",
		"http://[::1]:9090/",
	} {
		if err := ValidateTargetURL(okURL, false); err != nil {
			t.Fatalf("expected loopback URL %q allowed, got %v", okURL, err)
		}
	}

	for _, blocked := range []string{
		"https://example.com/",
		"http://8.8.8.8/",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/",
		"http://user:pass@127.0.0.1:8080/",
		"ftp://127.0.0.1/file",
		"http://10.0.0.5:8080/",
	} {
		if err := ValidateTargetURL(blocked, false); err == nil {
			t.Fatalf("expected target URL %q blocked by default", blocked)
		}
	}

	// Private lab allowed only when allowLab=true, never cloud metadata or public hosts.
	if err := ValidateTargetURL("http://192.168.10.20:8080/", true); err != nil {
		t.Fatalf("expected private lab IP permitted with allowLab=true, got %v", err)
	}
	if err := ValidateTargetURL("http://169.254.169.254/latest/meta-data/", true); err == nil {
		t.Fatalf("cloud metadata endpoint must remain permanently blocked")
	}
	if err := ValidateTargetURL("https://example.com/", true); err == nil {
		t.Fatalf("public domain must remain blocked even with allowLab=true")
	}
}

func TestCheckScope(t *testing.T) {
	if res := CheckScope("", false); res.Allowed {
		t.Fatalf("empty scope must fail closed")
	}
	if res := CheckScope("https://public.example.org", false); res.Allowed {
		t.Fatalf("public URL must fail closed")
	}
	if res := CheckScope("http://127.0.0.1:8787", false); !res.Allowed {
		t.Fatalf("loopback URL should pass scope check: %s", res.Reason)
	}
	if res := CheckScope("../escape", false); res.Allowed {
		t.Fatalf("traversal path must fail closed")
	}
}
