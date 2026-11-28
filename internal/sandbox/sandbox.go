// Package sandbox creates isolated, auto-cleaned ephemeral sandboxes and loopback
// HTTP test servers for non-destructive BAS scenarios.
package sandbox

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/luminariadev/ancalagon/internal/safety"
)

// Env represents one isolated ephemeral sandbox directory and optional loopback listener.
type Env struct {
	RootDir   string
	HTTPURL   string
	CloseHTTP func()
	mu        sync.Mutex
	cleaned   bool
}

// New creates a fresh isolated temp sandbox directory inside os.TempDir.
func New(prefix string) (*Env, error) {
	if prefix == "" {
		prefix = "ancalagon-sbx-"
	}
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return nil, fmt.Errorf("create temp sandbox: %w", err)
	}
	return &Env{RootDir: dir}, nil
}

// WriteFile writes content to a relative path inside the sandbox after enforcing path containment.
func (e *Env) WriteFile(rel string, data []byte, mode os.FileMode) (string, error) {
	if e == nil || e.RootDir == "" {
		return "", fmt.Errorf("sandbox uninitialized")
	}
	dst, err := safety.ValidateSandboxPath(e.RootDir, rel)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return "", fmt.Errorf("mkdir sandbox parent: %w", err)
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return "", fmt.Errorf("write sandbox file: %w", err)
	}
	return dst, nil
}

// StartLoopbackHTTP launches an ephemeral 127.0.0.1 HTTP server emitting the requested headers.
func (e *Env) StartLoopbackHTTP(headers map[string]string, body string) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen loopback HTTP: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		_, _ = w.Write([]byte(body))
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	url := "http://" + ln.Addr().String() + "/"
	if err := safety.ValidateTargetURL(url, false); err != nil {
		_ = srv.Close()
		return "", err
	}
	e.HTTPURL = url
	e.CloseHTTP = func() {
		_ = srv.Close()
	}
	return url, nil
}

// Cleanup closes any loopback listener, removes RootDir, and returns true if the directory is gone.
func (e *Env) Cleanup() bool {
	if e == nil {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.CloseHTTP != nil {
		e.CloseHTTP()
		e.CloseHTTP = nil
	}
	if e.RootDir != "" {
		_ = os.RemoveAll(e.RootDir)
	}
	_, err := os.Stat(e.RootDir)
	e.cleaned = os.IsNotExist(err)
	return e.cleaned
}
