// Package safety enforces fail-closed authorization boundaries, sandbox path
// containment, and loopback-only HTTP simulation locks.
package safety

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
)

// ScopeResult summarizes fail-closed scope authorization checks for CLI and MCP callers.
type ScopeResult struct {
	Target    string `json:"target"`
	Kind      string `json:"kind"` // url | path
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
	Guardrail string `json:"guardrail"`
}

// ValidateSandboxPath guarantees rel stays strictly inside baseDir without escaping via traversal or volume hops.
func ValidateSandboxPath(baseDir, rel string) (string, error) {
	cleanBase := filepath.Clean(strings.TrimSpace(baseDir))
	if cleanBase == "" || cleanBase == "." {
		return "", fmt.Errorf("sandbox base directory must be explicit")
	}
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", fmt.Errorf("relative sandbox path cannot be empty")
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") || strings.Contains(trimmed, ":") {
		return "", fmt.Errorf("absolute or drive-qualified path %q blocked by sandbox guard", rel)
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("null byte blocked in path")
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("parent directory traversal blocked in path %q", rel)
		}
	}

	joined := filepath.Clean(filepath.Join(cleanBase, trimmed))
	relBack, err := filepath.Rel(cleanBase, joined)
	if err != nil || relBack == ".." || strings.HasPrefix(relBack, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("resolved path %q escapes sandbox %q", joined, cleanBase)
	}
	return joined, nil
}

// ValidateTargetURL enforces loopback-only targets by default and unconditionally blocks cloud metadata endpoints.
func ValidateTargetURL(rawURL string, allowLab bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("target URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid target URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http/https permitted)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("embedded credentials in target URL blocked")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("empty hostname in target URL %q", rawURL)
	}

	if host == "metadata.google.internal" || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("cloud metadata / internal host %q is permanently blocked", host)
	}

	if ip := net.ParseIP(host); ip != nil {
		if isLinkLocalMetadataIP(ip) {
			return fmt.Errorf("link-local / cloud metadata IP %q is permanently blocked", host)
		}
		if ip.IsLoopback() {
			return nil
		}
		if allowLab && isPrivateLabIP(ip) {
			return nil
		}
		return fmt.Errorf("non-loopback IP %q blocked by fail-closed scope guard (loopback 127.0.0.1/::1 required by default)", host)
	}

	if host == "localhost" {
		return nil
	}
	if allowLab && (strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".test")) {
		return nil
	}
	return fmt.Errorf("external host %q blocked by fail-closed scope guard (only localhost/loopback permitted)", host)
}

// CheckScope evaluates whether an operator-supplied target (URL or local sandbox target) passes authorization checks.
func CheckScope(target string, allowLab bool) ScopeResult {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ScopeResult{
			Target:    target,
			Kind:      "unknown",
			Allowed:   false,
			Reason:    "empty target denied by fail-closed scope guard",
			Guardrail: "require explicit loopback URL or isolated sandbox path",
		}
	}
	if strings.Contains(trimmed, "://") {
		if err := ValidateTargetURL(trimmed, allowLab); err != nil {
			return ScopeResult{
				Target:    trimmed,
				Kind:      "url",
				Allowed:   false,
				Reason:    err.Error(),
				Guardrail: "loopback-only unless explicit non-metadata lab scope",
			}
		}
		return ScopeResult{
			Target:    trimmed,
			Kind:      "url",
			Allowed:   true,
			Reason:    "verified local/authorized lab target URL",
			Guardrail: "loopback/lab guard satisfied",
		}
	}

	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return ScopeResult{
				Target:    trimmed,
				Kind:      "path",
				Allowed:   false,
				Reason:    "directory traversal blocked in target path",
				Guardrail: "no parent traversal permitted",
			}
		}
	}
	return ScopeResult{
		Target:    trimmed,
		Kind:      "path",
		Allowed:   true,
		Reason:    "local path accepted for read-only verification / sandboxed evaluation",
		Guardrail: "sandbox path containment enforced at write time",
	}
}

func isLinkLocalMetadataIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		// 169.254.0.0/16
		return ip4[0] == 169 && ip4[1] == 254
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func isPrivateLabIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 10:
			return true
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			return true
		case ip4[0] == 192 && ip4[1] == 168:
			return true
		}
		return false
	}
	return ip.IsPrivate()
}
