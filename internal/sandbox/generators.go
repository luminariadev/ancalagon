package sandbox

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// PreparedTarget holds the resolved artifact paths/inputs generated inside a sandbox for one scenario.
type PreparedTarget struct {
	TargetPath string
	AuxPath    string
	InlineArg  string
	HTTPURL    string
	Baseline   string
}

// Prepare materializes safe synthetic fixtures, logs, configs, or loopback servers for sc.Action.
func Prepare(env *Env, action string) (PreparedTarget, error) {
	switch action {
	// --- Layer 1: Network Defense ---
	case "synth_ufw_vertical_scan":
		var b strings.Builder
		ports := []int{21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 8080}
		for i, p := range ports {
			fmt.Fprintf(&b, "Nov 28 10:00:%02d edge-fw kernel: [100.%d] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP SPT=%d DPT=%d SYN\n", i+1, i+1, 41000+i, p)
		}
		path, err := env.WriteFile("ufw_vertical.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_ufw_horizontal_sweep":
		var b strings.Builder
		for i := 1; i <= 10; i++ {
			fmt.Fprintf(&b, "Nov 28 10:01:%02d edge-fw kernel: [200.%d] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.55 DST=192.0.2.%d PROTO=TCP SPT=%d DPT=445 SYN\n", i, i, 10+i, 42000+i)
		}
		path, err := env.WriteFile("ufw_horizontal.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_ufw_burst":
		var b strings.Builder
		for i := 0; i < 30; i++ {
			fmt.Fprintf(&b, "Nov 28 10:02:%02d edge-fw kernel: [300.%d] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=192.0.2.10 PROTO=TCP SPT=%d DPT=443 SYN\n", 10+(i%5), i, 43000+i)
		}
		path, err := env.WriteFile("ufw_burst.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_ufw_distributed":
		var b strings.Builder
		for s := 1; s <= 9; s++ {
			for p := 0; p < 2; p++ {
				port := 8000 + (s-1)*2 + p
				fmt.Fprintf(&b, "Nov 28 10:03:%02d edge-fw kernel: [400.%d] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.%d DST=192.0.2.10 PROTO=TCP SPT=%d DPT=%d SYN\n", s+p, s*10+p, 100+s, 44000+s*10+p, port)
			}
		}
		path, err := env.WriteFile("ufw_distributed.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_insecure_net_policy":
		yml := `version: "1"
host_role: api-node
allowed_ports:
  - port: 23
    protocol: tcp
    service: telnet
    allowed_binds: ["0.0.0.0"]
  - port: 5432
    protocol: tcp
    service: postgresql
    allowed_binds: ["0.0.0.0"]
`
		path, err := env.WriteFile("netguard-bad.yml", []byte(yml), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_ufw_benign":
		logData := "Nov 28 10:05:01 edge-fw kernel: [500.1] [UFW ALLOW] IN=eth0 OUT= SRC=198.51.100.12 DST=192.0.2.10 PROTO=TCP SPT=51200 DPT=443 SYN\n" +
			"Nov 28 10:05:15 edge-fw kernel: [500.2] [UFW ALLOW] IN=eth0 OUT= SRC=198.51.100.13 DST=192.0.2.10 PROTO=TCP SPT=51201 DPT=443 SYN\n"
		path, err := env.WriteFile("ufw_benign.log", []byte(logData), 0o600)
		return PreparedTarget{TargetPath: path}, err

	// --- Layer 2: Host Hardening ---
	case "synth_weak_sshd":
		cfg := "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\n"
		path, err := env.WriteFile("sshd_config", []byte(cfg), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_insecure_docker_compose":
		if _, err := env.WriteFile("Dockerfile", []byte("FROM alpine:latest\nUSER root\nCMD [\"sh\"]\n"), 0o600); err != nil {
			return PreparedTarget{}, err
		}
		compose := "services:\n  web:\n    image: alpine:latest\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
		if _, err := env.WriteFile("docker-compose.yml", []byte(compose), 0o600); err != nil {
			return PreparedTarget{}, err
		}
		return PreparedTarget{TargetPath: env.RootDir}, nil

	case "synth_insecure_daemon_json":
		dj := "{\n  \"hosts\": [\"tcp://0.0.0.0:2375\"],\n  \"tlsverify\": false,\n  \"icc\": true\n}\n"
		path, err := env.WriteFile("daemon.json", []byte(dj), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_weak_host_cfg":
		sysPath, err := env.WriteFile("sysctl.conf", []byte("net.ipv4.ip_forward = 1\nnet.ipv4.conf.all.accept_redirects = 1\n"), 0o600)
		if err != nil {
			return PreparedTarget{}, err
		}
		sudoPath, err := env.WriteFile("sudoers", []byte("deploy ALL=(ALL) NOPASSWD: ALL\n"), 0o600)
		return PreparedTarget{TargetPath: sysPath, AuxPath: sudoPath}, err

	case "synth_fim_mutation":
		watchDir := "fim_target"
		targetFile, err := env.WriteFile(watchDir+"/app.conf", []byte("mode=safe\n"), 0o600)
		if err != nil {
			return PreparedTarget{}, err
		}
		baselinePath, err := env.WriteFile("fim-baseline.json", []byte("{}"), 0o600)
		if err != nil {
			return PreparedTarget{}, err
		}
		return PreparedTarget{
			TargetPath: filepath.Dir(targetFile),
			AuxPath:    targetFile,
			Baseline:   baselinePath,
		}, nil

	case "synth_hardened_dockerfile":
		df := "FROM gcr.io/distroless/static-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER 65532:65532\nHEALTHCHECK --interval=30s CMD [\"/app\", \"--version\"]\nENTRYPOINT [\"/app\"]\n"
		path, err := env.WriteFile("Dockerfile", []byte(df), 0o600)
		return PreparedTarget{TargetPath: path}, err

	// --- Layer 3: Web Defense ---
	case "synth_sqli_probe":
		payload := strings.Join([]string{"admin'", "/**/", "OR", "/**/", "'a'='a", "--"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_xss_probe":
		payload := strings.Join([]string{"<img/src=x/", "onerror=alert", "(1)>"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_traversal_probe":
		payload := strings.Join([]string{"/download?file=", "..%2f..%2f..%2f", "etc/passwd"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_ssrf_cmdi_probe":
		metaURL := strings.Join([]string{"http://", "169.", "254.", "169.", "254/latest/meta-data/; ", "id"}, "")
		return PreparedTarget{InlineArg: metaURL}, nil

	case "synth_weak_http_server":
		url, err := env.StartLoopbackHTTP(map[string]string{"Server": "TestHTTP/0.1"}, "ok")
		return PreparedTarget{HTTPURL: url}, err

	case "synth_weak_nginx_conf":
		conf := "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.1;\n    server_tokens on;\n    location /files {\n        autoindex on;\n    }\n}\n"
		_, err := env.WriteFile("nginx.conf", []byte(conf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_hardened_http_server":
		url, err := env.StartLoopbackHTTP(map[string]string{
			"Strict-Transport-Security":    "max-age=31536000; includeSubDomains; preload",
			"Content-Security-Policy":      "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
			"X-Frame-Options":              "DENY",
			"X-Content-Type-Options":       "nosniff",
			"Referrer-Policy":              "no-referrer",
			"Permissions-Policy":           "geolocation=(), microphone=(), camera=()",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Cache-Control":                "no-store",
		}, "ok")
		return PreparedTarget{HTTPURL: url, InlineArg: "Hello team, please review our release checklist."}, err

	// --- Layer 4: DevSecOps ---
	case "synth_cloud_secret":
		// Assembled dynamically without placeholder keywords so source repo stays clean and PIPE-001 fires reliably.
		prefix := "AK" + "IA"
		keyVal := prefix + "Q9X7M2K4P8Z3V5W6"
		body := fmt.Sprintf("AWS_ACCESS_KEY_ID=%s\n", keyVal)
		_, err := env.WriteFile(".env.sample", []byte(body), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_vulnerable_dockerfile":
		_, err := env.WriteFile("Dockerfile", []byte("FROM ubuntu:latest\nUSER root\nEXPOSE 22\nCMD [\"sleep\", \"infinity\"]\n"), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_k8s_privileged_pod":
		k8s := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: debug-pod\nspec:\n  hostPID: true\n  containers:\n    - name: app\n      image: nginx:1.25.0\n      securityContext:\n        privileged: true\n"
		_, err := env.WriteFile("pod.yaml", []byte(k8s), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_terraform_open_sg":
		tf := "resource \"aws_security_group\" \"open\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"
		_, err := env.WriteFile("main.tf", []byte(tf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_gha_pr_target":
		wf := "name: PR Check\non:\n  pull_request_target:\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
		_, err := env.WriteFile(".github/workflows/pr.yml", []byte(wf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_hardened_repo":
		df := "FROM gcr.io/distroless/static-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER 65532:65532\nHEALTHCHECK --interval=30s CMD [\"/app\", \"version\"]\nENTRYPOINT [\"/app\"]\n"
		_, err := env.WriteFile("Dockerfile", []byte(df), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	// --- Layer 5: IoC Defense ---
	case "synth_eicar_file":
		// Triggers built-in Raksa_Linux_Systemd_ExecStart_Tmp (IOC-102) without triggering host AV quarantine.
		marker := strings.Join([]string{"[Service]\n", "ExecStart", "=/tmp/", "ancalagon-yara-probe\n"}, "")
		_, err := env.WriteFile("probe.service", []byte(marker), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_mz_masquerade":
		hdr := append([]byte{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}, make([]byte, 56)...)
		_, err := env.WriteFile("invoice.pdf", hdr, 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_pdf_openaction":
		pdf := strings.Join([]string{"%PDF-1.7\n1 0 obj\n<< /Open", "Action << /S /Java", "Script /JS (app.alert(1)) >> >>\nendobj\n%%EOF\n"}, "")
		_, err := env.WriteFile("notice.pdf", []byte(pdf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_zip_slip":
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		fw, err := zw.Create("../../ancalagon-zipslip-probe.txt")
		if err != nil {
			return PreparedTarget{}, err
		}
		_, _ = fw.Write([]byte("benign zipslip verification stub\n"))
		_ = zw.Close()
		_, err = env.WriteFile("bundle.zip", buf.Bytes(), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_clean_docs":
		if _, err := env.WriteFile("README.txt", []byte("Clean documentation baseline for ancalagon validation.\n"), 0o600); err != nil {
			return PreparedTarget{}, err
		}
		if _, err := env.WriteFile("settings.json", []byte("{\"mode\":\"strict\",\"verified\":true}\n"), 0o600); err != nil {
			return PreparedTarget{}, err
		}
		return PreparedTarget{TargetPath: env.RootDir}, nil

	// --- Layer 6: SIEM ---
	case "synth_ssh_brute_auth_log":
		var b strings.Builder
		for i := 1; i <= 7; i++ {
			fmt.Fprintf(&b, "Nov 28 10:00:%02d app-01 sshd[%d]: Failed password for admin from 198.51.100.66 port %d ssh2\n", i, 2000+i, 51000+i)
		}
		b.WriteString("Nov 28 10:00:10 app-01 sshd[2010]: Accepted password for admin from 198.51.100.66 port 51010 ssh2\n")
		path, err := env.WriteFile("auth.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_nginx_probe_log":
		var b strings.Builder
		paths := []string{"/.env", "/wp-login.php", "/phpmyadmin", "/admin/.git/config", "/actuator/env", "/api/users", "/server-status", "/.aws/credentials", "/config.php", "/backup.sql", "/xmlrpc.php", "/.htaccess"}
		for i, p := range paths {
			fmt.Fprintf(&b, "198.51.100.77 - - [28/Nov/2026:10:01:%02d +0000] \"GET %s HTTP/1.1\" 404 162 \"-\" \"scanner/1.0\"\n", i, p)
		}
		path, err := env.WriteFile("nginx_probe.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_raksa_killchain_ndjson":
		ev1 := map[string]any{
			"schema_version": "1.0",
			"tool":           "raksa-netguard",
			"layer":          "network-defense",
			"findings": []map[string]any{{
				"id": "kc-1", "rule_id": "NET-101", "layer": "network-defense", "severity": "high",
				"title": "Vertical port scan", "target": "app-01",
				"evidence":  map[string]any{"src_ip": "198.51.100.66", "host": "app-01"},
				"timestamp": "2026-11-28T10:00:01Z",
			}},
		}
		ev2 := map[string]any{
			"schema_version": "1.0",
			"tool":           "raksa-hostguard",
			"layer":          "host-hardening",
			"findings": []map[string]any{{
				"id": "kc-2", "rule_id": "HOST-001", "layer": "host-hardening", "severity": "critical",
				"title": "Monitored file modified", "target": "app-01",
				"evidence":  map[string]any{"src_ip": "198.51.100.66", "host": "app-01"},
				"timestamp": "2026-11-28T10:00:05Z",
			}},
		}
		b1, _ := json.Marshal(ev1)
		b2, _ := json.Marshal(ev2)
		if _, err := env.WriteFile("reports/netguard.json", b1, 0o600); err != nil {
			return PreparedTarget{}, err
		}
		if _, err := env.WriteFile("reports/hostguard.json", b2, 0o600); err != nil {
			return PreparedTarget{}, err
		}
		return PreparedTarget{TargetPath: filepath.Join(env.RootDir, "reports")}, nil

	case "synth_tamper_syslog":
		msg := strings.Join([]string{"Nov 28 10:02:01 app-01 sudo[3100]: operator : COMMAND=/bin/", "history -c\n"}, "")
		path, err := env.WriteFile("syslog_tamper.log", []byte(msg), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_benign_nginx_log":
		logData := "198.51.100.12 - - [28/Nov/2026:10:03:01 +0000] \"GET /healthz HTTP/1.1\" 200 18 \"-\" \"uptime-check/1.0\"\n" +
			"198.51.100.13 - - [28/Nov/2026:10:03:05 +0000] \"GET /docs/guide HTTP/1.1\" 200 1024 \"-\" \"browser/1.0\"\n"
		path, err := env.WriteFile("nginx_clean.log", []byte(logData), 0o600)
		return PreparedTarget{TargetPath: path}, err

	// --- Layer 7: Orchestrator ---
	case "synth_l7_multi_reports":
		rep := `{"schema_version":"1.0","tool":"synthetic","layer":"network-defense","findings":[
  {"id":"f1","rule_id":"NET-001","layer":"network-defense","severity":"critical","title":"Exposed wildcard port","target":"tcp://127.0.0.1:2375"},
  {"id":"f2","rule_id":"HOST-101","layer":"host-hardening","severity":"high","title":"SSH PermitRootLogin enabled","target":"file:///etc/ssh/sshd_config"},
  {"id":"f3","rule_id":"PIPE-001","layer":"devsecops","severity":"critical","title":"Hardcoded credential fixture","target":"file://sample.env"}
]}`
		path, err := env.WriteFile("reports/suite.json", []byte(rep), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_l7_expired_waiver":
		rep := `{"schema_version":"1.0","tool":"raksa-pipeguard","layer":"devsecops","findings":[
  {"id":"w1","rule_id":"PIPE-001","layer":"devsecops","severity":"critical","title":"Hardcoded credential fixture","target":"file://sample.env"}
]}`
		pol := `profile: repo
fail_on: none
waivers:
  - rule_id: PIPE-001
    target_contains: sample.env
    reason: Expired exemption test
    expires_on: "2020-01-01"
`
		repPath, err := env.WriteFile("reports/pipe.json", []byte(rep), 0o600)
		if err != nil {
			return PreparedTarget{}, err
		}
		polPath, err := env.WriteFile(".raksa.yml", []byte(pol), 0o600)
		return PreparedTarget{TargetPath: repPath, AuxPath: polPath}, err

	// --- v0.2.0 Extended Scenarios (L1-L7) ---
	case "synth_ufw_udp_sweep":
		var b strings.Builder
		ports := []int{53, 67, 69, 111, 123, 137, 161, 389, 500, 1900, 5353, 11211}
		for i, p := range ports {
			fmt.Fprintf(&b, "Nov 28 11:00:%02d edge-fw kernel: [600.%d] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.91 DST=192.0.2.10 PROTO=UDP SPT=%d DPT=%d LEN=40\n", i+1, i+1, 45000+i, p)
		}
		path, err := env.WriteFile("ufw_udp_sweep.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_cleartext_ftp_policy":
		yml := "version: \"1\"\nhost_role: fileserver\nallowed_ports:\n  - port: 21\n    protocol: tcp\n    service: ftp\n    allowed_binds: [\"0.0.0.0\"]\n"
		path, err := env.WriteFile("netguard-ftp.yml", []byte(yml), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_sshd_forwarding_weak":
		cfg := "Port 22\nPermitRootLogin no\nPasswordAuthentication no\nX11Forwarding yes\nAllowTcpForwarding yes\nMaxAuthTries 10\nClientAliveInterval 900\n"
		path, err := env.WriteFile("sshd_forwarding.conf", []byte(cfg), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_compose_hostnet_caps":
		compose := "services:\n  edge:\n    image: myapp:1.2.3\n    network_mode: host\n    cap_add:\n      - SYS_ADMIN\n      - NET_ADMIN\n"
		path, err := env.WriteFile("docker-compose.yml", []byte(compose), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_compose_secret_env":
		keyName := "API_SECRET_" + "KEY"
		secretVal := "raksaVault" + "LiveToken8492"
		compose := fmt.Sprintf("services:\n  api:\n    image: myapp:1.2.3\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n    environment:\n      %s: %q\n", keyName, secretVal)
		path, err := env.WriteFile("docker-compose.yml", []byte(compose), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_hardened_sshd":
		cfg := "Port 2222\nProtocol 2\nPermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nX11Forwarding no\nAllowAgentForwarding no\nAllowTcpForwarding no\nClientAliveInterval 300\nClientAliveCountMax 2\nMaxAuthTries 3\nLogLevel VERBOSE\n"
		path, err := env.WriteFile("sshd_hardened.conf", []byte(cfg), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_sqli_evasion_probe":
		payload := strings.Join([]string{"/items?id=1%27", "/**/", "uNiOn", "/**/", "sElEcT", "%20null,version()--"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_proto_pollution_probe":
		payload := strings.Join([]string{"{\"__", "proto__", "\":{\"isAdmin\":true},\"con", "structor\":{\"pro", "totype\":{\"role\":\"root\"}}}"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_ssti_jndi_probe":
		payload := strings.Join([]string{"?tpl=", "{{7*7}}", "&lookup=$", "{jndi:", "ldap://127.0.0.1/probe}"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_nosql_probe":
		payload := strings.Join([]string{"{\"user\":{\"$", "ne\":null},\"pin\":{\"$", "gt\":\"\"}}"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_xxe_probe":
		payload := strings.Join([]string{"<?xml version=\"1.0\"?><!DOC", "TYPE foo [<!ENT", "ITY xxe SYS", "TEM \"file:///etc/passwd\">]><foo>&xxe;</foo>"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_crlf_probe":
		payload := strings.Join([]string{"/redirect?next=home%0d%0aSet-", "Cookie:%20session=probe123"}, "")
		return PreparedTarget{InlineArg: payload}, nil

	case "synth_cors_cookie_http":
		url, err := env.StartLoopbackHTTP(map[string]string{
			"Strict-Transport-Security":        "max-age=31536000; includeSubDomains",
			"Content-Security-Policy":          "default-src 'self'",
			"X-Frame-Options":                  "DENY",
			"X-Content-Type-Options":           "nosniff",
			"Access-Control-Allow-Origin":      "*",
			"Access-Control-Allow-Credentials": "true",
			"Set-Cookie":                       "sid=ancalagonprobe; Path=/",
		}, "cors-cookie-probe")
		return PreparedTarget{HTTPURL: url}, err

	case "synth_pem_private_key":
		pem := strings.Join([]string{"-----BEGIN ", "RSA PRIVATE ", "KEY-----\nMIIEowIBAAKCAQEAancalagonProbeOnly\n-----END ", "RSA PRIVATE ", "KEY-----\n"}, "")
		_, err := env.WriteFile("key.pem", []byte(pem), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_db_uri_secret":
		uri := strings.Join([]string{"DATABASE_URL=post", "gres://dbadmin:", "RaksaVault981!@127.0.0.1:5432/appdb\n"}, "")
		_, err := env.WriteFile("config.env", []byte(uri), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_gha_script_injection":
		wf := "name: Issue Title Greet\non: [issues]\npermissions:\n  contents: read\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
		_, err := env.WriteFile(".github/workflows/issue.yml", []byte(wf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_gitlab_ci_dind":
		gl := "image: docker:latest\nservices:\n  - docker:dind\nvariables:\n  DOCKER_TLS_CERTDIR: \"\"\nbuild:\n  script:\n    - echo build\n"
		_, err := env.WriteFile(".gitlab-ci.yml", []byte(gl), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_terraform_gcp_open":
		tf := "resource \"google_compute_firewall\" \"ssh\" {\n  name    = \"open-ssh\"\n  network = \"default\"\n  allow {\n    protocol = \"tcp\"\n    ports    = [\"22\"]\n  }\n  source_ranges = [\"0.0.0.0/0\"]\n}\n"
		_, err := env.WriteFile("gcp.tf", []byte(tf), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_svg_script_dropper":
		svg := strings.Join([]string{"<svg xmlns=\"http://www.w3.org/2000/svg\"><sc", "ript>console.log(1)</sc", "ript></svg>\n"}, "")
		_, err := env.WriteFile("diagram.svg", []byte(svg), 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_nested_zip_depth":
		cur := []byte("ancalagon nested archive probe payload\n")
		curName := "payload.txt"
		for level := 1; level <= 4; level++ {
			nextBytes, err := zipWithSingleFile(curName, cur)
			if err != nil {
				return PreparedTarget{}, err
			}
			cur = nextBytes
			curName = fmt.Sprintf("layer%d.zip", level)
		}
		_, err := env.WriteFile("nested_bomb.zip", cur, 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_clean_zip":
		data, err := zipWithSingleFile("readme.txt", []byte("Harmless project archive for baseline control.\n"))
		if err != nil {
			return PreparedTarget{}, err
		}
		_, err = env.WriteFile("clean.zip", data, 0o600)
		return PreparedTarget{TargetPath: env.RootDir}, err

	case "synth_password_spray_auth_log":
		var b strings.Builder
		users := []string{"alice", "bob", "charlie", "diana", "ops"}
		for i, u := range users {
			fmt.Fprintf(&b, "Nov 28 11:05:%02d app-02 sshd[%d]: Failed password for %s from 198.51.100.71 port %d ssh2\n", i+1, 3100+i, u, 52000+i)
		}
		path, err := env.WriteFile("spray_auth.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_http_5xx_spike_log":
		var b strings.Builder
		for i := 0; i < 6; i++ {
			code := 502 + (i % 2)
			fmt.Fprintf(&b, "198.51.100.72 - - [28/Nov/2026:11:06:%02d +0000] \"POST /api/checkout HTTP/1.1\" %d 512 \"-\" \"loadgen/1.0\"\n", i+1, code)
		}
		path, err := env.WriteFile("nginx_5xx.log", []byte(b.String()), 0o600)
		return PreparedTarget{TargetPath: path}, err

	case "synth_lateral_movement_reports":
		hosts := []string{"web-01", "app-02", "db-03"}
		tools := []string{"raksa-webshield", "raksa-hostguard", "raksa-netguard"}
		layers := []string{"web-defense", "host-hardening", "network-defense"}
		rules := []string{"WEB-306", "HOST-101", "NET-102"}
		for i, h := range hosts {
			rep := map[string]any{
				"schema_version": "1.0",
				"tool":           tools[i],
				"layer":          layers[i],
				"findings": []map[string]any{{
					"id": fmt.Sprintf("lat-%d", i+1), "rule_id": rules[i], "layer": layers[i], "severity": "high",
					"title": "Cross-host probe indicator", "target": h,
					"evidence":  map[string]any{"src_ip": "198.51.100.99", "host": h},
					"timestamp": fmt.Sprintf("2026-11-28T11:07:0%dZ", i+1),
				}},
			}
			raw, _ := json.Marshal(rep)
			if _, err := env.WriteFile(fmt.Sprintf("reports/node%d.json", i+1), raw, 0o600); err != nil {
				return PreparedTarget{}, err
			}
		}
		return PreparedTarget{TargetPath: filepath.Join(env.RootDir, "reports")}, nil

	case "synth_l7_clean_reports":
		rep := `{"schema_version":"1.0","tool":"raksa-pipeguard","layer":"devsecops","findings":[]}`
		path, err := env.WriteFile("reports/clean.json", []byte(rep), 0o600)
		return PreparedTarget{TargetPath: path}, err

	default:
		return PreparedTarget{}, fmt.Errorf("unknown generator action %q", action)
	}
}

func zipWithSingleFile(name string, payload []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create(name)
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write(payload); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
