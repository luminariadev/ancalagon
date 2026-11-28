# Scenario Authoring Guide

You can extend Ancalagon with custom YAML scenario packs for your own applications, WAF regexes, organization policies, or custom Raksa rules using `--custom <path>`.

---

## Starter Template (`ancalagon init`)

Generate a ready-to-edit starter pack:

```bash
ancalagon init my-team-scenarios.yaml
ancalagon run CUSTOM-L3-001 --custom my-team-scenarios.yaml
```

---

## Scenario YAML Schema

Each scenario file holds a top-level `scenarios:` sequence:

```yaml
scenarios:
  - id: CUSTOM-L3-001
    name: Custom sandbox SQL tautology check
    layer: l3
    raksa_tool: raksa-webshield
    mode: positive            # positive | benign_control
    category: web-sqli
    mitre_attack: T1190
    mitre_d3fend: D3-WAF
    description: Evaluates custom SQL tautology pattern through raksa-webshield inspect-request.
    risk_note: Synthetic offline query string never sent outside local sandbox.
    tags: [custom, web, sqli]
    safety:
      non_destructive: true   # REQUIRED: must be true
      sandbox_only: true      # REQUIRED: must be true
      loopback_only: true
      rationale: Offline CLI string evaluation with zero external network side effects.
    driver: webshield_request
    action: inspect
    params:
      payload: "/search?q=' OR 1=1--"
    expectations:
      expected_rules: [WEB-302]           # all listed rules must trigger
      any_of_rules: []                 # optional: at least one rule must trigger
      forbidden_rules: []              # optional: rules that must NOT fire
      max_latency_ms: 5000
      expect_clean: false              # set true for benign_control scenarios
```

### Mandatory Validation Rules

At YAML load time (`internal/scenarios/loader.go`), Ancalagon rejects scenarios that fail any check:

1. `id`, `name`, `driver`, and `action` are non-empty; scenario IDs must be unique across embedded and custom packs.
2. `layer` normalizes to `l1`..`l7` (`l1`/`netguard`, `l2`/`hostguard`, `l3`/`webshield`, `l4`/`pipeguard`, `l5`/`iocscan`, `l6`/`siem`, `l7`/`raksa`).
3. `safety.non_destructive == true`, `safety.sandbox_only == true`, and `safety.rationale` is non-empty.
4. Positive scenarios specify at least one rule in `expectations.expected_rules` or `expectations.any_of_rules` unless `expectations.expect_clean: true`.

---

## Built-In Drivers & Runtime Sandbox Actions

| Layer | Driver | Target / Mode | Available Built-In Actions |
|---|---|---|---|
| L1 | `netguard_log` | UFW log analysis via temp file | `synth_ufw_vertical_scan`, `synth_ufw_horizontal_sweep`, `synth_ufw_burst`, `synth_ufw_distributed`, `synth_ufw_udp_sweep`, `synth_ufw_benign` |
| L1 | `netguard_policy` | Firewall policy YAML check | `synth_insecure_net_policy`, `synth_cleartext_ftp_policy` |
| L2 | `hostguard_ssh` | SSHD config audit | `synth_weak_sshd`, `synth_sshd_forwarding_weak`, `synth_hardened_sshd` |
| L2 | `hostguard_docker` | Dockerfile / compose / daemon audit | `synth_insecure_docker_compose`, `synth_insecure_daemon_json`, `synth_compose_hostnet_caps`, `synth_compose_secret_env`, `synth_hardened_dockerfile` |
| L2 | `hostguard_host` | Sysctl + sudoers audit | `synth_weak_host_cfg` |
| L2 | `hostguard_fim_mutate` | Baseline init + temp file mutation + FIM check | `synth_fim_mutation` |
| L3 | `webshield_request` | `raksa-webshield inspect-request` (`params.payload` or synth) | `inspect`, `inline`, `synth_sqli_probe`, `synth_sqli_evasion_probe`, `synth_xss_probe`, `synth_traversal_probe`, `synth_ssrf_cmdi_probe`, `synth_proto_pollution_probe`, `synth_ssti_jndi_probe`, `synth_nosql_probe`, `synth_xxe_probe`, `synth_crlf_probe` |
| L3 | `webshield_loopback_http` | Localhost `127.0.0.1` HTTP server headers audit | `synth_weak_http_server`, `synth_cors_cookie_http`, `synth_hardened_http_server` |
| L3 | `webshield_workspace` | Frontend/web workspace audit | `synth_weak_nginx_conf` |
| L4 | `pipeguard_repo` | DevSecOps temp git-free repo scan | `synth_cloud_secret`, `synth_pem_private_key`, `synth_db_uri_secret`, `synth_vulnerable_dockerfile`, `synth_k8s_privileged_pod`, `synth_terraform_open_sg`, `synth_terraform_gcp_open`, `synth_gha_pr_target`, `synth_gha_script_injection`, `synth_gitlab_ci_dind`, `synth_hardened_repo` |
| L5 | `iocscan_dir` | Temp file YARA & IoC directory scan | `synth_eicar_file`, `synth_mz_masquerade`, `synth_pdf_openaction`, `synth_svg_script_dropper`, `synth_zip_slip`, `synth_nested_zip_depth`, `synth_clean_zip`, `synth_clean_docs` |
| L6 | `siem_analyze` | Temp normalized log stream analysis | `synth_ssh_brute_auth_log`, `synth_password_spray_auth_log`, `synth_nginx_probe_log`, `synth_http_5xx_spike_log`, `synth_tamper_syslog`, `synth_benign_nginx_log` |
| L6 | `siem_correlate` | Cross-layer Raksa JSON reports correlation | `synth_raksa_killchain_ndjson`, `synth_lateral_movement_reports` |
| L7 | `raksa_from_reports` | Cross-layer aggregation audit (`raksa scan --from-reports`) | `synth_l7_multi_reports`, `synth_l7_clean_reports` |
| L7 | `raksa_expired_waiver` | Expired waiver policy enforcement (`raksa scan --policy`) | `synth_l7_expired_waiver` |

---

## Authoring Benign Controls (False Positive Regression Tests)

Every new attack simulation should ideally be paired with a **benign control** testing realistic harmless developer or user behavior:

```yaml
  - id: CUSTOM-L4-BENIGN
    name: Harmless hardened Dockerfile must not trigger DevSecOps alerts
    layer: l4
    raksa_tool: raksa-pipeguard
    mode: benign_control
    category: false-positive-control
    mitre_attack: BENIGN
    mitre_d3fend: D3-DA
    description: Verifies hardened non-root distroless container definition emits zero findings.
    safety:
      non_destructive: true
      sandbox_only: true
      rationale: Benign fixture isolated inside temporary sandbox directory.
    driver: pipeguard_repo
    action: synth_hardened_repo
    expectations:
      expect_clean: true
      max_latency_ms: 5000
```

When `mode: benign_control`, **any finding** emitted by Raksa classifies the scenario as `FALSE_POSITIVE`, helping keep alert fatigue at zero.
