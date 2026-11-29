(function () {
  "use strict";

  const state = {
    mode: "simple",
    theme: "dark",
    token: "",
    scenarios: [],
    scorecard: null,
    attack: null
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function authHeaders() {
    const h = { "Content-Type": "application/json" };
    if (state.token) {
      h["Authorization"] = "Bearer " + state.token;
    }
    return h;
  }

  async function apiJSON(url, opts) {
    const res = await fetch(url, opts || { headers: authHeaders() });
    if (res.status === 401) {
      byId("auth-banner").classList.remove("hidden");
      throw new Error("Session token required");
    }
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || ("HTTP " + res.status));
    }
    return data;
  }

  function setStatus(kind, msg, meta) {
    const dot = byId("status-dot");
    dot.className = "dot " + (kind === "busy" ? "dot-busy" : kind === "err" ? "dot-err" : "dot-idle");
    byId("status-text").textContent = msg;
    byId("status-meta").textContent = meta || "";
  }

  function setMode(mode) {
    state.mode = mode;
    document.documentElement.setAttribute("data-mode", mode);
    ["simple", "pro", "guide"].forEach(function (m) {
      byId("mode-" + m).classList.toggle("active", m === mode);
    });
  }

  function toggleTheme() {
    state.theme = state.theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    byId("theme-toggle").textContent = state.theme === "dark" ? "Light Glass" : "Dark Glass";
  }

  function makeBadge(text, kind) {
    const span = document.createElement("span");
    span.className = "pill " + (kind || "");
    span.textContent = text;
    return span;
  }

  function statusKind(st) {
    if (st === "PASS" || st === "detected") return "pill-clean";
    if (st === "SLOW_DETECTION" || st === "TOOL_MISSING" || st === "partial") return "pill-warn";
    if (st === "unverified" || !st) return "";
    return "pill-fail";
  }

  function renderDoctor(doc) {
    const pill = byId("doctor-pill");
    pill.textContent = "Raksa " + doc.ready_count + "/" + doc.total + " Ready";
    pill.className = "pill " + (doc.ready_count === doc.total ? "pill-clean" : "pill-warn");
    if (doc.no_auth) {
      byId("auth-banner").classList.add("hidden");
    }
  }

  function renderScorecard(card, hasRun) {
    state.scorecard = card;
    byId("hero-title").textContent = "Campaign: " + (card.campaign || "baseline");
    byId("hero-subtitle").textContent = hasRun
      ? ("Generated " + card.generated_at + " across L1-L7 Raksa Suite")
      : ("Ready to run " + card.total_scenarios + " calibrated scenarios across L1-L7.");

    const tpr = Number(card.detection_rate_pct || 0);
    const fpr = Number(card.false_positive_rate_pct || 0);

    const circumference = 301.6;
    const clamped = Math.max(0, Math.min(100, tpr));
    const offset = (circumference * (1 - clamped / 100)).toFixed(1);
    const arc = byId("gauge-arc");
    arc.setAttribute("stroke-dashoffset", offset);
    arc.setAttribute("class", "gauge-fill" + (tpr < 60 && hasRun ? " fail" : tpr < 90 && hasRun ? " warn" : ""));
    byId("gauge-pct").textContent = tpr.toFixed(1) + "%";

    const gBox = byId("grade-box");
    gBox.textContent = card.grade || "-";
    let gClass = "grade-box ";
    if (!hasRun || card.grade === "-") {
      gClass += "grade-idle";
    } else if (card.grade === "A+" || card.grade === "A") {
      gClass += "grade-pass";
    } else if (card.grade === "B" || card.grade === "C") {
      gClass += "grade-warn";
    } else {
      gClass += "grade-fail";
    }
    gBox.className = gClass;

    byId("kpi-passed").textContent = card.passed_count + " / " + card.total_scenarios;
    byId("kpi-tpr").textContent = tpr.toFixed(1) + "%";
    byId("kpi-pos-sub").textContent = card.positive_detected + " of " + card.positive_total + " positive caught";
    byId("kpi-fpr").textContent = fpr.toFixed(1) + "%";
    byId("kpi-benign-sub").textContent = card.benign_clean + " of " + card.benign_total + " benign clean";
    byId("kpi-latency").textContent = (card.avg_latency_ms || 0) + " ms";
    byId("kpi-gaps-sub").textContent = "Open gaps: " + (card.gap_count || 0);

    renderLayers(card.layer_stats || []);
    renderGaps(card.gaps || [], hasRun);
    renderScenarioTable();
  }

  function renderLayers(stats) {
    const tbody = byId("layers-body");
    tbody.replaceChildren();
    stats.forEach(function (ls) {
      const tr = document.createElement("tr");

      const tdLayer = document.createElement("td");
      const codeL = document.createElement("code");
      codeL.textContent = String(ls.layer || "").toUpperCase();
      tdLayer.appendChild(codeL);

      const tdTool = document.createElement("td");
      const codeT = document.createElement("code");
      codeT.textContent = ls.raksa_tool;
      tdTool.appendChild(codeT);

      const tdPassed = document.createElement("td");
      tdPassed.textContent = ls.passed + " / " + ls.total;

      const tdBar = document.createElement("td");
      const svgNS = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(svgNS, "svg");
      svg.setAttribute("class", "mini-bar");
      svg.setAttribute("viewBox", "0 0 100 8");
      const track = document.createElementNS(svgNS, "rect");
      track.setAttribute("class", "mini-track");
      track.setAttribute("x", "0");
      track.setAttribute("y", "0");
      track.setAttribute("width", "100");
      track.setAttribute("height", "8");
      track.setAttribute("rx", "4");
      const fill = document.createElementNS(svgNS, "rect");
      const barPct = Math.round(Math.max(0, Math.min(100, Number(ls.detection_rate_pct || 0))));
      const cls = barPct < 60 && ls.positive_total > 0 ? "mini-fill fail" : barPct < 90 ? "mini-fill warn" : "mini-fill";
      fill.setAttribute("class", cls);
      fill.setAttribute("x", "0");
      fill.setAttribute("y", "0");
      fill.setAttribute("width", String(barPct));
      fill.setAttribute("height", "8");
      fill.setAttribute("rx", "4");
      svg.appendChild(track);
      svg.appendChild(fill);
      tdBar.appendChild(svg);

      const tdTPR = document.createElement("td");
      tdTPR.textContent = Number(ls.detection_rate_pct || 0).toFixed(1) + "%";

      const tdFPR = document.createElement("td");
      tdFPR.textContent = Number(ls.false_positive_rate_pct || 0).toFixed(1) + "%";

      const tdLat = document.createElement("td");
      tdLat.textContent = (ls.avg_latency_ms || 0) + " ms";

      tr.append(tdLayer, tdTool, tdPassed, tdBar, tdTPR, tdFPR, tdLat);
      tbody.appendChild(tr);
    });
  }

  function renderGaps(gaps, hasRun) {
    const pill = byId("gaps-pill");
    const box = byId("gaps-container");
    box.replaceChildren();
    pill.textContent = gaps.length + " Open Gaps";
    pill.className = "pill " + (gaps.length === 0 ? "pill-clean" : "pill-fail");

    if (gaps.length === 0) {
      const div = document.createElement("div");
      div.className = "clean-box";
      div.textContent = hasRun
        ? "Zero detection gaps or false positives reported across executed scenarios."
        : "Run a campaign above to verify live Raksa rule recall and false-positive accuracy.";
      box.appendChild(div);
      return;
    }

    gaps.forEach(function (g) {
      const item = document.createElement("div");
      item.className = "gap-item";
      const title = document.createElement("div");
      title.textContent = g.scenario_id + " [" + g.issue_kind + "] -> " + g.target_raksa_repo + " (" + g.mitre_attack + ")";
      const fix = document.createElement("div");
      fix.className = "muted";
      fix.textContent = g.recommended_fix;
      item.append(title, fix);
      box.appendChild(item);
    });
  }

  function renderAttackMatrix(mat) {
    state.attack = mat;
    byId("attack-summary").textContent = mat.total_techniques + " ATT&CK techniques | " +
      (mat.has_scorecard ? (mat.coverage_pct.toFixed(1) + "% verified coverage") : "baseline unverified");
    const grid = byId("attack-grid");
    grid.replaceChildren();

    (mat.techniques || []).forEach(function (t) {
      const tile = document.createElement("div");
      tile.className = "tech-tile tech-" + (t.status || "unverified");
      const idEl = document.createElement("div");
      idEl.className = "tech-id";
      idEl.textContent = t.technique_id;
      const meta1 = document.createElement("div");
      meta1.className = "tech-meta";
      meta1.textContent = (t.layers || []).join(", ") + " | " + (t.raksa_tools || []).join(", ");
      const meta2 = document.createElement("div");
      meta2.className = "tech-meta";
      meta2.textContent = (t.scenarios || []).length + " scenario(s) | " + String(t.status || "").toUpperCase();
      tile.append(idEl, meta1, meta2);
      grid.appendChild(tile);
    });
  }

  function renderScenarioTable() {
    const layer = byId("filter-layer").value;
    const mode = byId("filter-mode").value;
    const query = byId("filter-query").value.trim().toLowerCase();

    const outcomes = {};
    if (state.scorecard && Array.isArray(state.scorecard.results)) {
      state.scorecard.results.forEach(function (r) {
        outcomes[r.scenario_id] = r;
      });
    }

    const tbody = byId("scenarios-body");
    tbody.replaceChildren();

    state.scenarios.filter(function (sc) {
      if (layer && sc.layer !== layer) return false;
      if (mode && sc.mode !== mode) return false;
      if (query) {
        const hay = (sc.id + " " + sc.name + " " + sc.mitre_attack + " " + (sc.tags || []).join(" ")).toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    }).forEach(function (sc) {
      const out = outcomes[sc.id];
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = sc.id;
      const sub = document.createElement("div");
      sub.className = "muted";
      sub.textContent = sc.name;
      tdName.append(strong, sub);

      const tdLayer = document.createElement("td");
      tdLayer.textContent = String(sc.layer || "").toUpperCase();

      const tdMitre = document.createElement("td");
      const cm = document.createElement("code");
      cm.textContent = sc.mitre_attack;
      tdMitre.appendChild(cm);

      const tdMode = document.createElement("td");
      tdMode.textContent = sc.mode;

      const tdStatus = document.createElement("td");
      const stText = out ? out.status : "READY";
      tdStatus.appendChild(makeBadge(stText, statusKind(out ? out.status : "")));

      const tdRules = document.createElement("td");
      const cr = document.createElement("code");
      cr.textContent = out && out.triggered_rules && out.triggered_rules.length
        ? out.triggered_rules.join(", ")
        : ((sc.expectations && sc.expectations.expected_rules) ? ("expect: " + sc.expectations.expected_rules.join(", ")) : "expect clean");
      tdRules.appendChild(cr);

      const tdLat = document.createElement("td");
      tdLat.textContent = out ? (out.latency_ms + " ms") : "-";

      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-small";
      btn.textContent = "Run";
      btn.addEventListener("click", function () {
        runAction({ scenario_id: sc.id });
      });
      tdAct.appendChild(btn);

      tr.append(tdName, tdLayer, tdMitre, tdMode, tdStatus, tdRules, tdLat, tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderHistory(hist) {
    const badge = byId("history-badge");
    badge.textContent = hist.entries + " entries | verified=" + String(hist.verified);
    badge.className = "pill " + (hist.verified ? "pill-clean" : "pill-fail");

    const tbody = byId("history-body");
    tbody.replaceChildren();
    (hist.runs || []).forEach(function (r) {
      const tr = document.createElement("tr");
      [
        r.seq,
        r.timestamp,
        r.campaign,
        r.grade,
        Number(r.detection_rate_pct || 0).toFixed(1) + "%",
        Number(r.false_positive_rate_pct || 0).toFixed(1) + "%",
        r.total_scenarios,
        r.gap_count
      ].forEach(function (val) {
        const td = document.createElement("td");
        td.textContent = String(val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  async function refreshAll() {
    try {
      const [doc, scList, cardRes, mat, hist, advCfg] = await Promise.all([
        apiJSON("/api/v1/doctor"),
        apiJSON("/api/v1/scenarios"),
        apiJSON("/api/v1/scorecard"),
        apiJSON("/api/v1/attack-matrix"),
        apiJSON("/api/v1/history"),
        apiJSON("/api/v1/advisor/config")
      ]);
      state.scenarios = scList.scenarios || [];
      renderDoctor(doc);
      renderScorecard(cardRes.scorecard, cardRes.has_run);
      renderAttackMatrix(mat);
      renderHistory(hist);
      renderAdvisorConfig(advCfg);
      setStatus("idle", "Live state synchronized across L1-L7.", scList.total + " embedded/custom scenarios");
    } catch (err) {
      setStatus("err", err.message || "Failed loading dashboard");
    }
  }

  function renderAdvisorConfig(cfg) {
    if (!cfg) return;
    const sel = byId("advisor-mode");
    if (sel && sel.options && sel.options.length >= 3) {
      sel.options[2].text = cfg.byok_configured ? "External BYOK (Ready)" : "External BYOK (Env unset)";
    }
  }

  async function askAdvisor(promptText) {
    const prompt = (promptText || "").trim();
    if (!prompt) return;
    const btn = byId("advisor-send-btn");
    btn.disabled = true;
    setStatus("busy", "Querying read-only Purple Advisor...", byId("advisor-mode").value);
    try {
      const resp = await apiJSON("/api/v1/advisor/chat", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({
          prompt: prompt,
          mode: byId("advisor-mode").value
        })
      });
      const outBox = byId("advisor-output");
      const toolsBox = byId("advisor-tools");
      const replyEl = byId("advisor-reply");
      toolsBox.replaceChildren();
      (resp.tool_calls || []).forEach(function (tc) {
        const badge = makeBadge(tc.name + ": " + tc.summary, tc.status === "warning" ? "pill-warn" : "pill-clean");
        toolsBox.appendChild(badge);
      });
      replyEl.textContent = resp.reply || "";
      outBox.classList.remove("hidden");
      setStatus("idle", "Purple Advisor answered (" + resp.mode + ", read-only).", (resp.tool_calls || []).length + " tool checks");
    } catch (err) {
      setStatus("err", "Advisor error: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runAction(payload) {
    const buttons = document.querySelectorAll("#simple-launchers button");
    buttons.forEach(function (b) { b.disabled = true; });
    const label = payload.scenario_id ? payload.scenario_id : ("campaign " + payload.campaign);
    setStatus("busy", "Running " + label + " inside isolated ephemeral sandboxes...", "Please wait");
    try {
      const res = await apiJSON("/api/v1/run", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify(payload)
      });
      renderScorecard(res.scorecard, true);
      const [mat, hist] = await Promise.all([
        apiJSON("/api/v1/attack-matrix"),
        apiJSON("/api/v1/history")
      ]);
      renderAttackMatrix(mat);
      renderHistory(hist);
      setStatus("idle", "Completed " + label + ": Grade " + res.scorecard.grade, res.scorecard.passed_count + "/" + res.scorecard.total_scenarios + " passed");
    } catch (err) {
      setStatus("err", "Run failed: " + err.message);
    } finally {
      buttons.forEach(function (b) { b.disabled = false; });
    }
  }

  function exportReport(fmt) {
    window.location.href = "/api/v1/export?format=" + encodeURIComponent(fmt);
  }

  function initEvents() {
    byId("mode-simple").addEventListener("click", function () { setMode("simple"); });
    byId("mode-pro").addEventListener("click", function () { setMode("pro"); });
    byId("mode-guide").addEventListener("click", function () { setMode("guide"); });
    byId("theme-toggle").addEventListener("click", toggleTheme);

    byId("run-full-btn").addEventListener("click", function () { runAction({ campaign: "full" }); });
    byId("run-quick-btn").addEventListener("click", function () { runAction({ campaign: "quick" }); });
    byId("run-evasion-btn").addEventListener("click", function () { runAction({ campaign: "evasion" }); });

    ["filter-layer", "filter-mode", "filter-query"].forEach(function (id) {
      byId(id).addEventListener("input", renderScenarioTable);
      byId(id).addEventListener("change", renderScenarioTable);
    });

    document.querySelectorAll(".export-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        exportReport(btn.getAttribute("data-fmt") || "json");
      });
    });

    document.querySelectorAll(".advisor-chip").forEach(function (chip) {
      chip.addEventListener("click", function () {
        const p = chip.getAttribute("data-prompt") || "";
        byId("advisor-input").value = p;
        askAdvisor(p);
      });
    });

    byId("advisor-send-btn").addEventListener("click", function () {
      askAdvisor(byId("advisor-input").value);
    });
    byId("advisor-input").addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        askAdvisor(byId("advisor-input").value);
      }
    });

    byId("token-submit").addEventListener("click", async function () {
      const tok = byId("token-input").value.trim();
      if (!tok) return;
      try {
        await apiJSON("/api/v1/auth", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: tok })
        });
        state.token = tok;
        byId("auth-banner").classList.add("hidden");
        refreshAll();
      } catch (err) {
        setStatus("err", "Auth failed: " + err.message);
      }
    });

    if (typeof EventSource !== "undefined") {
      try {
        const es = new EventSource("/api/v1/events");
        es.addEventListener("run_started", function (ev) {
          const data = JSON.parse(ev.data || "{}");
          setStatus("busy", data.message || "Running BAS verification...", data.timestamp || "");
        });
        es.addEventListener("scorecard_updated", function (ev) {
          const data = JSON.parse(ev.data || "{}");
          setStatus("idle", data.message || "Scorecard updated", data.timestamp || "");
        });
      } catch (_ignored) {}
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initEvents();
    refreshAll();
  });
})();
