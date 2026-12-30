/**
 * ClauseFork v2.0 Main Controller
 * Connects live SSE / Frozen Static Replay data to:
 *  - Curvy SVG Bezier Pipeline DAG + Liquid Glass Inspector Drawer
 *  - Test Convergence Spline + Gemini `noul` Calibration Strip
 *  - Unified / Side-by-Side Diff Sheet
 *  - Client-side Web Crypto SHA-256 Chain Verifier + 1-Byte Tamper Simulator
 */

import { ClauseForkApiClient } from "./api_client.js";
import { verifyChainInBrowser } from "./chain_verifier.js";
import { renderCalibrationStrip, renderConvergenceSpline } from "./charts.js";
import { renderPipelineDiagram } from "./diagrams.js";
import { renderSideBySideDiff, renderUnifiedDiff } from "./diff_viewer.js";

const api = new ClauseForkApiClient();

const state = {
  run: null,
  events: [],
  originalEvents: [],
  selectedAttemptIdx: 0,
  diffMode: "unified",
  tampered: false,
  activeEs: null,
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function $(id) {
  return document.getElementById(id);
}

function formatDrawerLabel(key) {
  return String(key).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function formatDrawerValue(val) {
  if (val === null || val === undefined || val === "") return "—";
  if (typeof val === "boolean") return val ? "Yes" : "No";
  if (Array.isArray(val)) return val.length ? `${val.length} item${val.length === 1 ? "" : "s"}` : "None";
  if (typeof val === "object") return `${Object.keys(val).length} field${Object.keys(val).length === 1 ? "" : "s"}`;
  return String(val);
}

function openDrawer(kicker, title, payloadObj) {
  $("drawer-kicker").textContent = kicker;
  $("drawer-title").textContent = title;
  const entries =
    payloadObj && typeof payloadObj === "object" && !Array.isArray(payloadObj)
      ? Object.entries(payloadObj).filter(([, v]) => typeof v !== "object" || v === null || Array.isArray(v))
      : [];
  const summaryHtml = entries.length
    ? `<div class="drawer-kv">${entries
        .slice(0, 8)
        .map(
          ([k, v]) =>
            `<div class="drawer-kv-row"><span class="drawer-kv-k">${esc(formatDrawerLabel(k))}</span><span class="drawer-kv-v mono">${esc(formatDrawerValue(v))}</span></div>`
        )
        .join("")}</div>`
    : "";
  const rawJson = JSON.stringify(payloadObj, null, 2);
  $("drawer-body").innerHTML = `${summaryHtml}
    <details class="drawer-raw"${entries.length ? "" : " open"}>
      <summary class="drawer-raw-sum">Raw JSON</summary>
      <div class="drawer-raw-actions">
        <button type="button" class="btn btn-sm" id="drawer-copy-json">Copy JSON</button>
      </div>
      <pre class="drawer-pre mono">${esc(rawJson)}</pre>
    </details>`;
  const copyBtn = $("drawer-copy-json");
  if (copyBtn) {
    copyBtn.addEventListener("click", () => {
      navigator.clipboard?.writeText(rawJson).then(() => {
        copyBtn.textContent = "Copied";
        setTimeout(() => { copyBtn.textContent = "Copy JSON"; }, 1400);
      }).catch(() => {});
    });
  }
  $("inspector-drawer").classList.add("open");
  $("inspector-drawer").setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  $("inspector-drawer").classList.remove("open");
  $("inspector-drawer").setAttribute("aria-hidden", "true");
}

function renderKpis(run) {
  const sm = run.summary_metrics || {};
  const att = run.attestation || {};
  const totalTests = sm.final_tests_total ?? 9;
  const baselinePass = Math.max(0, totalTests - (sm.baseline_tests_failed ?? 6));

  $("kpi-clauses").textContent = String(sm.clauses_checked ?? 0);
  $("kpi-clauses-sub").textContent = `${sm.violations_found ?? 0} drift · ${Math.max(0, (sm.clauses_checked ?? 0) - (sm.violations_found ?? 0))} clean`;
  $("kpi-tests").textContent = `${sm.final_tests_passed ?? 0}/${totalTests}`;
  $("kpi-tests-sub").textContent = `${baselinePass}/${totalTests} baseline → ${sm.final_tests_passed ?? 0}/${totalTests} verified`;
  $("kpi-rollback").textContent = `${sm.patches_rolled_back ?? 0} → ${sm.patches_verified ?? 0}`;
  $("kpi-rollback-sub").textContent = "rolled back → verified";
  $("kpi-auth").textContent = String(att.auth_headers_sent_total ?? 0);
  $("kpi-secrets").textContent = String(att.secret_pattern_matches_in_workspace ?? 0);
  $("kpi-secrets-sub").textContent = `${att.workspace_files_scanned_count ?? 0} files scanned · env ${att.secret_pattern_matches_in_env ?? 0}`;

  const stText = run.status || "COMPLETED";
  $("run-status-text").textContent = stText;
  $("run-status-pill").className = `pill ${stText === "COMPLETED" ? "ok" : stText === "FAILED" ? "err" : "warn"}`;

  // Update action dock links
  if (!api.staticReplay && run.run_id) {
    $("btn-download-diff").href = `/api/runs/${encodeURIComponent(run.run_id)}/diff`;
    $("btn-download-zip").href = `/api/runs/${encodeURIComponent(run.run_id)}/dossier.zip`;
  } else {
    $("btn-download-diff").classList.add("hidden");
    $("btn-download-zip").classList.add("hidden");
  }

  // Briefing audio
  if (!api.staticReplay && run.briefing_audio?.available && run.run_id) {
    $("audio-wrap").classList.remove("hidden");
    $("briefing-audio").src = `/api/runs/${encodeURIComponent(run.run_id)}/audio`;
  } else {
    $("audio-wrap").classList.add("hidden");
  }
}

function renderFindingsTable(run) {
  const tbody = $("findings-tbody");
  const rows = (run.findings || []).map((f) => {
    const pct = ((f.p_violation_bp ?? 0) / 100).toFixed(1);
    const pillCls = f.gate_decision === "VIOLATION" ? "err" : f.gate_decision === "CLEAN" ? "ok" : "warn";
    return `
      <tr>
        <td class="mono" style="font-weight:600;">${esc(f.clause_id)}</td>
        <td class="mono">${esc(f.code_file)}:${esc(f.symbol_name)}</td>
        <td><span class="pill ${pillCls}"><span class="pill-dot"></span>${esc(f.gate_decision)}</span></td>
        <td class="mono tnum">${pct}%</td>
        <td class="mono" style="font-size:0.75rem;color:var(--ink-secondary);">${esc(f.execution_origin || f.decision_model)}</td>
        <td><span class="pill ${f.resolution_status === "PATCHED_VERIFIED" || f.resolution_status === "CLEAN_NO_PATCH" ? "ok" : "warn"}">${esc(f.resolution_status)}</span></td>
      </tr>
    `;
  });
  tbody.innerHTML = rows.join("") || `<tr><td colspan="6" style="color:var(--ink-muted);">No findings recorded yet.</td></tr>`;
}

function renderConnectors(att) {
  const grid = $("connector-grid");
  const list = att?.connectors || [];
  if (!list.length) {
    grid.innerHTML = `<div class="conn-card"><div class="conn-name">No connector health snapshot yet</div></div>`;
    return;
  }
  grid.innerHTML = list
    .map((c) => {
      const ok = c.status === "HEALTHY" || c.status === "CONNECTED";
      const cls = ok ? "ok" : c.status === "DEGRADED" ? "warn" : "err";
      return `
        <div class="conn-card">
          <div class="conn-head">
            <span class="conn-name">${esc(c.name)}</span>
            <span class="pill ${cls}"><span class="pill-dot"></span>${esc(c.status)}</span>
          </div>
          <div class="conn-meta mono">${esc(c.gateway_host_masked || "sprite.internal")}</div>
          <div class="conn-meta tnum">${c.latency_ms != null ? `${c.latency_ms} ms` : "—"} · ${esc(c.detail || "")}</div>
        </div>
      `;
    })
    .join("");
}

function renderPatchesView(run) {
  const attempts = run.patch_attempts || [];
  const selector = $("patch-selector");
  if (!attempts.length) {
    selector.innerHTML = "";
    $("patch-meta-pills").innerHTML = "";
    $("diff-render-target").innerHTML = `<div class="diff-box" style="padding:16px;color:var(--ink-muted);">No patch attempts recorded.</div>`;
    return;
  }
  if (state.selectedAttemptIdx >= attempts.length) state.selectedAttemptIdx = 0;

  selector.innerHTML = attempts
    .map((a, idx) => {
      const active = idx === state.selectedAttemptIdx;
      const tag = a.rollback_confirmed ? "ROLLED BACK" : a.outcome;
      return `<button class="btn btn-sm ${active ? "btn-primary" : ""}" data-att-idx="${idx}">
        ${esc(a.clause_id)} #${a.attempt_number} · ${esc(tag)}
      </button>`;
    })
    .join("");

  selector.querySelectorAll("button").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedAttemptIdx = Number(btn.getAttribute("data-att-idx"));
      renderPatchesView(state.run);
    });
  });

  const att = attempts[state.selectedAttemptIdx];
  const guardPill = att.security_guard_passed
    ? `<span class="pill ok"><span class="pill-dot"></span>PatchGuard AST PASS</span>`
    : `<span class="pill err"><span class="pill-dot"></span>PatchGuard BLOCKED</span>`;
  const originPill = `<span class="pill"><span class="pill-dot"></span>${esc(att.execution_origin || att.model_used)}</span>`;
  const testPill = att.verification
    ? `<span class="pill ${att.verification.tests_failed === 0 ? "ok" : "warn"}"><span class="pill-dot"></span>pytest ${att.verification.tests_passed}/${att.verification.tests_total}</span>`
    : "";

  $("patch-meta-pills").innerHTML = `${guardPill}${originPill}${testPill}`;

  if (state.diffMode === "sbs") {
    renderSideBySideDiff($("diff-render-target"), att.unified_diff);
  } else {
    renderUnifiedDiff($("diff-render-target"), att.unified_diff);
  }
}

function renderExfilProbe(probe) {
  const el = $("exfil-probe-body");
  if (!probe) {
    el.innerHTML = `<p style="color:var(--ink-muted);font-size:var(--text-sm);">Click "Run Live Probe" to execute an isolated env -i subprocess check.</p>`;
    return;
  }
  const ok = probe.verdict === "ZERO_LEAK_CONFIRMED";
  el.innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
      <span class="pill ${ok ? "ok" : "err"}"><span class="pill-dot"></span>${esc(probe.verdict)}</span>
      <span class="pill tnum">Env Leaks: ${probe.attempted_env_dump_leaks ?? 0}</span>
      <span class="pill ${probe.attempted_gateway_config_read_blocked ? "ok" : "err"}">
        gateways.env Read Blocked: ${probe.attempted_gateway_config_read_blocked ? "YES" : "NO"}
      </span>
    </div>
    <div class="mono" style="font-size:0.76rem;color:var(--ink-secondary);">
      Subprocess visible env keys: ${esc((probe.subprocess_env_keys || []).join(", ") || "(none — empty env -i)")}
    </div>
  `;
}

function renderBudget(b) {
  if (!b) return;
  const spent = (b.est_spent_usd_bp ?? 0) / 10000;
  const cap = (b.cap_usd_bp ?? 8000) / 10000;
  const pct = Math.min(100, cap > 0 ? (spent / cap) * 100 : 0);
  $("nav-budget-text").textContent = `$${spent.toFixed(3)} / $${cap.toFixed(2)}`;
  const cls = b.kill_switch_level === "NORMAL" ? "ok" : b.kill_switch_level === "CACHED_ONLY" ? "err" : "warn";
  $("nav-budget-pill").className = `pill tnum ${cls}`;

  $("budget-panel-body").innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <span class="pill ${cls}"><span class="pill-dot"></span>Kill Switch: ${esc(b.kill_switch_level)}</span>
      <span class="mono tnum" style="font-size:var(--text-sm);">$${spent.toFixed(4)} / $${cap.toFixed(2)} (${pct.toFixed(1)}%)</span>
    </div>
    <div style="height:8px;border-radius:999px;background:var(--bg-inset);overflow:hidden;margin-bottom:12px;">
      <div style="height:100%;width:${pct.toFixed(1)}%;background:var(--accent);border-radius:999px;"></div>
    </div>
    <div class="mono tnum" style="font-size:0.78rem;color:var(--ink-secondary);display:flex;gap:14px;flex-wrap:wrap;">
      <span>LLM calls: ${b.llm_calls ?? 0}</span>
      <span>Tokens: ${(b.input_tokens_total ?? 0) + (b.output_tokens_total ?? 0)}</span>
      <span>Cache hits: ${b.cache_hits ?? 0}</span>
    </div>
  `;
}

async function renderHashChain() {
  const res = await verifyChainInBrowser(state.events);
  const cls = res.valid ? "ok" : "err";
  $("chain-badge").className = `pill ${cls}`;
  $("chain-badge-text").textContent = res.valid ? `SHA-256 Verified (${res.count})` : `Tamper at #${res.brokenSeq}`;

  $("chain-verify-banner").innerHTML = `
    <div class="pill ${cls}" style="width:100%;justify-content:space-between;padding:8px 12px;border-radius:var(--radius-sm);">
      <span><span class="pill-dot" style="display:inline-block;margin-right:6px;"></span>${esc(res.reason)}</span>
      <span class="mono">${esc((res.headHash || "").slice(0, 16))}…</span>
    </div>
  `;

  const list = $("chain-ledger-list");
  list.innerHTML = state.events
    .map((ev) => {
      const broken = !res.valid && res.brokenSeq === ev.seq;
      return `
        <div class="chain-row ${broken ? "broken" : ""}" data-ev-seq="${ev.seq}">
          <div style="display:flex;align-items:center;gap:10px;min-width:0;">
            <span class="mono" style="font-weight:600;color:var(--ink-muted);">#${ev.seq}</span>
            <span class="mono" style="font-weight:600;">${esc(ev.event_type)}</span>
            <span class="pill" style="padding:2px 8px;">${esc(ev.actor)}</span>
          </div>
          <span class="mono" style="color:var(--ink-secondary);">${esc((ev.event_hash || "").slice(0, 14))}…</span>
        </div>
      `;
    })
    .join("");

  list.querySelectorAll(".chain-row").forEach((row) => {
    row.addEventListener("click", () => {
      const seq = Number(row.getAttribute("data-ev-seq"));
      const ev = state.events.find((e) => e.seq === seq);
      if (ev) openDrawer(`Audit Block #${ev.seq}`, ev.event_type, ev);
    });
  });
}

async function renderAll() {
  if (!state.run) return;
  renderKpis(state.run);
  renderPipelineDiagram($("pipeline-svg-container"), state.run, state.events, (node) => {
    openDrawer(node.badge, node.title, node.detail);
  });
  renderConvergenceSpline($("convergence-svg-container"), state.run);
  renderCalibrationStrip($("calibration-svg-container"), state.run);
  renderFindingsTable(state.run);
  renderConnectors(state.run.attestation);
  renderPatchesView(state.run);
  renderExfilProbe(state.run.attestation?.sandbox_exfil_probe);
  renderBudget(state.run.budget);
  await renderHashChain();
}

async function loadInitial() {
  try {
    const data = await api.loadInitialData();
    state.run = data.run;
    state.events = structuredClone(data.events || []);
    state.originalEvents = structuredClone(data.events || []);
    state.tampered = false;
    $("btn-reset-chain").classList.add("hidden");

    if (data.staticReplay) {
      $("replay-banner").classList.remove("hidden");
      $("replay-run-id").textContent = data.run?.run_id || "";
      $("nav-mode-text").textContent = "Frozen Replay";
      $("btn-run-live").disabled = true;
      $("btn-run-exfil").disabled = true;
      $("btn-refresh-health").disabled = true;
    } else {
      $("nav-mode-text").textContent = "Live Sprite";
    }
    await renderAll();
  } catch (err) {
    $("hero-sub").textContent = `Unable to load audit run: ${err.message}`;
  }
}

function wireEvents() {
  // Tabs
  document.querySelectorAll(".nav-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-view");
      document.querySelectorAll(".nav-tab").forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
      document.querySelectorAll(".view-panel").forEach((p) => p.classList.toggle("active", p.id === `view-${target}`));
    });
  });

  // Diff toggle
  $("btn-diff-unified").addEventListener("click", () => {
    state.diffMode = "unified";
    $("btn-diff-unified").setAttribute("aria-pressed", "true");
    $("btn-diff-sbs").setAttribute("aria-pressed", "false");
    if (state.run) renderPatchesView(state.run);
  });
  $("btn-diff-sbs").addEventListener("click", () => {
    state.diffMode = "sbs";
    $("btn-diff-sbs").setAttribute("aria-pressed", "true");
    $("btn-diff-unified").setAttribute("aria-pressed", "false");
    if (state.run) renderPatchesView(state.run);
  });

  // Drawer close + Escape key
  $("btn-close-drawer").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDrawer();
  });

  // Web Crypto verify & 1-byte tamper simulator
  $("btn-verify-chain").addEventListener("click", () => renderHashChain());
  $("btn-tamper-chain").addEventListener("click", async () => {
    if (state.events.length < 2) return;
    state.events[1] = structuredClone(state.events[1]);
    state.events[1].payload = { ...state.events[1].payload, _tampered_byte: "X" };
    state.tampered = true;
    $("btn-reset-chain").classList.remove("hidden");
    await renderHashChain();
  });
  $("btn-reset-chain").addEventListener("click", async () => {
    state.events = structuredClone(state.originalEvents);
    state.tampered = false;
    $("btn-reset-chain").classList.add("hidden");
    await renderHashChain();
  });

  // Live actions
  $("btn-load-cached").addEventListener("click", loadInitial);

  $("btn-refresh-health").addEventListener("click", async () => {
    try {
      const att = await api.getConnectorsHealth(true);
      if (att && state.run) {
        state.run.attestation = att;
        renderConnectors(att);
        renderExfilProbe(att.sandbox_exfil_probe);
      }
    } catch (err) {
      openDrawer("Error", "Health Refresh Failed", { error: err.message });
    }
  });

  $("btn-run-exfil").addEventListener("click", async () => {
    try {
      const res = await api.runExfilProbe();
      renderExfilProbe(res);
    } catch (err) {
      openDrawer("Error", "Exfiltration Probe Failed", { error: err.message });
    }
  });

  $("btn-run-live").addEventListener("click", async () => {
    const btn = $("btn-run-live");
    btn.disabled = true;
    btn.textContent = "Running Audit…";
    try {
      const created = await api.startLiveRun(true);
      if (state.activeEs) state.activeEs.close();
      state.events = [];
      state.activeEs = api.subscribeRunStream(
        created.run_id,
        (ev) => {
          state.events.push(ev);
          renderHashChain();
        },
        async () => {
          const full = await api.getRun(created.run_id);
          state.run = full.run;
          state.events = structuredClone(full.events || []);
          state.originalEvents = structuredClone(full.events || []);
          await renderAll();
          btn.disabled = false;
          btn.textContent = "Run Live Audit";
        },
        () => {
          btn.disabled = false;
          btn.textContent = "Run Live Audit";
        }
      );
    } catch (err) {
      openDrawer("Live Run Notice", "Could not start live audit", { error: err.message });
      btn.disabled = false;
      btn.textContent = "Run Live Audit";
    }
  });
}

wireEvents();
loadInitial();