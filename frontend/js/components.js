/** Pure DOM renderers for ClauseFork panels. */

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export function renderKpis(run, events) {
  const m = run.summary_metrics || {};
  const att = run.attestation || {};
  const spent = ((run.budget?.est_spent_usd_bp || 0) / 10000).toFixed(4);
  const items = [
    ["Secrets in VM", `${att.secret_pattern_matches_in_env ?? 0} env · ${att.secret_pattern_matches_in_workspace ?? 0} files`],
    ["Auth Headers Sent", `${att.auth_headers_sent_total ?? 0} / ${att.gateway_requests_recorded ?? 0}`],
    ["Tests Before → After", `${m.baseline_tests_failed ?? 0} fail → ${m.final_tests_passed ?? 0}/${m.final_tests_total ?? 0} pass`],
    ["Rollbacks Proven", `${m.patches_rolled_back ?? 0} rolled back · ${m.patches_verified ?? 0} verified`],
    ["SHA-256 Chain", `${events.length} blocks · ${(run.chain_head_hash || "").slice(0, 10)}…`],
    ["Est. Fly Spend", `$${spent} / $0.80 cap`],
  ];
  return items
    .map(([k, v]) => `<div class="kpi"><div class="kpi-label">${esc(k)}</div><div class="kpi-val">${esc(v)}</div></div>`)
    .join("");
}

export function renderProofPanel(proof) {
  if (!proof) return "<p class='small'>No attestation loaded.</p>";
  const chips = (proof.connector_live_checks || [])
    .map((c) => {
      const cls = c.status === "OK" ? "ok" : c.status === "UNCONFIGURED" ? "warn" : "err";
      return `<span class="badge ${cls}" title="${esc(c.proof_detail)}">${esc(c.name.toUpperCase())}: ${esc(c.status)} (${c.latency_ms}ms)</span>`;
    })
    .join("");
  return `
    <div class="chips">${chips}</div>
    <div class="mono small">
      env_scanned=${proof.env_vars_scanned_count} · env_secrets=${proof.secret_pattern_matches_in_env} ·
      workspace_secrets=${proof.secret_pattern_matches_in_workspace} · git_secret_files=${proof.git_tracked_secret_files} ·
      auth_headers_sent=${proof.auth_headers_sent_total}
    </div>
  `;
}

export function renderStateRail(events) {
  const seen = [];
  for (const ev of events) {
    if (!seen.includes(ev.state)) seen.push(ev.state);
  }
  return seen
    .map((st) => {
      const cls = st === "ROLLBACK_REJECTED" ? "rollback" : "done";
      return `<span class="rail-node ${cls}">${esc(st)}</span>`;
    })
    .join("");
}

export function renderFindingsTable(run) {
  const findings = run.findings || [];
  if (!findings.length) return "<p class='small'>No findings recorded.</p>";
  const rows = findings
    .map((f) => {
      const m = (run.matches || []).find((x) => x.match_id === f.match_id) || {};
      const badgeCls = f.resolution_status === "PATCHED_VERIFIED" ? "ok" : f.gate_decision === "VIOLATION" ? "err" : "warn";
      return `<tr>
        <td><strong>${esc(f.clause_id)}</strong><div class="small">Box: ${esc(m.box_file_id || "seed")}</div></td>
        <td class="mono">${esc(f.code_file)}:${f.line_start}-${f.line_end}<div class="small">${esc(f.symbol_name)}</div></td>
        <td>${(f.p_violation_bp / 100).toFixed(1)}% <div class="small">${esc(f.decision_model)}</div></td>
        <td><span class="badge ${badgeCls}">${esc(f.resolution_status)}</span>${f.injection_flag ? ' <span class="badge warn">Injection Blocked</span>' : ""}</td>
        <td>${esc(f.rationale)}</td>
      </tr>`;
    })
    .join("");
  return `<table>
    <thead><tr><th>Clause &amp; Box ID</th><th>Code Location</th><th>Decision Gate</th><th>Status</th><th>Rationale</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>`;
}

export function renderPatchTheater(run) {
  const attempts = run.patch_attempts || [];
  if (!attempts.length) return "<p class='small'>No patch attempts yet.</p>";
  return attempts
    .map((a) => {
      const isOk = a.outcome === "ACCEPTED";
      const cls = isOk ? "accepted" : "rolled-back";
      const badge = isOk ? "ok" : "err";
      const v = a.verification;
      const testLine = v ? `pytest: ${v.tests_passed}/${v.tests_total} passed (${v.tests_failed} failed, ${v.duration_ms}ms)` : "blocked pre-apply";
      const rbLine = a.rollback_confirmed ? ` · Worktree destroyed cleanly in ${a.rollback_ms}ms` : "";
      return `<div class="attempt-card ${cls}">
        <div class="card-head">
          <div>
            <strong>${esc(a.clause_id)} — Attempt #${a.attempt_number}</strong>
            <span class="badge ${badge}">${esc(a.outcome)}</span>
            <span class="small mono"> (${esc(a.strategy_label)})</span>
          </div>
          <span class="small mono">+${a.lines_added}/-${a.lines_removed} lines · ${esc(testLine)}${esc(rbLine)}</span>
        </div>
        ${a.discarded_reason ? `<div class="small" style="color:var(--err);margin-bottom:0.4rem;">${esc(a.discarded_reason)}</div>` : ""}
        <pre class="codebox">${esc(a.unified_diff)}</pre>
      </div>`;
    })
    .join("");
}

export function renderBriefingAndBox(run) {
  const audio = run.briefing_audio;
  const box = run.box_dossier;
  const audioHtml = audio && audio.status === "READY"
    ? `<audio controls style="width:100%;margin-bottom:0.5rem;" src="${esc(audio.local_url)}"></audio>
       <div class="small mono">cache_hit=${audio.cache_hit} · ${audio.wav_size_bytes} bytes</div>
       <p class="small">${esc(audio.script_text)}</p>`
    : `<p class="small">${esc(audio?.script_text || "Audio briefing skipped or unavailable (local dossier intact).")}</p>`;

  const boxHtml = box && box.uploaded_files?.length
    ? `<div class="small mono" style="margin-top:0.65rem;"><strong>Box Folder:</strong> ${esc(box.folder_name)} (${box.uploaded_files.length} files)</div>
       <ul class="small mono">${box.uploaded_files.map((f) => `<li>${esc(f.name)} — ID ${esc(f.box_file_id)} (${f.size_bytes} B)</li>`).join("")}</ul>`
    : `<p class="small mono">Local dossier ready for download via .zip (Box upload pending connector config).</p>`;

  return audioHtml + boxHtml;
}

export function renderChainLog(events) {
  return events
    .map(
      (e) => `<div class="chain-row mono">
        <strong>#${e.seq}</strong> [${esc(e.actor)}] ${esc(e.event_type)}
        <div class="small">hash: ${esc(e.event_hash.slice(0, 24))}… ← prev: ${esc(e.prev_hash.slice(0, 12))}…</div>
      </div>`
    )
    .join("");
}