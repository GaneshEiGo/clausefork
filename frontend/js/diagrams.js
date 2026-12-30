/**
 * Custom Curvy SVG Bezier Execution Pipeline DAG for ClauseFork v2.0.
 * Strict monochrome + Electrical Blue (#0057FF) active/focus accents.
 * Click any stage node to inspect detailed stage telemetry in the Liquid Glass drawer.
 */

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderPipelineDiagram(container, run, events, onSelectNode) {
  const sm = run?.summary_metrics || {};
  const rollbacks = sm.patches_rolled_back ?? 0;
  const clauses = sm.clauses_checked ?? 0;
  const violations = sm.violations_found ?? 0;
  const verified = sm.patches_verified ?? 0;
  const finalPassed = sm.final_tests_passed ?? 0;
  const finalTotal = sm.final_tests_total ?? 9;

  const nodes = [
    {
      id: "box",
      x: 24,
      y: 72,
      title: "Box Policy",
      sub: `${clauses} clauses parsed`,
      badge: "BOX",
      status: "ok",
      detail: {
        stage: "INGEST_POLICY",
        source: run?.policy_source || "FIN-SEC-2026_Payment_Security_Policy.md",
        clauses_checked: clauses,
        connector: "Box Gateway (zero-secret)",
      },
    },
    {
      id: "pinecone",
      x: 214,
      y: 72,
      title: "Pinecone Index",
      sub: `${(run?.matches || []).length} code matches`,
      badge: "RETRIEVE",
      status: "ok",
      detail: {
        stage: "INDEX_AND_RETRIEVE",
        retrieval_mode: run?.backends?.retrieval || "LOCAL_BM25_FALLBACK",
        matches_count: (run?.matches || []).length,
      },
    },
    {
      id: "gemini",
      x: 404,
      y: 72,
      title: String(run?.backends?.gate || "").includes("heuristic") ? "Policy Gate (Fallback)" : "Gemini noul Gate",
      sub: `${violations} drift · ${Math.max(0, (sm.clauses_checked ?? 0) - violations)} clean`,
      badge: "CALIBRATE",
      status: "accent",
      detail: {
        stage: "EVALUATE_CLAUSES",
        decision_model: run?.backends?.gate || "unreported",
        execution_origin: !run?.backends?.gate ? "UNKNOWN" : String(run.backends.gate).includes("heuristic") ? "DETERMINISTIC_FALLBACK" : "LIVE_GATEWAY",
        violations_found: violations,
        abstentions: sm.abstentions ?? 0,
      },
    },
    {
      id: "guard",
      x: 594,
      y: 72,
      title: "PatchGuard AST",
      sub: `${(run?.patch_attempts || []).length} diffs vetted`,
      badge: "GUARD",
      status: "ok",
      detail: {
        stage: "PATCH_SECURITY_GUARD",
        layers: ["Unified Diff Path/Hunk/Egress Guard", "Post-Apply Python AST Guard"],
        attempts_total: (run?.patch_attempts || []).length,
      },
    },
    {
      id: "sandbox",
      x: 784,
      y: 72,
      title: "Worktree Sandbox",
      sub: `${finalPassed}/${finalTotal} pytest pass`,
      badge: rollbacks > 0 ? `${rollbacks} ROLLBACK` : "ISOLATED",
      status: rollbacks > 0 ? "warn" : "ok",
      detail: {
        stage: "SANDBOX_VERIFY",
        isolation: run?.isolation_posture || {},
        baseline_failed: sm.baseline_tests_failed ?? 0,
        final_passed: finalPassed,
        final_total: finalTotal,
        patches_rolled_back: rollbacks,
      },
    },
    {
      id: "dossier",
      x: 974,
      y: 72,
      title: "SHA-256 Dossier",
      sub: `${(events || []).length} sealed blocks`,
      badge: `${verified} VERIFIED`,
      status: "ok",
      detail: {
        stage: "SEAL_AND_EXPORT",
        chain_head_hash: run?.chain_head_hash || "",
        stable_digest: run?.stable_digest || "",
        box_dossier: run?.box_dossier || null,
      },
    },
  ];

  const boxW = 158;
  const boxH = 74;

  // Forward smooth cubic Bezier connectors between adjacent nodes
  const edges = [];
  for (let i = 0; i < nodes.length - 1; i += 1) {
    const a = nodes[i];
    const b = nodes[i + 1];
    const x1 = a.x + boxW;
    const y1 = a.y + boxH / 2;
    const x2 = b.x;
    const y2 = b.y + boxH / 2;
    const cx = (x1 + x2) / 2;
    edges.push(
      `<path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="rgba(11,11,13,0.22)" stroke-width="1.6" marker-end="url(#arrow-mono)" />`
    );
  }

  // Curved Rollback Feedback Arc from Worktree Sandbox back to PatchGuard AST
  const guardNode = nodes[3];
  const sandNode = nodes[4];
  const rx1 = sandNode.x + boxW * 0.5;
  const ry1 = sandNode.y + boxH;
  const rx2 = guardNode.x + boxW * 0.5;
  const ry2 = guardNode.y + boxH;
  const rollbackArc =
    rollbacks > 0
      ? `
    <path d="M ${rx1} ${ry1} C ${rx1} ${ry1 + 56}, ${rx2} ${ry2 + 56}, ${rx2} ${ry2 + 4}"
          fill="none" stroke="#B45309" stroke-width="1.6" stroke-dasharray="5 4"
          marker-end="url(#arrow-warn)" />
    <rect x="${(rx1 + rx2) / 2 - 86}" y="${ry1 + 32}" width="172" height="22" rx="11"
          fill="#FFFFFF" stroke="rgba(180,83,9,0.32)" stroke-width="1" />
    <text x="${(rx1 + rx2) / 2}" y="${ry1 + 46}" text-anchor="middle"
          font-family="IBM Plex Mono, monospace" font-size="10.5" fill="#B45309" font-weight="500">
      Attempt #1 Rollback → Retry
    </text>`
      : "";

  const statusColor = (st) => {
    if (st === "accent") return "#0057FF";
    if (st === "warn") return "#B45309";
    return "#0F766E";
  };

  const nodesSvg = nodes
    .map(
      (n) => `
    <g class="dag-node" data-node-id="${esc(n.id)}" tabindex="0" role="button" aria-label="Inspect ${esc(n.title)}">
      <rect class="node-box" x="${n.x}" y="${n.y}" width="${boxW}" height="${boxH}" rx="12"
            fill="#FFFFFF" stroke="rgba(11,11,13,0.14)" stroke-width="1.2" />
      <circle cx="${n.x + 14}" cy="${n.y + 18}" r="3.5" fill="${statusColor(n.status)}" />
      <text x="${n.x + 24}" y="${n.y + 21.5}" font-family="IBM Plex Mono, monospace"
            font-size="9.5" font-weight="600" fill="#727885" letter-spacing="0.04em">${esc(n.badge)}</text>
      <text x="${n.x + 12}" y="${n.y + 43}" font-family="-apple-system, BlinkMacSystemFont, sans-serif"
            font-size="13" font-weight="600" fill="#0B0B0D">${esc(n.title)}</text>
      <text x="${n.x + 12}" y="${n.y + 60}" font-family="IBM Plex Mono, monospace"
            font-size="10.5" fill="#525660">${esc(n.sub)}</text>
    </g>`
    )
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 1156 210" role="img" aria-label="ClauseFork deterministic 6-stage pipeline with rollback loop">
      <defs>
        <marker id="arrow-mono" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="rgba(11,11,13,0.34)" />
        </marker>
        <marker id="arrow-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#B45309" />
        </marker>
      </defs>
      <text x="24" y="34" font-family="IBM Plex Mono, monospace" font-size="11" fill="#727885">
        FIXED-DAG PIPELINE · ZERO AUTONOMOUS TOOL-CALL LOOP · ENV-ISOLATED WORKTREE
      </text>
      ${edges.join("")}
      ${rollbackArc}
      ${nodesSvg}
    </svg>
  `;

  container.querySelectorAll(".dag-node").forEach((el) => {
    const activate = () => {
      const id = el.getAttribute("data-node-id");
      const found = nodes.find((n) => n.id === id);
      if (found && onSelectNode) onSelectNode(found);
    };
    el.addEventListener("click", activate);
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        activate();
      }
    });
  });
}