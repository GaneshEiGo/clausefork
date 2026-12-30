/**
 * Custom Curvy SVG Charts for ClauseFork v2.0:
 *   1. Test Convergence Spline (baseline -> rollback dip -> 9/9 verified)
 *   2. Gemini `noul` Calibration Dot-Strip (negative control vs drift separation)
 */

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildSmoothPath(points) {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const cx = (p0.x + p1.x) / 2;
    d += ` C ${cx} ${p0.y}, ${cx} ${p1.y}, ${p1.x} ${p1.y}`;
  }
  return d;
}

export function renderConvergenceSpline(container, run) {
  const sm = run?.summary_metrics || {};
  const total = sm.final_tests_total || 9;
  const baselinePassed = Math.max(0, total - (sm.baseline_tests_failed ?? 6));

  const series = [{ label: "Baseline", passed: baselinePassed, rolledBack: false }];
  for (const att of run?.patch_attempts || []) {
    const v = att.verification;
    if (!v) continue;
    series.push({
      label: `${att.clause_id.replace("FIN-SEC-", "C")}${att.rollback_confirmed ? " (RB)" : ""}`,
      passed: v.tests_passed ?? 0,
      rolledBack: Boolean(att.rollback_confirmed),
    });
  }
  if (series.length === 1) {
    series.push({ label: "Final", passed: sm.final_tests_passed ?? total, rolledBack: false });
  }

  const W = 540;
  const H = 210;
  const padL = 42;
  const padR = 22;
  const padT = 22;
  const padB = 36;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const pts = series.map((s, idx) => ({
    ...s,
    x: padL + (series.length === 1 ? plotW / 2 : (idx / (series.length - 1)) * plotW),
    y: padT + plotH - (Math.min(total, Math.max(0, s.passed)) / total) * plotH,
  }));

  const splineD = buildSmoothPath(pts);
  const areaD = `${splineD} L ${pts[pts.length - 1].x} ${padT + plotH} L ${pts[0].x} ${padT + plotH} Z`;

  const gridY = [0, Math.round(total / 3), Math.round((total * 2) / 3), total]
    .map((val) => {
      const y = padT + plotH - (val / total) * plotH;
      return `
        <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(11,11,13,0.07)" stroke-width="1" />
        <text x="${padL - 8}" y="${y + 3.5}" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="10" fill="#727885">${val}</text>
      `;
    })
    .join("");

  const markers = pts
    .map((p) => {
      const fill = p.rolledBack ? "#B45309" : p.passed === total ? "#0F766E" : "#0057FF";
      return `
        <circle cx="${p.x}" cy="${p.y}" r="5" fill="#FFFFFF" stroke="${fill}" stroke-width="2.2" />
        <text x="${p.x}" y="${p.y - 10}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="10" font-weight="600" fill="${fill}">
          ${p.passed}/${total}
        </text>
        <text x="${p.x}" y="${H - 12}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#525660">
          ${esc(p.label)}
        </text>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Test convergence spline chart">
      <defs>
        <linearGradient id="conv-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#0057FF" stop-opacity="0.11" />
          <stop offset="100%" stop-color="#0057FF" stop-opacity="0.00" />
        </linearGradient>
      </defs>
      ${gridY}
      <path d="${areaD}" fill="url(#conv-fill)" />
      <path d="${splineD}" fill="none" stroke="#0057FF" stroke-width="2.2" stroke-linecap="round" />
      ${markers}
    </svg>
  `;
}

export function renderCalibrationStrip(container, run) {
  const findings = run?.findings || [];
  const W = 540;
  const H = 210;
  const padL = 88;
  const padR = 24;
  const padT = 30;
  const plotW = W - padL - padR;

  const xOf = (pct) => padL + (Math.max(0, Math.min(100, pct)) / 100) * plotW;

  // Threshold bands: 0-15% Clean, 15-80% Abstain, 80-100% Violation
  const cleanW = xOf(15) - xOf(0);
  const abstainW = xOf(80) - xOf(15);
  const violW = xOf(100) - xOf(80);
  const rowStep = findings.length > 0 ? Math.min(34, 130 / findings.length) : 32;
  const plotH = Math.max(118, findings.length * rowStep + 18);

  const rows = findings
    .map((f, idx) => {
      const pct = (f.p_violation_bp ?? 0) / 100;
      const y = padT + 22 + idx * rowStep;
      const x = xOf(pct);
      const isViol = f.gate_decision === "VIOLATION";
      const color = isViol ? "#0057FF" : "#0F766E";
      return `
        <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(11,11,13,0.08)" stroke-width="1" />
        <text x="${padL - 10}" y="${y + 4}" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="10.5" font-weight="600" fill="#0B0B0D">
          ${esc(f.clause_id)}
        </text>
        <circle cx="${x}" cy="${y}" r="6" fill="#FFFFFF" stroke="${color}" stroke-width="2.4" />
        <text x="${pct > 82 ? x - 12 : x + 12}" y="${y + 3.5}" text-anchor="${pct > 82 ? "end" : "start"}"
              font-family="IBM Plex Mono, monospace" font-size="10" font-weight="600" fill="${color}">
          ${pct.toFixed(1)}%
        </text>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Gemini noul calibration probability strip">
      <rect x="${xOf(0)}" y="${padT}" width="${cleanW}" height="${plotH}" fill="rgba(15,118,110,0.05)" />
      <rect x="${xOf(15)}" y="${padT}" width="${abstainW}" height="${plotH}" fill="rgba(11,11,13,0.02)" />
      <rect x="${xOf(80)}" y="${padT}" width="${violW}" height="${plotH}" fill="rgba(0,87,255,0.05)" />
      <line x1="${xOf(15)}" y1="${padT}" x2="${xOf(15)}" y2="${padT + plotH}" stroke="rgba(15,118,110,0.35)" stroke-dasharray="3 3" />
      <line x1="${xOf(80)}" y1="${padT}" x2="${xOf(80)}" y2="${padT + plotH}" stroke="rgba(0,87,255,0.35)" stroke-dasharray="3 3" />
      <text x="${xOf(7.5)}" y="20" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#0F766E">CLEAN ≤15%</text>
      <text x="${xOf(47.5)}" y="20" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#727885">ABSTAIN BAND</text>
      <text x="${xOf(90)}" y="20" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#0057FF">DRIFT ≥80%</text>
      ${rows}
      <text x="${xOf(0)}" y="${H - 10}" text-anchor="start" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#727885">0%</text>
      <text x="${xOf(50)}" y="${H - 10}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#727885">50%</text>
      <text x="${xOf(100)}" y="${H - 10}" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#727885">100%</text>
    </svg>
  `;
}