import { verifyChainInBrowser } from "./chain_verifier.js";
import {
  renderBriefingAndBox,
  renderChainLog,
  renderFindingsTable,
  renderKpis,
  renderPatchTheater,
  renderProofPanel,
  renderStateRail,
} from "./components.js";

let currentRun = null;
let currentEvents = [];
let tamperSimulated = false;
let activeVoiceNoteId = null;

const el = (id) => document.getElementById(id);

async function wakeSprite() {
  const banner = el("cold-wake-banner");
  const timer = setTimeout(() => banner.classList.remove("hidden"), 600);
  for (let i = 0; i < 6; i++) {
    try {
      const r = await fetch("/health");
      if (r.ok) {
        clearTimeout(timer);
        banner.classList.add("hidden");
        return true;
      }
    } catch (_) {}
    await new Promise((res) => setTimeout(res, Math.min(8000, 500 * 2 ** i)));
  }
  banner.textContent = "Sprite still waking — retrying on next click.";
  return false;
}

async function renderAll() {
  if (!currentRun) return;
  el("judge-summary").innerHTML = renderKpis(currentRun, currentEvents);
  el("proof-panel").innerHTML = renderProofPanel(currentRun.attestation);
  el("state-rail").innerHTML = renderStateRail(currentEvents);
  el("findings-table").innerHTML = renderFindingsTable(currentRun);
  el("patch-theater").innerHTML = renderPatchTheater(currentRun);
  el("briefing-panel").innerHTML = renderBriefingAndBox(currentRun);
  el("chain-log").innerHTML = renderChainLog(currentEvents);
  el("run-meta").textContent = `${currentRun.run_id} · ${currentRun.mode} · ${currentRun.status}`;
  el("btn-diff").href = `/api/runs/${currentRun.run_id}/diff`;
  el("btn-zip").href = `/api/runs/${currentRun.run_id}/dossier.zip`;
  await runBrowserChainVerify();
}

async function runBrowserChainVerify() {
  const cloned = structuredClone(currentEvents);
  if (tamperSimulated && cloned.length >= 2) {
    cloned[1].payload = { ...cloned[1].payload, tampered_byte: "X" };
  }
  const res = await verifyChainInBrowser(cloned);
  const box = el("chain-verdict");
  box.className = `verdict ${res.valid ? "ok" : "err"}`;
  box.textContent = res.valid
    ? `${res.reason} · head ${res.headHash.slice(0, 16)}…`
    : `TAMPER DETECTED: ${res.reason}`;
}

async function loadCachedDemo() {
  tamperSimulated = false;
  const r = await fetch("/api/demo/cached");
  const data = await r.json();
  currentRun = data.run;
  currentEvents = data.events || [];
  await renderAll();
}

async function refreshAttestation() {
  const r = await fetch("/api/connectors/health?refresh=true");
  const proof = await r.json();
  if (currentRun) currentRun.attestation = proof;
  el("proof-panel").innerHTML = renderProofPanel(proof);
}

async function runExfilProbe() {
  const out = el("exfil-output");
  out.classList.remove("hidden");
  out.textContent = "Running isolated env -i exfiltration probe…";
  const r = await fetch("/api/security/exfil-probe", { method: "POST" });
  const data = await r.json();
  out.textContent = JSON.stringify(data, null, 2);
}

async function triggerLiveRun() {
  const r = await fetch("/api/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      mode: "LIVE_SEED",
      voice_note_id: activeVoiceNoteId,
      simulate_first_pass_rollback: true,
    }),
  });
  if (r.status === 429) {
    const err = await r.json();
    alert(err.detail?.message || "Rate limit active — using cached demo.");
    return;
  }
  const { run_id, stream_url } = await r.json();
  currentEvents = [];
  const es = new EventSource(stream_url);
  es.addEventListener("audit_event", async (evt) => {
    currentEvents.push(JSON.parse(evt.data));
    el("state-rail").innerHTML = renderStateRail(currentEvents);
    el("chain-log").innerHTML = renderChainLog(currentEvents);
  });
  es.addEventListener("done", async () => {
    es.close();
    const fin = await fetch(`/api/runs/${run_id}`);
    const data = await fin.json();
    currentRun = data.run;
    currentEvents = data.events || [];
    await renderAll();
  });
  es.onerror = async () => {
    es.close();
    // Automatic polling fallback
    for (let i = 0; i < 30; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      const snap = await (await fetch(`/api/runs/${run_id}`)).json();
      currentRun = snap.run;
      currentEvents = snap.events || [];
      await renderAll();
      if (["COMPLETED", "COMPLETED_DEGRADED", "FAILED"].includes(currentRun.status)) break;
    }
  };
}

function wireEvents() {
  el("btn-demo").addEventListener("click", loadCachedDemo);
  el("btn-live").addEventListener("click", triggerLiveRun);
  el("btn-rescan").addEventListener("click", refreshAttestation);
  el("btn-exfil").addEventListener("click", runExfilProbe);
  el("btn-verify-chain").addEventListener("click", runBrowserChainVerify);
  el("btn-tamper").addEventListener("click", async () => {
    tamperSimulated = !tamperSimulated;
    el("btn-tamper").textContent = tamperSimulated ? "Reset Tamper Simulation" : "Simulate 1-Byte Tamper";
    await runBrowserChainVerify();
  });
  el("btn-theme").addEventListener("click", () => {
    const html = document.documentElement;
    html.dataset.theme = html.dataset.theme === "ink" ? "paper" : "ink";
  });
  el("btn-voice").addEventListener("click", () => el("voice-drawer").classList.toggle("hidden"));

  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const r = await fetch(`/api/voice-notes?sample_id=${btn.dataset.sample}`, { method: "POST" });
      const vd = await r.json();
      activeVoiceNoteId = vd.voice_note_id;
      el("voice-status").textContent = `Active Directive (${vd.deepgram_model}): "${vd.transcript}" → Filters: [${vd.extracted_clause_filters.join(", ")}]`;
    });
  });

  el("btn-upload-voice").addEventListener("click", async () => {
    const f = el("voice-file").files?.[0];
    if (!f) return alert("Select a short WAV/MP3 audio file first.");
    const fd = new FormData();
    fd.append("audio", f);
    const r = await fetch("/api/voice-notes", { method: "POST", body: fd });
    const vd = await r.json();
    activeVoiceNoteId = vd.voice_note_id;
    el("voice-status").textContent = `Transcribed (${vd.deepgram_model}): "${vd.transcript}" → Filters: [${vd.extracted_clause_filters.join(", ")}]`;
  });

  window.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT") return;
    if (e.key.toLowerCase() === "d") loadCachedDemo();
    if (e.key.toLowerCase() === "v") runBrowserChainVerify();
  });
}

(async function boot() {
  wireEvents();
  await wakeSprite();
  await loadCachedDemo();
})();