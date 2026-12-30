/**
 * ClauseFork v2.0 API Client with automatic Frozen Static Replay detection.
 * Falls back cleanly to `./replay_data.json` when hosted statically (e.g., GitHub Pages).
 */

export class ClauseForkApiClient {
  constructor() {
    this.staticReplay = false;
    this.replayBundle = null;
  }

  async _fetchJson(url, options = {}) {
    const res = await fetch(url, options);
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        detail = body?.detail?.message || body?.detail || detail;
      } catch {
        // ignore JSON parse error
      }
      throw new Error(detail);
    }
    return res.json();
  }

  async loadInitialData() {
    // 1. Try live FastAPI backend first
    try {
      const data = await this._fetchJson("/api/demo/cached");
      this.staticReplay = false;
      return { staticReplay: false, ...data };
    } catch {
      // 2. Fallback to frozen static replay bundle
      const replay = await this._fetchJson("./replay_data.json");
      this.staticReplay = true;
      this.replayBundle = replay;
      return { staticReplay: true, ...replay };
    }
  }

  async getConnectorsHealth(refresh = false) {
    if (this.staticReplay) {
      return this.replayBundle?.run?.attestation || null;
    }
    return this._fetchJson(`/api/connectors/health?refresh=${refresh ? "true" : "false"}`);
  }

  async getBudget() {
    if (this.staticReplay) {
      return this.replayBundle?.run?.budget || null;
    }
    return this._fetchJson("/api/budget");
  }

  async runExfilProbe() {
    if (this.staticReplay) {
      return this.replayBundle?.run?.attestation?.sandbox_exfil_probe || null;
    }
    return this._fetchJson("/api/security/exfil-probe", { method: "POST" });
  }

  async startLiveRun(simulateRollback = true) {
    if (this.staticReplay) {
      throw new Error("Live runs are disabled in Frozen Static Replay mode.");
    }
    return this._fetchJson("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: "LIVE_SEED",
        simulate_first_pass_rollback: simulateRollback,
      }),
    });
  }

  async getRun(runId) {
    if (this.staticReplay) {
      return this.replayBundle;
    }
    return this._fetchJson(`/api/runs/${encodeURIComponent(runId)}`);
  }

  subscribeRunStream(runId, onEvent, onDone, onError) {
    const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/stream`);
    es.addEventListener("audit_event", (ev) => {
      try {
        onEvent(JSON.parse(ev.data));
      } catch {
        // ignore malformed SSE frame
      }
    });
    es.addEventListener("done", (ev) => {
      es.close();
      try {
        onDone(JSON.parse(ev.data));
      } catch {
        onDone({ run_id: runId });
      }
    });
    es.onerror = (err) => {
      es.close();
      if (onError) onError(err);
    };
    return es;
  }
}