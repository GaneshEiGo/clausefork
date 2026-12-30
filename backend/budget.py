"""Model-based budget ledger with atomic reservation and hard spend kill-switches ($0.80 cap).

ClauseFork intentionally does NOT store a Fly org token inside the Sprite to
preserve the Zero-Secrets-in-VM proof. Spend is tracked locally via a call
ledger with atomic pre-flight reservation and manual billing reconciliation.
"""

from __future__ import annotations

import threading

from backend.database import RunDatabase
from backend.models import BudgetSnapshot

# Basis points of USD ($1.00 = 10000 bp, $0.0001 = 1 bp)
COST_BP = {
    "gemini_decision": 1,    # ~$0.0001 per decision gate (output_tokens=0)
    "gemini_pro": 120,       # ~$0.012 per patch synthesis
    "deepgram_tts": 130,     # ~$0.013 per 40s WAV (0 when cached)
    "deepgram_stt": 45,      # ~$0.0045 per short voice note
    "compute_run": 9,        # ~$0.0009 per 90s Sprite run
}

# Conservative upper-bound estimate for one full uncached live seed run (in bp)
LIVE_RUN_PREFLIGHT_BP = 520  # ~$0.052 worst-case uncached


class BudgetLedger:
    """Thread-safe local spend tracker with atomic reserve/settle and tiered kill-switches."""

    def __init__(self, db: RunDatabase, cap_usd: float = 0.80) -> None:
        self._db = db
        self._lock = threading.Lock()
        saved = db.load_budget_json()
        if saved:
            self._state = BudgetSnapshot.model_validate_json(saved)
        else:
            self._state = BudgetSnapshot(cap_usd_bp=min(8000, int(round(cap_usd * 10000))))
            self._persist()

    def _effective_spend_bp(self) -> int:
        base = self._state.est_spent_usd_bp + self._state.reserved_usd_bp
        if self._state.reconciled_usd_bp is not None:
            return max(base, self._state.reconciled_usd_bp + self._state.reserved_usd_bp)
        return base

    def _recompute_kill_switch(self) -> None:
        spent = self._effective_spend_bp()
        cap = self._state.cap_usd_bp
        if spent >= min(7500, cap):
            self._state.kill_switch_level = "CACHED_ONLY"
        elif spent >= 6500:
            self._state.kill_switch_level = "PRO_CAPPED"
        elif spent >= 5500:
            self._state.kill_switch_level = "GATES_CAPPED"
        elif spent >= 4000:
            self._state.kill_switch_level = "TTS_LIMITED"
        else:
            self._state.kill_switch_level = "NORMAL"

    def _persist(self) -> None:
        self._recompute_kill_switch()
        self._db.save_budget_json(self._state.model_dump_json())

    def snapshot(self) -> BudgetSnapshot:
        with self._lock:
            return self._state.model_copy(deep=True)

    def can_spend_paid_api(self) -> bool:
        with self._lock:
            return self._state.kill_switch_level != "CACHED_ONLY"

    def reserve(self, bp: int = LIVE_RUN_PREFLIGHT_BP) -> bool:
        """Atomically reserve pre-flight budget; returns False if cap would be exceeded."""
        with self._lock:
            if self._effective_spend_bp() + bp > self._state.cap_usd_bp:
                return False
            self._state.reserved_usd_bp += bp
            self._persist()
            return True

    def release_reservation(self, bp: int = LIVE_RUN_PREFLIGHT_BP) -> BudgetSnapshot:
        with self._lock:
            self._state.reserved_usd_bp = max(0, self._state.reserved_usd_bp - bp)
            self._persist()
            return self._state.model_copy(deep=True)

    def record_call(
        self,
        kind: str,
        *,
        cached: bool = False,
        input_tokens: int = 0,
        output_tokens: int = 0,
    ) -> BudgetSnapshot:
        with self._lock:
            self._state.input_tokens_total += max(0, int(input_tokens))
            self._state.output_tokens_total += max(0, int(output_tokens))
            if cached:
                self._state.cache_hits += 1
            else:
                self._state.cache_misses += 1
                self._state.est_spent_usd_bp += COST_BP.get(kind, 1)
                if kind in ("gemini_decision", "gemini_pro"):
                    self._state.llm_calls += 1
                elif kind == "deepgram_tts":
                    self._state.tts_calls += 1
                elif kind == "deepgram_stt":
                    self._state.stt_calls += 1
            self._persist()
            return self._state.model_copy(deep=True)

    def lower_cap(self, new_cap_usd: float) -> BudgetSnapshot:
        with self._lock:
            new_bp = max(1000, min(8000, int(round(new_cap_usd * 10000))))
            self._state.cap_usd_bp = min(self._state.cap_usd_bp, new_bp)
            self._persist()
            return self._state.model_copy(deep=True)

    def reconcile(self, actual_usd: float) -> BudgetSnapshot:
        with self._lock:
            self._state.reconciled_usd_bp = max(0, int(round(actual_usd * 10000)))
            self._persist()
            return self._state.model_copy(deep=True)