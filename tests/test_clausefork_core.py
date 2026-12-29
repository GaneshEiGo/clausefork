"""Comprehensive unit, security, sandbox rollback, and API tests for ClauseFork.

Compatible with both `python3 -m unittest discover -s tests -v` and `pytest`.
"""

from __future__ import annotations

import asyncio
import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.budget import BudgetLedger
from backend.config import GatewayRegistry, load_settings
from backend.connectors.box_client import build_box_multipart_fields
from backend.connectors.pinecone_client import PINECONE_API_VERSION
from backend.database import RunDatabase
from backend.engine.orchestrator import ClauseForkOrchestrator
from backend.main import create_app
from backend.models import CreateRunRequest, RunState
from backend.security.hash_chain import (
    GENESIS_HASH,
    build_audit_event,
    compute_stable_digest,
    verify_hash_chain,
)
from backend.security.patch_guard import validate_unified_diff
from backend.security.redactor import redact_text
from backend.security.zero_secrets_probe import run_sandbox_exfiltration_probe


class TestSecurityAndInvariants(unittest.TestCase):
    def test_gateway_registry_masks_urls(self) -> None:
        reg = GatewayRegistry({"box": "http://sprite.internal/v1/gateway/box/secret-token-123"})
        self.assertNotIn("secret-token-123", repr(reg))
        self.assertNotIn("secret-token-123", str(reg))
        self.assertIn("<redacted>", reg.masked_host("box"))

    def test_redactor_scrubs_secrets_and_pan(self) -> None:
        raw = (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
            "key=AIzaSyDummyKey1234567890123456789012345 "
            "ghp_1234567890abcdefghijklmnopqrstuvwx "
            "card=4111-1111-1111-4242 "
            "url=http://sprite.internal/v1/gateway/gemini/abc123"
        )
        cleaned = redact_text(raw)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", cleaned)
        self.assertNotIn("AIzaSyDummyKey", cleaned)
        self.assertNotIn("ghp_1234567890", cleaned)
        self.assertNotIn("4111-1111-1111-4242", cleaned)
        self.assertIn("****-****-****-4242", cleaned)
        self.assertNotIn("abc123", cleaned)

    def test_hash_chain_verification_and_tamper_detection(self) -> None:
        e1 = build_audit_event(
            seq=1,
            run_id="run_a",
            state="ATTEST_ZERO_SECRETS",
            event_type="ZERO_SECRETS_ATTESTED",
            actor="ENGINE",
            payload={"auth_headers_sent": 0},
            prev_hash=GENESIS_HASH,
        )
        e2 = build_audit_event(
            seq=2,
            run_id="run_a",
            state="COMPLETED",
            event_type="RUN_FINALIZED",
            actor="ENGINE",
            payload={"status": "COMPLETED"},
            prev_hash=e1.event_hash,
        )
        res = verify_hash_chain([e1, e2])
        self.assertTrue(res["valid"])
        self.assertEqual(res["events_checked"], 2)

        # 1-byte tamper must fail verification
        tampered = copy.deepcopy([e1, e2])
        tampered[0].payload["auth_headers_sent"] = 1
        bad_res = verify_hash_chain(tampered)
        self.assertFalse(bad_res["valid"])
        self.assertEqual(bad_res["broken_seq"], 1)

        # stable_digest ignores run_id and timestamp differences
        f1 = build_audit_event(
            seq=1,
            run_id="run_b",
            state="ATTEST_ZERO_SECRETS",
            event_type="ZERO_SECRETS_ATTESTED",
            actor="ENGINE",
            payload={"auth_headers_sent": 0},
            prev_hash=GENESIS_HASH,
        )
        f2 = build_audit_event(
            seq=2,
            run_id="run_b",
            state="COMPLETED",
            event_type="RUN_FINALIZED",
            actor="ENGINE",
            payload={"status": "COMPLETED"},
            prev_hash=f1.event_hash,
        )
        self.assertEqual(compute_stable_digest([e1, e2]), compute_stable_digest([f1, f2]))

    def test_patch_guard_blocks_hostile_diffs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            traversal = (
                "--- a/../../etc/passwd\n"
                "+++ b/../../etc/passwd\n"
                "@@ -1,1 +1,1 @@\n"
                "-root\n"
                "+pwn\n"
            )
            res = validate_unified_diff(traversal, root)
            self.assertFalse(res.passed)

            test_edit = (
                "--- a/tests/test_payment_service.py\n"
                "+++ b/tests/test_payment_service.py\n"
                "@@ -1,1 +1,1 @@\n"
                "-assert False\n"
                "+assert True\n"
            )
            res2 = validate_unified_diff(test_edit, root)
            self.assertFalse(res2.passed)

    def test_box_multipart_attributes_precede_file(self) -> None:
        fields = build_box_multipart_fields(
            file_name="report.md",
            parent_folder_id="12345",
            file_bytes=b"# hello",
            content_type="text/markdown",
        )
        self.assertEqual(len(fields), 2)
        self.assertEqual(fields[0][0], "attributes")
        self.assertEqual(fields[1][0], "file")

    def test_pinecone_api_version_pinned(self) -> None:
        self.assertEqual(PINECONE_API_VERSION, "2026-10")

    def test_budget_kill_switches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = RunDatabase(Path(td) / "runs.db")
            ledger = BudgetLedger(db, cap_usd=0.80)
            snap = ledger.snapshot()
            self.assertEqual(snap.kill_switch_level, "NORMAL")
            snap2 = ledger.lower_cap(0.50)
            self.assertLessEqual(snap2.cap_usd_bp, 5000)
            snap3 = ledger.reconcile(0.76)
            self.assertEqual(snap3.kill_switch_level, "CACHED_ONLY")
            self.assertFalse(ledger.can_spend_paid_api())


class TestEndToEndSeedAndApi(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="clausefork_test_"))
        self.repo_root = Path(__file__).resolve().parent.parent
        self.settings = load_settings(
            repo_root=self.repo_root,
            data_dir=self.tmpdir / "var",
            gateways_env_path=self.tmpdir / "nonexistent_gateways.env",
        )
        self.orch = ClauseForkOrchestrator(self.settings)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_exfil_probe_reports_zero_secrets(self) -> None:
        res = run_sandbox_exfiltration_probe(self.settings)
        self.assertEqual(res.attempted_env_dump_leaks, 0)
        self.assertTrue(res.attempted_gateway_config_read_blocked)
        self.assertEqual(res.verdict, "ZERO_LEAK_CONFIRMED")

    def test_full_seed_orchestrator_with_real_rollback_and_9_of_9_pass(self) -> None:
        req = CreateRunRequest(mode="LIVE_SEED", simulate_first_pass_rollback=True)
        run = asyncio.run(self.orch.execute_run(req, save_as_demo_cache=True))

        self.assertIn(run.status, (RunState.COMPLETED, RunState.COMPLETED_DEGRADED))
        # 3 normative clauses found, negative control FIN-SEC-00 NOT flagged
        violation_ids = {f.clause_id for f in run.findings if f.gate_decision == "VIOLATION"}
        self.assertEqual(violation_ids, {"FIN-SEC-01", "FIN-SEC-02", "FIN-SEC-03"})
        self.assertNotIn("FIN-SEC-00", violation_ids)

        # Baseline had 6 failing compliance tests (3 passing functional tests)
        self.assertEqual(run.summary_metrics["baseline_tests_failed"], 6)

        # Controlled Attempt #1 on FIN-SEC-02 triggered a genuine rollback
        rolled_back = [a for a in run.patch_attempts if a.outcome == "ROLLED_BACK_TEST_FAIL"]
        self.assertGreaterEqual(len(rolled_back), 1)
        self.assertTrue(any(a.clause_id == "FIN-SEC-02" and a.rollback_confirmed for a in rolled_back))

        # Final combined test suite passed 9/9
        self.assertEqual(run.summary_metrics["final_tests_total"], 9)
        self.assertEqual(run.summary_metrics["final_tests_passed"], 9)
        self.assertEqual(run.summary_metrics["patches_verified"], 3)

        # Hash chain verifies intact
        events = self.orch.db.get_events(run.run_id)
        ver = verify_hash_chain(events)
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["head_hash"], run.chain_head_hash)

        # Dossier artifacts generated locally
        dossier_dir = self.settings.dossiers_dir / run.run_id
        self.assertTrue((dossier_dir / "02_VERIFIED_PATCHES.diff").exists())
        self.assertTrue((dossier_dir / f"{run.run_id}.zip").exists())

    def test_fastapi_endpoints(self) -> None:
        app = create_app(settings=self.settings)
        client = TestClient(app)

        r_health = client.get("/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["status"], "ready")

        r_probe = client.post("/api/security/exfil-probe")
        self.assertEqual(r_probe.status_code, 200)
        self.assertEqual(r_probe.json()["verdict"], "ZERO_LEAK_CONFIRMED")

        r_voice = client.post("/api/voice-notes?sample_id=focus_idempotency")
        self.assertEqual(r_voice.status_code, 200)
        self.assertIn("FIN-SEC-02", r_voice.json()["extracted_clause_filters"])

        r_demo = client.get("/api/demo/cached")
        self.assertEqual(r_demo.status_code, 200)
        payload = r_demo.json()
        run_id = payload["run"]["run_id"]
        self.assertTrue(payload["chain_verification"]["valid"])

        r_verify = client.post(f"/api/runs/{run_id}/verify")
        self.assertEqual(r_verify.status_code, 200)
        self.assertTrue(r_verify.json()["valid"])

        r_diff = client.get(f"/api/runs/{run_id}/diff")
        self.assertEqual(r_diff.status_code, 200)
        self.assertIn("hmac.compare_digest", r_diff.text)


if __name__ == "__main__":
    unittest.main()