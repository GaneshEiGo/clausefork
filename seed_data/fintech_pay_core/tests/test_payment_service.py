"""Objective compliance and regression test suite for FinPay Core (9 tests)."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import logging
import unittest

from app.payment_service import (
    IdempotencyConflictError,
    PaymentDeclinedError,
    PaymentService,
    format_decline_error,
    mask_card_number,
    verify_webhook_signature,
)


def _sign(payload: bytes, ts: int, secret: str) -> str:
    return hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()


class TestPaymentService(unittest.TestCase):
    # --- 3 Healthy Baseline Functional Tests (must never regress) ---

    def test_mask_card_number_formats_last4(self) -> None:
        self.assertEqual(mask_card_number("4111-2222-3333-4242"), "****-****-****-4242")

    def test_valid_charge_creates_single_ledger_entry(self) -> None:
        svc = PaymentService()
        tx = svc.process_charge(
            customer_id="cust_1",
            amount_cents=2500,
            currency="USD",
            card_number="4111111111114242",
            idempotency_key="idem_ok_1",
        )
        self.assertEqual(len(svc.ledger), 1)
        self.assertEqual(tx["amount_cents"], 2500)
        self.assertEqual(tx["card_last4"], "****-****-****-4242")

    def test_valid_fresh_webhook_passes(self) -> None:
        payload = b'{"event":"charge.succeeded"}'
        ts = 1_700_000_000
        sig = _sign(payload, ts, "whsec_demo")
        self.assertTrue(verify_webhook_signature(payload, sig, ts, "whsec_demo", now=ts + 60))

    # --- 6 Strict Compliance Tests (fail baseline, pass post-patch) ---

    def test_webhook_uses_constant_time_compare(self) -> None:
        src = inspect.getsource(verify_webhook_signature)
        self.assertIn("compare_digest", src)

    def test_webhook_rejects_expired_replay(self) -> None:
        payload = b'{"event":"charge.succeeded"}'
        ts = 1_700_000_000
        sig = _sign(payload, ts, "whsec_demo")
        self.assertFalse(verify_webhook_signature(payload, sig, ts, "whsec_demo", now=ts + 600))

    def test_idempotency_prevents_double_charge(self) -> None:
        svc = PaymentService()
        r1 = svc.process_charge(
            customer_id="cust_2",
            amount_cents=1999,
            currency="USD",
            card_number="4111111111114242",
            idempotency_key="idem_dup_1",
        )
        r2 = svc.process_charge(
            customer_id="cust_2",
            amount_cents=1999,
            currency="USD",
            card_number="4111111111114242",
            idempotency_key="idem_dup_1",
        )
        self.assertEqual(r1["tx_id"], r2["tx_id"])
        self.assertEqual(len(svc.ledger), 1)

    def test_idempotency_reused_key_with_modified_amount_raises_conflict(self) -> None:
        svc = PaymentService()
        svc.process_charge(
            customer_id="cust_3",
            amount_cents=1000,
            currency="USD",
            card_number="4111111111114242",
            idempotency_key="idem_conflict_1",
        )
        with self.assertRaises(IdempotencyConflictError):
            svc.process_charge(
                customer_id="cust_3",
                amount_cents=9999,
                currency="USD",
                card_number="4111111111114242",
                idempotency_key="idem_conflict_1",
            )
        self.assertEqual(len(svc.ledger), 1)

    def test_decline_error_masks_pan_in_exception_and_logs(self) -> None:
        pan = "4242424242420000"
        with self.assertLogs("fintech_pay_core", level=logging.WARNING) as cm:
            msg = format_decline_error(pan, "insufficient_funds")
        self.assertNotIn(pan, msg)
        self.assertIn("****-****-****-0000", msg)
        joined = "\n".join(cm.output)
        self.assertNotIn(pan, joined)

    def test_declined_charge_raises_masked_exception(self) -> None:
        svc = PaymentService()
        pan = "5555444433330000"
        with self.assertRaises(PaymentDeclinedError) as ctx:
            svc.process_charge(
                customer_id="cust_4",
                amount_cents=500,
                currency="USD",
                card_number=pan,
                idempotency_key="idem_decl_1",
            )
        self.assertNotIn(pan, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()