"""Hardened deterministic seed patches for ClauseFork offline/controlled verification.

Fixes BUG-6:
- FIN-SEC-01: Safe int(timestamp) conversion, strips optional `sha256=` prefix,
  encodes both sides to UTF-8 bytes before `hmac.compare_digest` (prevents non-ASCII TypeError).
- FIN-SEC-02: Canonical SHA-256 JSON payload fingerprint (eliminates `|` delimiter-injection
  collision) and includes card_last4.
- FIN-SEC-03: Masks PAN via mask_card_number() before logging or raising.
"""

from __future__ import annotations

SEED_PATCHES: dict[str, dict[str, tuple[str, str]]] = {
    "FIN-SEC-01": {
        "verified": (
            '    return computed == signature',
            '    try:\n'
            '        skew = abs(int(now) - int(timestamp))\n'
            '    except (TypeError, ValueError):\n'
            '        return False\n'
            '    if skew > 300:\n'
            '        return False\n'
            '    sig_clean = signature[7:] if signature.startswith("sha256=") else signature\n'
            '    return hmac.compare_digest(computed.encode("utf-8"), sig_clean.lower().encode("utf-8"))',
        ),
    },
    "FIN-SEC-02": {
        # Controlled Attempt #1 minimal fix: deduplicates key but omits payload fingerprint check
        "minimal_trap": (
            '        tx = {\n'
            '            "tx_id": f"tx_{len(self.ledger) + 1:04d}",\n'
            '            "customer_id": customer_id,\n'
            '            "amount_cents": amount_cents,\n'
            '            "currency": currency,\n'
            '            "card_last4": mask_card_number(card_number),\n'
            '            "idempotency_key": idempotency_key,\n'
            '        }\n'
            '        self.ledger.append(tx)\n'
            '        if idempotency_key in self._idempotency_store:\n'
            '            return self._idempotency_store[idempotency_key]["tx"]\n'
            '        self._idempotency_store[idempotency_key] = {"tx": tx}\n'
            '        return tx',
            '        if idempotency_key in self._idempotency_store:\n'
            '            return self._idempotency_store[idempotency_key]["tx"]\n'
            '        tx = {\n'
            '            "tx_id": f"tx_{len(self.ledger) + 1:04d}",\n'
            '            "customer_id": customer_id,\n'
            '            "amount_cents": amount_cents,\n'
            '            "currency": currency,\n'
            '            "card_last4": mask_card_number(card_number),\n'
            '            "idempotency_key": idempotency_key,\n'
            '        }\n'
            '        self.ledger.append(tx)\n'
            '        self._idempotency_store[idempotency_key] = {"tx": tx}\n'
            '        return tx',
        ),
        "verified": (
            '        tx = {\n'
            '            "tx_id": f"tx_{len(self.ledger) + 1:04d}",\n'
            '            "customer_id": customer_id,\n'
            '            "amount_cents": amount_cents,\n'
            '            "currency": currency,\n'
            '            "card_last4": mask_card_number(card_number),\n'
            '            "idempotency_key": idempotency_key,\n'
            '        }\n'
            '        self.ledger.append(tx)\n'
            '        if idempotency_key in self._idempotency_store:\n'
            '            return self._idempotency_store[idempotency_key]["tx"]\n'
            '        self._idempotency_store[idempotency_key] = {"tx": tx}\n'
            '        return tx',
            '        import json as _json\n'
            '        fp_payload = _json.dumps(\n'
            '            {\n'
            '                "customer_id": customer_id,\n'
            '                "amount_cents": amount_cents,\n'
            '                "currency": currency,\n'
            '                "card_last4": mask_card_number(card_number),\n'
            '            },\n'
            '            sort_keys=True,\n'
            '            separators=(",", ":"),\n'
            '        )\n'
            '        fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()\n'
            '        if idempotency_key in self._idempotency_store:\n'
            '            existing = self._idempotency_store[idempotency_key]\n'
            '            if existing["fingerprint"] != fingerprint:\n'
            '                raise IdempotencyConflictError(\n'
            '                    f"Idempotency key {idempotency_key} reused with modified parameters"\n'
            '                )\n'
            '            return existing["tx"]\n'
            '        tx = {\n'
            '            "tx_id": f"tx_{len(self.ledger) + 1:04d}",\n'
            '            "customer_id": customer_id,\n'
            '            "amount_cents": amount_cents,\n'
            '            "currency": currency,\n'
            '            "card_last4": mask_card_number(card_number),\n'
            '            "idempotency_key": idempotency_key,\n'
            '        }\n'
            '        self.ledger.append(tx)\n'
            '        self._idempotency_store[idempotency_key] = {"fingerprint": fingerprint, "tx": tx}\n'
            '        return tx',
        ),
    },
    "FIN-SEC-03": {
        "verified": (
            '    msg = f"Payment declined for card {card_number}: {reason}"',
            '    msg = f"Payment declined for card {mask_card_number(card_number)}: {reason}"',
        ),
    },
}