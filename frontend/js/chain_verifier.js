/**
 * Independent browser & Node-compatible SHA-256 hash chain verifier.
 * Matches backend/security/hash_chain.py canonical UTF-8 JSON + event_hash byte-for-byte.
 */

const GENESIS = "0".repeat(64);

function sortKeysDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = sortKeysDeep(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalJson(obj) {
  return JSON.stringify(sortKeysDeep(obj));
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function verifyChainInBrowser(events) {
  if (!Array.isArray(events) || events.length === 0) {
    return {
      valid: false,
      brokenSeq: null,
      reason: "No audit events present to verify.",
      count: 0,
      events_checked: 0,
      headHash: GENESIS,
    };
  }

  let expectedPrev = GENESIS;
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    const expectedSeq = i + 1;
    if (ev.seq !== expectedSeq) {
      return {
        valid: false,
        brokenSeq: ev.seq,
        reason: `Sequence gap: expected #${expectedSeq}, got #${ev.seq}`,
        count: i,
        events_checked: i,
        headHash: expectedPrev,
      };
    }
    if (ev.prev_hash !== expectedPrev) {
      return {
        valid: false,
        brokenSeq: ev.seq,
        reason: `prev_hash link mismatch at seq #${ev.seq}`,
        count: i,
        events_checked: i,
        headHash: expectedPrev,
      };
    }
    const payloadHash = await sha256Hex(canonicalJson(ev.payload));
    if (payloadHash !== ev.payload_sha256) {
      return {
        valid: false,
        brokenSeq: ev.seq,
        reason: `Payload digest mismatch at seq #${ev.seq} (tampering detected)`,
        count: i,
        events_checked: i,
        headHash: expectedPrev,
      };
    }
    const material = `${ev.seq}|${ev.run_id}|${ev.timestamp_utc}|${ev.state}|${ev.event_type}|${ev.actor}|${ev.payload_sha256}|${ev.prev_hash}`;
    const eventHash = await sha256Hex(material);
    if (eventHash !== ev.event_hash) {
      return {
        valid: false,
        brokenSeq: ev.seq,
        reason: `Event hash mismatch at seq #${ev.seq}`,
        count: i,
        events_checked: i,
        headHash: expectedPrev,
      };
    }
    expectedPrev = ev.event_hash;
  }

  return {
    valid: true,
    brokenSeq: null,
    reason: `Cryptographically verified in browser (${events.length}/${events.length} blocks intact)`,
    count: events.length,
    events_checked: events.length,
    headHash: expectedPrev,
  };
}