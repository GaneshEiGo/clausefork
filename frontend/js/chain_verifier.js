/**
 * Independent browser-side SHA-256 hash chain verifier using Web Crypto API.
 * Matches backend/security/hash_chain.py canonical JSON + event_hash formula byte-for-byte.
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

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function verifyChainInBrowser(events) {
  let expectedPrev = GENESIS;
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    const expectedSeq = i + 1;
    if (ev.seq !== expectedSeq) {
      return { valid: false, brokenSeq: ev.seq, reason: `Sequence gap at #${ev.seq}`, count: i };
    }
    if (ev.prev_hash !== expectedPrev) {
      return { valid: false, brokenSeq: ev.seq, reason: `prev_hash mismatch at #${ev.seq}`, count: i };
    }
    const payloadHash = await sha256Hex(canonicalJson(ev.payload));
    if (payloadHash !== ev.payload_sha256) {
      return { valid: false, brokenSeq: ev.seq, reason: `Payload tampered at seq #${ev.seq}`, count: i };
    }
    const material = `${ev.seq}|${ev.run_id}|${ev.timestamp_utc}|${ev.state}|${ev.event_type}|${ev.actor}|${ev.payload_sha256}|${ev.prev_hash}`;
    const eventHash = await sha256Hex(material);
    if (eventHash !== ev.event_hash) {
      return { valid: false, brokenSeq: ev.seq, reason: `Event hash mismatch at seq #${ev.seq}`, count: i };
    }
    expectedPrev = ev.event_hash;
  }
  return {
    valid: true,
    brokenSeq: null,
    reason: `CRYPTOGRAPHICALLY VERIFIED IN BROWSER (${events.length}/${events.length} blocks)`,
    count: events.length,
    headHash: expectedPrev,
  };
}