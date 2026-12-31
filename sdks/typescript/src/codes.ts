/**
 * Native FF1 / FF2 / FFM verification for the TypeScript SDK (Round 61).
 *
 * Gateways, POS apps and partner backends can now verify FraudFusion signed
 * codes WITHOUT calling the platform: Ed25519 via WebCrypto (Node 18+ and
 * browsers), zero dependencies.
 *
 *   FF1.<b64url payload>.<b64url sig>   — tickets, units, payees, delegates
 *   FF2.<b64url payload>.<b64url sig>   — rolling live codes (120s window)
 *   FFM.<b64url manifest>.<b64url sig>  — signed gate manifests
 *
 * Trust rules mirror the Python service exactly:
 *  - unknown key id            -> reject
 *  - revoked key               -> reject (break-glass compromise handling)
 *  - signature mismatch        -> reject
 *  - FF2 outside its window    -> reject (stale screenshot)
 */

export interface VerificationKey {
  key_id: string;
  public_key: string; // base64url raw Ed25519 public key
  status?: string;    // "active" | "retired" | "revoked"
}

export interface CodePayload {
  v: number;
  t: string;          // ticket | unit | payee | delegate | receipt
  tn: string;         // tenant
  id: string;         // entity id
  n?: string;         // nonce
  k: string;          // signing key id
  w?: number;         // FF2 rolling window
  [extra: string]: unknown;
}

export type Verdict =
  | { ok: true; version: string; payload: CodePayload }
  | { ok: false; detail: string };

function b64urlDecode(text: string): Uint8Array {
  const pad = "=".repeat((4 - (text.length % 4)) % 4);
  const b64 = (text + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const encoder = new TextEncoder();

async function importKey(k: VerificationKey): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", b64urlDecode(k.public_key) as BufferSource,
    { name: "Ed25519" }, false, ["verify"]);
}

function findKey(keys: VerificationKey[], kid: string):
  VerificationKey | undefined {
  return keys.find((k) => k.key_id === kid);
}

/** Verify an FF1/FF2/FFM signed object against a tenant's public key set. */
export async function verifySignedCode(
  code: string, keys: VerificationKey[],
): Promise<Verdict> {
  const parts = code.split(".");
  if (parts.length !== 3 || !["FF1", "FF2", "FFM"].includes(parts[0])) {
    return { ok: false, detail: "malformed code — not FF1/FF2/FFM" };
  }
  const [version, body, sig] = parts;
  let payload: CodePayload & Record<string, unknown>;
  try {
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
  } catch {
    return { ok: false, detail: "malformed payload" };
  }
  // Manifests carry no key id (single-tenant roster); verify against every
  // non-revoked key and accept the first that verifies.
  const kid = payload.k as string | undefined;
  const candidates = kid
    ? [findKey(keys, kid)].filter((k): k is VerificationKey => !!k)
    : keys.filter((k) => k.status !== "revoked");
  if (kid && candidates.length === 0) {
    return { ok: false, detail: "unknown signing key" };
  }
  if (kid && candidates[0].status === "revoked") {
    return { ok: false, detail: "signing key revoked" };
  }
  let verified = false;
  for (const k of candidates) {
    try {
      const cryptoKey = await importKey(k);
      verified = await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey,
        b64urlDecode(sig) as BufferSource, encoder.encode(body));
    } catch { verified = false; }
    if (verified) break;
  }
  if (!verified) {
    return { ok: false, detail: "signature does not verify — forged or tampered" };
  }
  if (version === "FF2") {
    const w = Math.floor(Date.now() / 1000 / 120);
    if (typeof payload.w !== "number" || Math.abs(w - payload.w) > 1) {
      return { ok: false, detail: "stale live code (screenshot?)" };
    }
  }
  return { ok: true, version, payload: payload as CodePayload };
}

/** Offline manifest check: is entity admitted/blocked per a verified FFM? */
export function manifestVerdict(
  manifestPayload: { valid?: string[]; blocked?: string[] },
  entityId: string,
): "admit" | "blocked" | "not_in_roster" {
  if ((manifestPayload.blocked || []).includes(entityId)) return "blocked";
  if (manifestPayload.valid && !manifestPayload.valid.includes(entityId)) {
    return "not_in_roster";
  }
  return "admit";
}
