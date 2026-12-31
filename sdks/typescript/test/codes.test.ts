import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { verifySignedCode, manifestVerdict } from "../src/codes.js";

const vectors = JSON.parse(readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), "../../../testvectors.json"),
  "utf8"));
const keys = [{ key_id: vectors.key_id, public_key: vectors.public_key,
                status: "active" }];

test("FF1 ticket code verifies against golden vector", async () => {
  const r = await verifySignedCode(vectors.ticket_code, keys);
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.payload.t, "ticket");
    assert.equal(r.payload.tn, "acme");
    assert.equal(r.payload.id, "tkt_demo1");
    assert.equal(r.payload.ev, "evt-1");
    assert.equal(r.payload.p, 5000);
  }
});

test("FF1 unit and payee codes verify", async () => {
  for (const c of [vectors.unit_code, vectors.payee_code]) {
    const r = await verifySignedCode(c, keys);
    assert.equal(r.ok, true, c);
  }
});

test("FFM manifest verifies and roster logic works", async () => {
  const r = await verifySignedCode(vectors.manifest, keys);
  assert.equal(r.ok, true);
  if (r.ok) {
    const m = r.payload as unknown as { valid: string[]; blocked: string[] };
    assert.equal(manifestVerdict(m, "tkt_demo1"), "admit");
    assert.equal(manifestVerdict(m, "tkt_void9"), "blocked");
    assert.equal(manifestVerdict(m, "tkt_nope"), "not_in_roster");
  }
});

test("tampered payload is rejected", async () => {
  const r = await verifySignedCode(vectors.tampered, keys);
  assert.equal(r.ok, false);
});

test("revoked key is rejected before signature check", async () => {
  const revoked = [{ ...keys[0], status: "revoked" }];
  const r = await verifySignedCode(vectors.ticket_code, revoked);
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.detail, /revoked/);
});

test("unknown key id is rejected", async () => {
  const r = await verifySignedCode(vectors.ticket_code,
    [{ key_id: "key_other", public_key: vectors.public_key }]);
  assert.equal(r.ok, false);
});

test("garbage is rejected", async () => {
  for (const bad of ["", "hello", "FF1.x", "ZZ9.aa.bb"]) {
    assert.equal((await verifySignedCode(bad, keys)).ok, false);
  }
});
