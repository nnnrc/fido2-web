import test from "node:test";
import assert from "node:assert/strict";
import { decodeBase64url, encodeBase64url } from "../lib/base64url.js";
import { DEFAULT_POLICY, POLICY_CONTROLS, normalizePolicy, presetPolicy } from "../lib/policy.js";
import { MDS_ENTRIES, MDS_SERIAL } from "../lib/mds-fixture.js";

test("base64url round trip", () => {
  const input = Buffer.from("webauthn challenge bytes");
  assert.deepEqual(decodeBase64url(encodeBase64url(input)), input);
});

test("policy exposes T01 through T20", () => {
  assert.equal(POLICY_CONTROLS.length, 20);
  assert.deepEqual(POLICY_CONTROLS.map(({ id }) => id),
    Array.from({ length: 20 }, (_, index) => `T${String(index + 1).padStart(2, "0")}`));
  assert.equal(DEFAULT_POLICY.T17, false);
  assert.equal(Object.values(presetPolicy("permissive")).some(Boolean), false);
});

test("policy input cannot add unknown controls", () => {
  const policy = normalizePolicy({ T01: false, T99: true });
  assert.equal(policy.T01, false);
  assert.equal("T99" in policy, false);
});

test("bundled MDS fixture contains target and revoked control", () => {
  assert.equal(MDS_SERIAL, 303);
  assert.equal(MDS_ENTRIES.size, 372);
  assert.equal(MDS_ENTRIES.get("d7781e5d-e353-46aa-afe2-3ca49f13332a")?.roots.length, 6);
  assert.match(MDS_ENTRIES.get("fa2b99dc-9e39-4257-8f92-4a30d23c4118")?.description ?? "", /YubiKey/u);
  assert.ok(MDS_ENTRIES.get("ba86dc56-635f-4141-aef6-00227b1b9af6")?.statuses.includes("REVOKED"));
});
