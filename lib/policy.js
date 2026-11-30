export const POLICY_CONTROLS = [
  ["T01", "Hardware authenticator required", "Reject a general software authenticator."],
  ["T02", "MDS AAGUID allowlist", "Require an AAGUID registered in the bundled FIDO MDS catalog."],
  ["T03", "Attestation required", "Reject fmt=none."],
  ["T04", "Manufacturer certificate required", "Reject packed self attestation without x5c."],
  ["T05", "Self-signed certificate rejected", "Reject a self-signed attestation leaf."],
  ["T06", "Trusted root required", "Require a chain to the model's MDS trust anchor."],
  ["T07", "Subject/Issuer names are not trust", "Names count only after cryptographic chain validation."],
  ["T08", "Certificate OIDs are not trust", "Extensions count only after cryptographic chain validation."],
  ["T09", "Certificate/authData AAGUID match", "Require both AAGUID values to be identical."],
  ["T10", "Certificate AAGUID extension required", "Require the FIDO AAGUID certificate extension."],
  ["T11", "Attestation signature verified", "Verify sig over authData || clientDataHash."],
  ["T12", "Certificate chain signatures verified", "Verify every issuer signature in x5c."],
  ["T13", "Certificate belongs to model", "Trust roots must come from the AAGUID's MDS entry."],
  ["T14", "Certificate validity period", "Reject not-yet-valid or expired leaves."],
  ["T15", "Basic Constraints", "Reject an attestation leaf marked as a CA."],
  ["T16", "Key Usage", "Require digitalSignature when Key Usage is present."],
  ["T17", "Certificate revocation", "Requires a controlled CRL/OCSP fixture; unavailable by default."],
  ["T18", "Known FIDO metadata", "Require an AAGUID entry in the bundled MDS fixture."],
  ["T19", "MDS REVOKED status", "Reject an authenticator whose MDS status is REVOKED."],
  ["T20", "MDS compromised-key status", "Reject ATTESTATION_KEY_COMPROMISE metadata."],
].map(([id, name, description]) => ({ id, name, description }));

export const DEFAULT_POLICY = Object.fromEntries(
  POLICY_CONTROLS.map(({ id }) => [id, id !== "T17"]),
);

export function normalizePolicy(input) {
  const supplied = input && typeof input === "object" ? input : {};
  return Object.fromEntries(
    POLICY_CONTROLS.map(({ id }) => [id, supplied[id] === undefined ? DEFAULT_POLICY[id] : supplied[id] === true]),
  );
}

export function presetPolicy(name) {
  if (name === "permissive") {
    return Object.fromEntries(POLICY_CONTROLS.map(({ id }) => [id, false]));
  }
  if (name === "core") {
    const excluded = new Set(["T07", "T08", "T17", "T19", "T20"]);
    return Object.fromEntries(POLICY_CONTROLS.map(({ id }) => [id, !excluded.has(id)]));
  }
  return { ...DEFAULT_POLICY };
}
