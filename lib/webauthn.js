import { createHash, createPublicKey, timingSafeEqual, verify as verifySignature, X509Certificate } from "node:crypto";
import { decode } from "cbor-x";
import { decodeBase64url, encodeBase64url } from "./base64url.js";
import { MDS_ENTRIES, MDS_SERIAL } from "./mds-fixture.js";
import { POLICY_CONTROLS, normalizePolicy } from "./policy.js";

const AAGUID_EXTENSION_OID = Buffer.from([0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01, 0x04]);
const KEY_USAGE_OID = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x0f]);

function mapGet(value, key) {
  if (value instanceof Map) return value.get(key);
  return value?.[key];
}

function equalBytes(left, right) {
  const a = Buffer.from(left ?? []);
  const b = Buffer.from(right ?? []);
  return a.length === b.length && timingSafeEqual(a, b);
}

function sha256(value) {
  return createHash("sha256").update(value).digest();
}

function uuidFromBytes(bytes) {
  const hex = Buffer.from(bytes).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function parseAuthenticatorData(bytes) {
  const data = Buffer.from(bytes);
  if (data.length < 37) throw new Error("authenticatorData is shorter than 37 bytes");
  const flags = data[32];
  const result = {
    raw: data,
    rpIdHash: data.subarray(0, 32),
    flags,
    signCount: data.readUInt32BE(33),
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    hasAttestedCredentialData: (flags & 0x40) !== 0,
  };
  if (!result.hasAttestedCredentialData) return result;
  if (data.length < 55) throw new Error("attested credential data is truncated");
  result.aaguidBytes = data.subarray(37, 53);
  result.aaguid = uuidFromBytes(result.aaguidBytes);
  const credentialIdLength = data.readUInt16BE(53);
  const credentialIdEnd = 55 + credentialIdLength;
  if (data.length <= credentialIdEnd) throw new Error("credential ID or COSE key is truncated");
  result.credentialId = data.subarray(55, credentialIdEnd);
  result.coseKey = decode(data.subarray(credentialIdEnd));
  return result;
}

function coseEc2PublicKey(cose) {
  const kty = mapGet(cose, 1);
  const alg = mapGet(cose, 3);
  const crv = mapGet(cose, -1);
  const x = mapGet(cose, -2);
  const y = mapGet(cose, -3);
  if (kty !== 2 || alg !== -7 || crv !== 1 || !x || !y) {
    throw new Error("only ES256/P-256 credential keys are supported");
  }
  return createPublicKey({
    key: { kty: "EC", crv: "P-256", x: encodeBase64url(x), y: encodeBase64url(y) },
    format: "jwk",
  });
}

function readDerLength(buffer, offset) {
  const first = buffer[offset];
  if (first === undefined) return null;
  if ((first & 0x80) === 0) return { length: first, bytes: 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 4 || offset + count >= buffer.length) return null;
  let length = 0;
  for (let index = 0; index < count; index += 1) {
    length = (length << 8) | buffer[offset + 1 + index];
  }
  return { length, bytes: 1 + count };
}

function readTlv(buffer, offset) {
  const tag = buffer[offset];
  const parsedLength = readDerLength(buffer, offset + 1);
  if (!parsedLength) return null;
  const start = offset + 1 + parsedLength.bytes;
  const end = start + parsedLength.length;
  if (end > buffer.length) return null;
  return { tag, start, end, value: buffer.subarray(start, end) };
}

function extensionValue(certificate, oidPattern) {
  const raw = Buffer.from(certificate.raw);
  const oidAt = raw.indexOf(oidPattern);
  if (oidAt < 0) return null;
  let cursor = oidAt + oidPattern.length;
  const maybeCritical = readTlv(raw, cursor);
  if (maybeCritical?.tag === 0x01) cursor = maybeCritical.end;
  const outerOctet = readTlv(raw, cursor);
  return outerOctet?.tag === 0x04 ? outerOctet.value : null;
}

function certificateAaguid(certificate) {
  const extension = extensionValue(certificate, AAGUID_EXTENSION_OID);
  if (!extension) return null;
  const inner = readTlv(extension, 0);
  if (!inner || inner.tag !== 0x04 || inner.value.length !== 16) return null;
  return uuidFromBytes(inner.value);
}

function keyUsageAllowsDigitalSignature(certificate) {
  const extension = extensionValue(certificate, KEY_USAGE_OID);
  if (!extension) return false;
  const bitString = readTlv(extension, 0);
  if (!bitString || bitString.tag !== 0x03 || bitString.value.length < 2) return false;
  return (bitString.value[1] & 0x80) !== 0;
}

function certificateChainValid(chain) {
  if (chain.length === 0) return false;
  if (chain.length === 1) return true;
  for (let index = 0; index < chain.length - 1; index += 1) {
    if (!chain[index].verify(chain[index + 1].publicKey)) return false;
  }
  return true;
}

function chainTerminatesAtMdsRoot(chain, metadata) {
  if (!metadata || chain.length === 0) return false;
  const top = chain.at(-1);
  return metadata.roots.some((encoded) => {
    try {
      const root = new X509Certificate(Buffer.from(encoded, "base64"));
      return equalBytes(top.raw, root.raw) || top.verify(root.publicKey);
    } catch {
      return false;
    }
  });
}

function result(id, passed, detail, observed = undefined) {
  return { id, passed: Boolean(passed), detail, observed };
}

export function verifyRegistration({
  credential,
  expectedChallenge,
  rpId,
  origin,
  policy: inputPolicy,
  requireUserVerification = false,
}) {
  const policy = normalizePolicy(inputPolicy);
  const clientDataBytes = decodeBase64url(credential?.response?.clientDataJSON);
  const clientData = JSON.parse(clientDataBytes.toString("utf8"));
  const attestationBytes = decodeBase64url(credential?.response?.attestationObject);
  const attestation = decode(attestationBytes);
  const fmt = mapGet(attestation, "fmt");
  const authDataBytes = Buffer.from(mapGet(attestation, "authData") ?? []);
  const attStmt = mapGet(attestation, "attStmt") ?? new Map();
  const authData = parseAuthenticatorData(authDataBytes);

  const baseChecks = [
    result("B01", clientData.type === "webauthn.create", "clientData type is webauthn.create", clientData.type),
    result("B02", clientData.challenge === expectedChallenge, "challenge matches the one-time server value"),
    result("B03", clientData.origin === origin, `origin must equal ${origin}`, clientData.origin),
    result("B04", equalBytes(authData.rpIdHash, sha256(rpId)), "RP ID hash matches"),
    result("B05", authData.userPresent, "user-present flag is set"),
    result("B06", authData.hasAttestedCredentialData, "attested credential data is present"),
    result("B07", equalBytes(authData.credentialId, decodeBase64url(credential.rawId)), "credential ID matches rawId"),
    result(
      "B08",
      !requireUserVerification || authData.userVerified,
      requireUserVerification ? "user-verified flag is required" : "user verification is not required",
      authData.userVerified,
    ),
  ];

  const aaguid = authData.aaguid ?? null;
  const metadata = aaguid ? MDS_ENTRIES.get(aaguid) : null;
  const alg = mapGet(attStmt, "alg");
  const signature = mapGet(attStmt, "sig");
  const x5cValues = mapGet(attStmt, "x5c");
  const certificates = Array.isArray(x5cValues)
    ? x5cValues.map((value) => new X509Certificate(Buffer.from(value)))
    : [];
  const leaf = certificates[0] ?? null;
  const clientDataHash = sha256(clientDataBytes);
  const signedData = Buffer.concat([authDataBytes, clientDataHash]);
  let attestationSignatureValid = false;
  let signatureDetail = "No attestation signature";
  if (fmt === "packed" && signature && alg === -7) {
    try {
      const publicKey = leaf?.publicKey ?? coseEc2PublicKey(authData.coseKey);
      attestationSignatureValid = verifySignature("sha256", signedData, publicKey, Buffer.from(signature));
      signatureDetail = leaf ? "verified with attestation leaf key" : "verified as self attestation";
    } catch (error) {
      signatureDetail = error.message;
    }
  }

  const certificateAaguidValue = leaf ? certificateAaguid(leaf) : null;
  const now = Date.now();
  const certificateTimeValid = leaf
    ? now >= Date.parse(leaf.validFrom) && now <= Date.parse(leaf.validTo)
    : false;
  const chainValid = certificateChainValid(certificates);
  const trustedAnchor = chainTerminatesAtMdsRoot(certificates, metadata);
  const selfSigned = leaf ? leaf.subject === leaf.issuer && leaf.verify(leaf.publicKey) : false;
  const statuses = metadata?.statuses ?? [];
  const observed = {
    fmt,
    aaguid,
    algorithm: alg ?? null,
    userVerified: authData.userVerified,
    certificateCount: certificates.length,
    certificateSubject: leaf?.subject ?? null,
    certificateIssuer: leaf?.issuer ?? null,
    certificateAaguid: certificateAaguidValue,
    metadataDescription: metadata?.description ?? null,
    metadataStatuses: statuses,
    mdsSerial: MDS_SERIAL,
  };

  const rawControlResults = {
    T01: result("T01", Boolean(leaf && metadata && trustedAnchor), "manufacturer-backed hardware provenance"),
    T02: result("T02", Boolean(metadata), "AAGUID belongs to an authenticator in the bundled FIDO MDS allowlist", aaguid),
    T03: result("T03", fmt !== "none", "attestation format is not none", fmt),
    T04: result("T04", certificates.length > 0, "x5c manufacturer certificate is present"),
    T05: result("T05", Boolean(leaf && !selfSigned), "attestation leaf is not self-signed"),
    T06: result("T06", trustedAnchor, "certificate chain reaches the AAGUID model's MDS root"),
    T07: result("T07", trustedAnchor, "Subject/Issuer names grant no trust without a valid MDS chain"),
    T08: result("T08", trustedAnchor, "certificate OIDs grant no trust without a valid MDS chain"),
    T09: result("T09", Boolean(certificateAaguidValue && certificateAaguidValue === aaguid), "certificate AAGUID matches authData", certificateAaguidValue),
    T10: result("T10", Boolean(certificateAaguidValue), "certificate contains the FIDO AAGUID extension", certificateAaguidValue),
    T11: result("T11", attestationSignatureValid, signatureDetail),
    T12: result("T12", chainValid, "each x5c certificate is signed by the following issuer"),
    T13: result("T13", Boolean(metadata && trustedAnchor), "certificate trust root belongs to this AAGUID's MDS entry"),
    T14: result("T14", certificateTimeValid, "attestation leaf is currently valid", leaf ? `${leaf.validFrom} — ${leaf.validTo}` : null),
    T15: result("T15", Boolean(leaf && !leaf.ca), "attestation leaf is not a CA", leaf?.ca ?? null),
    T16: result("T16", Boolean(leaf && keyUsageAllowsDigitalSignature(leaf)), "Key Usage allows digitalSignature"),
    T17: result("T17", false, "not evaluated: configure a controlled CRL/OCSP fixture"),
    T18: result("T18", Boolean(metadata), `AAGUID is present in bundled MDS serial ${MDS_SERIAL}`),
    T19: result("T19", !statuses.includes("REVOKED"), "MDS status is not REVOKED", statuses),
    T20: result("T20", !statuses.includes("ATTESTATION_KEY_COMPROMISE"), "MDS status is not ATTESTATION_KEY_COMPROMISE", statuses),
  };

  const checks = POLICY_CONTROLS.map((control) => ({
    ...control,
    enforced: policy[control.id],
    ...rawControlResults[control.id],
  }));
  const accepted = baseChecks.every((check) => check.passed)
    && checks.every((check) => !check.enforced || check.passed);
  return { accepted, baseChecks, checks, observed };
}

export { parseAuthenticatorData, certificateAaguid, keyUsageAllowsDigitalSignature };
