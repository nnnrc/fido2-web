import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeBase64url } from "./lib/base64url.js";
import { DEFAULT_POLICY, POLICY_CONTROLS, normalizePolicy, presetPolicy } from "./lib/policy.js";
import { verifyRegistration } from "./lib/webauthn.js";
import { MDS_ENTRIES, MDS_SERIAL } from "./lib/mds-fixture.js";

const HOST = process.env.HOST ?? "127.0.0.1";
const PORT = Number(process.env.PORT ?? 3000);
const RP_ID = process.env.RP_ID ?? "localhost";
const ORIGIN = process.env.ORIGIN ?? `http://localhost:${PORT}`;
const PUBLIC_DIR = fileURLToPath(new URL("./public", import.meta.url));
const ceremonies = new Map();
const MAX_BODY = 2 * 1024 * 1024;

function sendJson(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(body),
  });
  response.end(body);
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error("request body is too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function purgeCeremonies() {
  const cutoff = Date.now() - 5 * 60 * 1000;
  for (const [id, ceremony] of ceremonies) {
    if (ceremony.createdAt < cutoff) ceremonies.delete(id);
  }
}

async function startRegistration(request, response) {
  const body = await readJson(request);
  const policy = normalizePolicy(body.policy);
  const userVerification = ["discouraged", "preferred", "required"].includes(body.userVerification)
    ? body.userVerification
    : "discouraged";
  const challenge = encodeBase64url(randomBytes(32));
  const ceremonyId = randomUUID();
  purgeCeremonies();
  ceremonies.set(ceremonyId, { challenge, policy, userVerification, createdAt: Date.now() });
  sendJson(response, 200, {
    ceremonyId,
    publicKey: {
      challenge,
      rp: { id: RP_ID, name: "Attestation Policy Lab" },
      user: {
        id: encodeBase64url(randomBytes(24)),
        name: "attestation-test",
        displayName: "Attestation Test",
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
      ],
      timeout: 120000,
      attestation: "direct",
      authenticatorSelection: {
        authenticatorAttachment: "cross-platform",
        residentKey: "discouraged",
        requireResidentKey: false,
        userVerification,
      },
    },
  });
}

async function finishRegistration(request, response) {
  const body = await readJson(request);
  const ceremony = ceremonies.get(body.ceremonyId);
  ceremonies.delete(body.ceremonyId);
  if (!ceremony || Date.now() - ceremony.createdAt > 5 * 60 * 1000) {
    return sendJson(response, 400, { error: "Registration ceremony expired. Start a new test." });
  }
  const report = verifyRegistration({
    credential: body.credential,
    expectedChallenge: ceremony.challenge,
    rpId: RP_ID,
    origin: ORIGIN,
    policy: ceremony.policy,
    requireUserVerification: ceremony.userVerification === "required",
  });
  return sendJson(response, 200, report);
}

const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
};

async function serveStatic(pathname, response) {
  const requested = pathname === "/" ? "index.html" : pathname.slice(1);
  const safe = normalize(requested).replace(/^(\.\.[/\\])+/u, "");
  const filePath = join(PUBLIC_DIR, safe);
  try {
    const body = await readFile(filePath);
    response.writeHead(200, {
      "content-type": contentTypes[extname(filePath)] ?? "application/octet-stream",
      "content-length": body.length,
      "cache-control": "no-cache",
    });
    response.end(body);
  } catch {
    sendJson(response, 404, { error: "Not found" });
  }
}

const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url, ORIGIN);
    if (request.method === "GET" && url.pathname === "/api/config") {
      return sendJson(response, 200, {
        rpId: RP_ID,
        origin: ORIGIN,
        mdsSerial: MDS_SERIAL,
        mdsEntryCount: MDS_ENTRIES.size,
        controls: POLICY_CONTROLS,
        defaultPolicy: DEFAULT_POLICY,
        presets: {
          strict: presetPolicy("strict"),
          core: presetPolicy("core"),
          permissive: presetPolicy("permissive"),
        },
      });
    }
    if (request.method === "POST" && url.pathname === "/api/register/options") {
      return await startRegistration(request, response);
    }
    if (request.method === "POST" && url.pathname === "/api/register/verify") {
      return await finishRegistration(request, response);
    }
    if (request.method === "GET") return await serveStatic(url.pathname, response);
    return sendJson(response, 405, { error: "Method not allowed" });
  } catch (error) {
    console.error(error);
    return sendJson(response, 400, { error: error.message ?? "Request failed" });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Attestation Policy Lab: ${ORIGIN}`);
  console.log(`RP ID: ${RP_ID} · MDS fixture: ${MDS_SERIAL}`);
});
