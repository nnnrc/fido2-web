import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const jwtPath = process.argv[2];
if (!jwtPath) {
  console.error("Usage: node scripts/update-mds-fixture.mjs /path/to/mds.jwt");
  process.exit(1);
}

const jwt = (await readFile(resolve(jwtPath), "utf8")).trim();
const payloadPart = jwt.split(".")[1];
if (!payloadPart) throw new Error("invalid MDS JWT");
const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
const selected = payload.entries.filter((entry) => entry.aaguid);
const roots = [...new Set(selected.flatMap(
  (entry) => entry.metadataStatement?.attestationRootCertificates ?? [],
))];
const rootIndex = new Map(roots.map((root, index) => [root, index]));
const entries = selected
  .map((entry) => ({
    aaguid: entry.aaguid,
    description: entry.metadataStatement?.description ?? "Unknown authenticator",
    rootIndexes: (entry.metadataStatement?.attestationRootCertificates ?? [])
      .map((root) => rootIndex.get(root)),
    statuses: entry.statusReports?.map((report) => report.status) ?? [],
  }));

const source = `// Generated from the official FIDO Metadata Service.\n` +
  `export const MDS_SERIAL = ${JSON.stringify(payload.no)};\n` +
  `const ROOTS = ${JSON.stringify(roots, null, 2)};\n` +
  `const ENTRIES = ${JSON.stringify(entries, null, 2)};\n` +
  `export const MDS_ENTRIES = new Map(ENTRIES.map((entry) => [entry.aaguid, { ...entry, roots: entry.rootIndexes.map((index) => ROOTS[index]) }]));\n`;
await writeFile(new URL("../lib/mds-fixture.js", import.meta.url), source);
console.log(`Wrote ${entries.length} entries and ${roots.length} unique roots from MDS serial ${payload.no}`);
