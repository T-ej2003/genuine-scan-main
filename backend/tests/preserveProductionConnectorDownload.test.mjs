import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { preserveProductionConnectorDownload, verifyPackagedConnectorDownload } from "../scripts/preserve-production-connector-download.mjs";

const currentVersion = "2026.11.19.1";
const previousVersion = "2026.11.18.1";
const bytes = Buffer.from("existing signed installer fixture");
const digest = crypto.createHash("sha256").update(bytes).digest("hex");

async function fixture(targetVersion = "2026.11.20.1") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-preserve-"));
  const current = { version: currentVersion, publishedAt: new Date().toISOString(), summary: "Existing release", productionSignedAvailable: true,
    platforms: { windows: { platform: "windows", label: "Windows installer", installationScope: "fresh-install-only",
      installerKind: "exe", trustLevel: "production", signatureStatus: "signed", timestamped: true,
      publisherName: "L&D Health Ltd", filename: `MSCQR-Connector-Windows-${currentVersion}.exe`,
      downloadPath: `/api/public/connector/download/${currentVersion}/windows`, bytes: bytes.length, sha256: digest } } };
  const previous = structuredClone(current);
  const previousBytes = Buffer.from("previous production installer fixture");
  const previousDigest = crypto.createHash("sha256").update(previousBytes).digest("hex");
  previous.version = previousVersion;
  Object.assign(previous.platforms.windows, {
    filename: `MSCQR-Connector-Windows-${previousVersion}.exe`, downloadPath: `/api/public/connector/download/${previousVersion}/windows`,
    bytes: previousBytes.length, sha256: previousDigest,
  });
  const production = { latestVersion: currentVersion, releases: [current, previous] };
  const server = http.createServer((req, res) => {
    if (req.url === "/api/public/connector/releases") {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ data: production }));
    } else if (req.url === current.platforms.windows.downloadPath) res.end(bytes);
    else if (req.url === previous.platforms.windows.downloadPath) res.end(previousBytes);
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const target = { version: targetVersion, publishedAt: null, platforms: {} };
  const pending = { version: currentVersion, publishedAt: null, platforms: {} };
  const manifest = { latestVersion: targetVersion, releases: targetVersion === currentVersion ? [target] : [target, pending] };
  const file = path.join(root, "manifest.json");
  fs.writeFileSync(file, JSON.stringify(manifest));
  return { root, origin, current, previous, previousDigest, previousBytes, production, target, file, close: async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(root, { recursive: true, force: true });
  } };
}

test("preserves current signed download alongside a newer target", async () => {
  const f = await fixture();
  try {
    const receipt = await preserveProductionConnectorDownload(f.root, f.origin, true);
    assert.equal(receipt.sha256, digest);
    assert.deepEqual(receipt.preservedReleases.map(release => release.version), [currentVersion]);
    const manifest = JSON.parse(fs.readFileSync(f.file, "utf8"));
    assert.equal(manifest.releases[0].version, f.target.version);
    assert.equal(manifest.releases[1].platforms.windows.sha256, digest);
    assert.equal(manifest.releases.some(release => release.version === previousVersion), false);
    assert.deepEqual(fs.readFileSync(path.join(f.root, receipt.relativePath)), bytes);
  } finally { await f.close(); }
});

test("backend-only publication retains the existing release as latest", async () => {
  const f = await fixture();
  try {
    f.target.certification = { targetSourceSha: "1".repeat(40), installerSha256: "2".repeat(64), runtimeSha256: "3".repeat(64) };
    fs.writeFileSync(f.file, JSON.stringify({ latestVersion: f.target.version, releases: [f.target,
      { version: currentVersion, publishedAt: null, platforms: {} }] }));
    const preserved = await preserveProductionConnectorDownload(f.root, f.origin);
    const manifest = JSON.parse(fs.readFileSync(f.file, "utf8"));
    assert.equal(manifest.latestVersion, currentVersion);
    assert.deepEqual(manifest.releases.find((release) => release.version === f.target.version), f.target);
    assert.doesNotThrow(() => verifyPackagedConnectorDownload(f.root, currentVersion, digest));
    const previous = preserved.preservedReleases.find(release => release.version === previousVersion);
    assert.deepEqual(fs.readFileSync(path.join(f.root, previous.relativePath)), f.previousBytes);
    assert.doesNotThrow(() => verifyPackagedConnectorDownload(f.root, previousVersion, f.previousDigest, currentVersion, "fresh-install-only"));
    assert.deepEqual(preserved.preservedReleases.map(release => release.version), [currentVersion, previousVersion]);
    assert.throws(() => verifyPackagedConnectorDownload(f.root, currentVersion, digest, f.target.version));
    fs.writeFileSync(path.join(f.root, preserved.relativePath), "changed installer");
    assert.throws(() => verifyPackagedConnectorDownload(f.root, currentVersion, digest));
  } finally { await f.close(); }
});

test("retains production history when staging the same latest version", async () => {
  const f = await fixture(currentVersion);
  try {
    const receipt = await preserveProductionConnectorDownload(f.root, f.origin, true);
    assert.deepEqual(receipt.preservedReleases.map(release => release.version), [currentVersion, previousVersion]);
  } finally { await f.close(); }
});

test("preserves a future certified current release and its source policy", async () => {
  const f = await fixture("2026.11.21.1");
  try {
    f.current.platforms.windows.installationScope = "certified-upgrade";
    f.current.platforms.windows.certifiedUpgradeSources = [{ version: "2026.11.6.2", runtimeSha256: "a".repeat(64) }];
    await preserveProductionConnectorDownload(f.root, f.origin, true);
    const manifest = JSON.parse(fs.readFileSync(f.file, "utf8"));
    assert.deepEqual(manifest.releases[1].platforms.windows.certifiedUpgradeSources,
      f.current.platforms.windows.certifiedUpgradeSources);
  } finally { await f.close(); }
});

test("rejects same-version replacement and changed production bytes", async () => {
  const f = await fixture(currentVersion);
  try {
    f.target.publishedAt = new Date().toISOString();
    f.target.platforms.windows = { sha256: "a".repeat(64), installationScope: "certified-upgrade" };
    fs.writeFileSync(f.file, JSON.stringify({ latestVersion: currentVersion, releases: [f.target] }));
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin), /replace the production download/);
    f.target.publishedAt = null;
    f.target.platforms = {};
    f.current.platforms.windows.sha256 = "b".repeat(64);
    fs.writeFileSync(f.file, JSON.stringify({ latestVersion: currentVersion, releases: [f.target] }));
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin));
  } finally { await f.close(); }
});

test("refuses to stage a catalogue with altered historical installer bytes", async () => {
  const f = await fixture(currentVersion);
  try {
    const baseline = fs.readFileSync(f.file, "utf8");
    f.previous.platforms.windows.sha256 = "b".repeat(64);
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin));
    assert.equal(fs.readFileSync(f.file, "utf8"), baseline);
    f.production.releases.push(f.previous);
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin), /Duplicate signed production release/);
  } finally { await f.close(); }
});

test("preserves signed legacy history without inventing an installation scope", async () => {
  const f = await fixture();
  try {
    Object.assign(f.previous.platforms.windows, { installationScope: null, artifactType: null, trustLevel: "trusted", timestamped: false });
    const receipt = await preserveProductionConnectorDownload(f.root, f.origin);
    const historical = JSON.parse(fs.readFileSync(f.file, "utf8")).releases.find(release => release.version === previousVersion);
    assert.equal(Object.hasOwn(historical.platforms.windows, "installationScope"), false);
    assert.equal(Object.hasOwn(historical.platforms.windows, "artifactType"), false);
    assert.equal(historical.platforms.windows.trustLevel, "trusted");
    assert.equal(historical.platforms.windows.timestamped, false);
    assert.equal(receipt.preservedReleases.find(release => release.version === previousVersion).scope, null);
    assert.doesNotThrow(() => verifyPackagedConnectorDownload(f.root, previousVersion, f.previousDigest, currentVersion, "none"));
    assert.throws(() => verifyPackagedConnectorDownload(f.root, previousVersion, f.previousDigest, currentVersion, "fresh-install-only"));

    f.current.platforms.windows.installationScope = null;
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin));
    f.current.platforms.windows.installationScope = "fresh-install-only";
    f.current.platforms.windows.trustLevel = "trusted";
    await assert.rejects(preserveProductionConnectorDownload(f.root, f.origin));
  } finally { await f.close(); }
});
