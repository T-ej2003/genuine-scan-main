import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const versionPattern = /^\d+\.\d+\.\d+(?:\.\d+)?$/;

export function verifyPackagedConnectorDownload(root, version, installerSha256, latestVersion = version, scope) {
  assert.match(version, versionPattern);
  assert.match(installerSha256, /^[a-f0-9]{64}$/);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
  assert.equal(manifest.latestVersion, latestVersion);
  const matching = manifest.releases.filter(release => release.version === version);
  assert.equal(matching.length, 1);
  const [release] = matching;
  const platform = release.platforms?.windows;
  assert.ok(release.publishedAt && platform);
  assert.equal(platform.signatureStatus, "signed");
  assert.ok(platform.trustLevel === "production" || (version !== latestVersion && platform.trustLevel === "trusted"));
  if (scope) assert.equal(platform.installationScope ?? "none", scope);
  assert.equal(platform.sha256, installerSha256);
  const expectedPath = `${version}/windows/MSCQR-Connector-Windows-${version}.exe`;
  assert.equal(platform.relativePath, expectedPath);
  assert.equal(sha256(fs.readFileSync(path.join(root, expectedPath))), installerSha256);
}

async function preserveSignedRelease(releaseRoot, origin, releases, current, latestVersion) {
  const { version, platforms: { windows } } = current;
  assert.match(version, versionPattern);
  assert.equal(current.publishedAt && Number.isFinite(Date.parse(current.publishedAt)), true);
  const latest = version === latestVersion;
  const scope = windows?.installationScope;
  assert.ok(scope === "fresh-install-only" || scope === "certified-upgrade" || (!latest && scope == null));
  if (windows.installationScope === "certified-upgrade") {
    assert.ok(Array.isArray(windows.certifiedUpgradeSources) && windows.certifiedUpgradeSources.length > 0);
  }
  assert.equal(windows.signatureStatus, "signed");
  assert.ok(windows.trustLevel === "production" || (!latest && windows.trustLevel === "trusted"));
  assert.equal(windows.publisherName, "L&D Health Ltd");
  if (latest) assert.equal(windows.timestamped, true);
  assert.match(windows.sha256, /^[a-f0-9]{64}$/);
  assert.equal(windows.filename, `MSCQR-Connector-Windows-${version}.exe`);
  assert.equal(windows.downloadPath, `/api/public/connector/download/${version}/windows`);

  const matching = releases.filter((release) => release.version === version);
  assert.ok(matching.length <= 1, "Duplicate release in candidate manifest");
  if (matching[0]?.publishedAt) {
    assert.equal(matching[0].platforms?.windows?.sha256, windows.sha256,
      "A same-version candidate would replace the production download");
    assert.equal(matching[0].platforms.windows.installationScope ?? null, scope ?? null,
      "A same-version candidate would change the production release scope");
  }

  const installer = await fetch(`${origin}${windows.downloadPath}`, { redirect: "error" });
  assert.equal(installer.status, 200);
  const bytes = Buffer.from(await installer.arrayBuffer());
  assert.equal(bytes.length, windows.bytes);
  assert.equal(sha256(bytes), windows.sha256);
  const relativePath = `${version}/windows/${windows.filename}`;
  const filePath = path.join(releaseRoot, relativePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (fs.existsSync(filePath)) assert.equal(sha256(fs.readFileSync(filePath)), windows.sha256);
  else fs.writeFileSync(filePath, bytes);

  const { platform, downloadPath, downloadUrl, installationScope, artifactType, ...internalWindows } = windows;
  const { internalArtifactsAvailable, productionSignedAvailable, productionSignedMessage, ...internalRelease } = current;
  internalRelease.platforms = {
    ...matching[0]?.platforms,
    windows: {
      ...internalWindows,
      ...(installationScope ? { installationScope } : {}),
      ...(artifactType ? { artifactType } : {}),
      relativePath,
    },
  };
  if (matching.length) releases[releases.indexOf(matching[0])] = internalRelease;
  else releases.push(internalRelease);
  return { version, sha256: windows.sha256, relativePath, scope: scope ?? null };
}

export async function preserveProductionConnectorDownload(releaseRoot, origin = "https://www.mscqr.com", targetStaged = false) {
  assert.ok(origin === "https://www.mscqr.com" || /^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
  const response = await fetch(`${origin}/api/public/connector/releases`, { redirect: "error" });
  assert.equal(response.status, 200);
  const { latestVersion, releases } = (await response.json()).data;
  assert.match(latestVersion, versionPattern);
  const signed = releases.filter(release => release.productionSignedAvailable === true);
  assert.equal(new Set(signed.map(release => release.version)).size, signed.length, "Duplicate signed production release");
  const current = signed.find(release => release.version === latestVersion);
  assert.ok(current, "The latest production download must be signed");

  const manifestPath = path.join(releaseRoot, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.ok(manifest.releases.some((release) => release.version === manifest.latestVersion) && versionPattern.test(manifest.latestVersion));
  // An advancing connector release uses the existing latest-plus-predecessor runtime policy.
  const advancesLatest = targetStaged && manifest.latestVersion !== latestVersion;
  const preservedReleases = [];
  for (const release of advancesLatest ? [current] : signed) {
    assert.ok(release.version.localeCompare(latestVersion, "en", { numeric: true }) <= 0,
      "A signed production download is newer than the production latest version");
    assert.ok(release.version.localeCompare(manifest.latestVersion, "en", { numeric: true }) <= 0,
      "Current production connector is newer than the release target");
    preservedReleases.push(await preserveSignedRelease(releaseRoot, origin, manifest.releases, release, latestVersion));
  }
  if (!targetStaged) manifest.latestVersion = latestVersion;
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  return { ...preservedReleases.find(release => release.version === latestVersion), preservedReleases };
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  if (process.argv[2] === "verify") {
    verifyPackagedConnectorDownload(...process.argv.slice(3));
  } else {
    const result = await preserveProductionConnectorDownload(process.argv[2], "https://www.mscqr.com", process.argv[3] === "staged");
    console.log(JSON.stringify(result));
  }
}
