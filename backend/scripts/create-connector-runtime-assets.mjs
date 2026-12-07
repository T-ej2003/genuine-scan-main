#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { verifyPackagedConnectorDownload } from "./preserve-production-connector-download.mjs";

const sourceReleaseRoot = path.resolve(process.argv[2] || "local-print-agent/releases");
const outputRoot = path.resolve(process.argv[3] || "local-print-agent-runtime");
const outputReleaseRoot = path.join(outputRoot, "releases");

const copyFilePreservingPath = (relativePath) => {
  const source = path.resolve(sourceReleaseRoot, relativePath);
  const relativeFromRoot = path.relative(sourceReleaseRoot, source);
  if (relativeFromRoot.startsWith("..") || path.isAbsolute(relativeFromRoot)) {
    throw new Error(`Unsafe connector release path: ${relativePath}`);
  }
  if (!fs.existsSync(source) || !fs.statSync(source).isFile()) return false;

  const destination = path.join(outputReleaseRoot, relativeFromRoot);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(source, destination);
  return true;
};

const copyDirectory = (sourceDir, destinationDir) => {
  if (!fs.existsSync(sourceDir) || !fs.statSync(sourceDir).isDirectory()) return 0;
  let copied = 0;
  fs.mkdirSync(destinationDir, { recursive: true });
  for (const entry of fs.readdirSync(sourceDir, { withFileTypes: true })) {
    const source = path.join(sourceDir, entry.name);
    const destination = path.join(destinationDir, entry.name);
    if (entry.isDirectory()) {
      copied += copyDirectory(source, destination);
    } else if (entry.isFile()) {
      fs.copyFileSync(source, destination);
      copied += 1;
    }
  }
  return copied;
};

const manifestPath = path.join(sourceReleaseRoot, "manifest.json");
if (!fs.existsSync(manifestPath)) {
  throw new Error(`Connector release manifest is missing: ${manifestPath}`);
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const latestRelease = manifest.releases?.find((release) => release.version === manifest.latestVersion);
if (!latestRelease) {
  throw new Error("Connector release manifest latestVersion does not match any release.");
}
const validVersion = (value) => /^\d+\.\d+\.\d+(?:\.\d+)?$/.test(value);
const compareVersion = (left, right) => left.localeCompare(right, "en", { numeric: true });
if (!validVersion(manifest.latestVersion) || manifest.releases.some((release) =>
  !validVersion(release.version) || (release.publishedAt && compareVersion(release.version, manifest.latestVersion) > 0))) {
  throw new Error("Connector release manifest has an invalid or stale latestVersion.");
}

fs.rmSync(outputRoot, { recursive: true, force: true });
fs.mkdirSync(outputReleaseRoot, { recursive: true });

const latestRuntimeRelease = {
  ...latestRelease,
  platforms: {},
};

let referencedArtifactsCopied = 0;
for (const [platformKey, platform] of Object.entries(latestRelease.platforms || {})) {
  if (!latestRelease.publishedAt) continue;
  if (platformKey === "windows" && (platform?.signatureStatus !== "signed" || !["production", "trusted"].includes(platform.trustLevel))) {
    throw new Error("Published Windows connector is not signed and production-trusted.");
  }
  if (!platform?.relativePath || !copyFilePreservingPath(platform.relativePath)) {
    throw new Error(`Published connector artifact is missing: ${platformKey}`);
  }
  latestRuntimeRelease.platforms[platformKey] = platform;
  referencedArtifactsCopied += 1;
}

const latestDir = path.join(sourceReleaseRoot, manifest.latestVersion);
const latestDirFilesCopied = latestRelease.publishedAt ? copyDirectory(latestDir, path.join(outputReleaseRoot, manifest.latestVersion)) : 0;

// Keep the previous download available while the latest has a restricted installation scope.
const previous = latestRelease.publishedAt &&
  ["fresh-install-only", "certified-upgrade"].includes(latestRelease.platforms?.windows?.installationScope) &&
  latestRelease.platforms.windows.signatureStatus === "signed" &&
  latestRelease.platforms.windows.trustLevel === "production" &&
  manifest.releases.filter((release) =>
    compareVersion(release.version, manifest.latestVersion) < 0 && release.publishedAt &&
    release.platforms?.windows?.signatureStatus === "signed" &&
    release.platforms.windows.trustLevel === "production")
    .sort((left, right) => compareVersion(right.version, left.version))[0];
const preservationPath = path.join(sourceReleaseRoot, "production-download-receipt.json");
let preservedEntries = [];
let historical = previous ? [previous] : [];
if (fs.existsSync(preservationPath)) {
  const receipt = JSON.parse(fs.readFileSync(preservationPath, "utf8"));
  assert.equal(receipt.version, manifest.latestVersion, "Production download receipt has a different latest version");
  preservedEntries = receipt.preservedReleases;
  const versions = new Set(preservedEntries.map((entry) => entry.version));
  assert.equal(versions.size, preservedEntries.length, "Duplicate production download receipt entry");
  assert.ok(versions.has(manifest.latestVersion), "Production download receipt omits the latest release");
  historical = preservedEntries.filter((entry) => entry.version !== manifest.latestVersion).map((entry) => {
    const release = manifest.releases.find((item) => item.version === entry.version);
    assert.ok(release?.publishedAt && release.platforms?.windows, "Preserved Windows release is missing from the manifest");
    return release;
  });
}

const historicalRuntimeReleases = historical.map((release) => {
  const platform = release.platforms.windows;
  if (!copyFilePreservingPath(platform.relativePath)) {
    throw new Error(`Previous signed connector is missing: ${platform.relativePath}`);
  }
  return { ...release, platforms: { windows: platform } };
});

const runtimeManifest = {
  ...manifest,
  releases: [latestRuntimeRelease, ...historicalRuntimeReleases,
    ...manifest.releases.filter((release) => release.version !== manifest.latestVersion &&
      release.publishedAt === null && Object.keys(release.platforms || {}).length === 0 && release.certification)],
};
fs.writeFileSync(path.join(outputReleaseRoot, "manifest.json"), `${JSON.stringify(runtimeManifest, null, 2)}\n`);
for (const entry of preservedEntries) {
  verifyPackagedConnectorDownload(outputReleaseRoot, entry.version, entry.sha256, manifest.latestVersion, entry.scope ?? "none");
}

console.log(
  JSON.stringify(
    {
      latestVersion: manifest.latestVersion,
      outputRoot,
      referencedArtifactsCopied,
      latestDirFilesCopied,
      platforms: Object.keys(latestRuntimeRelease.platforms),
      previousSignedVersion: historicalRuntimeReleases[0]?.version || null,
    },
    null,
    2
  )
);
