import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { canonicalSha256 } from "./production-green-stage-b-contract.mjs";
import {
  ROOT_ATTESTATION_SIGNER_ARN, ROOT_ATTESTATION_KEY_ALIAS_ARN, ROOT_ATTESTATION_SIGNING_ALGORITHM,
  createPinnedRootAttestationVerifier,
} from "./production-root-attestation-key.mjs";

const sha256 = /^[a-f0-9]{64}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const findingKey = finding => [finding.VulnerabilityID, finding.PkgName, finding.InstalledVersion].join("|");
const justification = value => typeof value === "string" && value.trim().length >= 20;

export function verifyGate5Image({ imageRef, report, scanBytes, applicabilityBytes, sbomBytes,
  now = Date.now(), requiredUntil = now, verify = createPinnedRootAttestationVerifier() }) {
  const digest = imageRef.split("@")[1];
  assert.match(digest, /^sha256:[a-f0-9]{64}$/);
  assert.equal(report.digest, digest);
  assert.equal(report.decision, "APPROVED");
  assert.equal(hash(scanBytes), report.reportSha256, "Gate 5 report changed");
  const scan = JSON.parse(scanBytes);
  assert.equal(scan.Metadata?.RepoDigests?.includes(imageRef), true);
  assert.ok(Array.isArray(scan.Results) && scan.Results.length > 0);
  const findings = scan.Results.flatMap(result => result.Vulnerabilities ?? []);
  const excluded = new Map();
  if (report.applicabilitySha256 !== undefined) {
    assert.ok(applicabilityBytes && sbomBytes && applicabilityBytes.length <= 65536, "Gate 5 applicability evidence missing or oversized");
    assert.equal(hash(applicabilityBytes), report.applicabilitySha256, "Gate 5 applicability evidence changed");
    const { statement, signatureBase64 } = JSON.parse(applicabilityBytes);
    assert.equal(statement.kind, "MSCQR_GATE5_APPLICABILITY_V1");
    assert.equal(statement.issuer, ROOT_ATTESTATION_SIGNER_ARN, "Untrusted Gate 5 evidence issuer");
    assert.match(signatureBase64 || "", /^[A-Za-z0-9+/]{512}$/, "Invalid Gate 5 evidence signature encoding");
    assert.ok(verify({ keyArn: ROOT_ATTESTATION_KEY_ALIAS_ARN, signingAlgorithm: ROOT_ATTESTATION_SIGNING_ALGORITHM,
      digest: Buffer.from(canonicalSha256(statement), "hex"), signature: Buffer.from(signatureBase64, "base64") }),
    "Gate 5 evidence signature verification failed");
    assert.equal(statement.imageRef, imageRef, "Gate 5 applicability image mismatch");
    assert.equal(statement.scanSha256, report.reportSha256, "Gate 5 applicability scan mismatch");
    assert.equal(statement.sbomSha256, hash(sbomBytes), "Gate 5 applicability SBOM mismatch");
    const issued = Date.parse(statement.issuedAt), expires = Date.parse(statement.expiresAt);
    assert.ok(issued <= now && expires > now && expires >= requiredUntil && expires - issued <= 24 * 60 * 60_000,
      "Gate 5 evidence validity window is invalid");
    const sbom = JSON.parse(sbomBytes);
    assert.equal(sbom.predicateType, "https://spdx.dev/Document");
    assert.ok(sbom.subject.some(subject => subject.name === imageRef.split("@")[0] && subject.digest?.sha256 === digest.slice(7)),
      "Gate 5 SBOM subject mismatch");
    assert.ok(Array.isArray(statement.findings) && statement.findings.length > 0);
    for (const item of statement.findings) {
      const key = findingKey(item);
      assert.equal(item.status, "not_affected");
      assert.ok(justification(item.justification), "Gate 5 applicability requires a technical justification");
      const vendor = new URL(item.vendor.url);
      assert.equal(vendor.protocol, "https:");
      assert.match(item.vendor.sha256, sha256);
      assert.match(item.component.sha256, sha256);
      assert.ok(typeof item.packagePurl === "string" && item.packagePurl.startsWith("pkg:"));
      const matches = findings.filter(finding => findingKey(finding) === key &&
        (finding.Severity === "HIGH" || finding.Severity === "CRITICAL"));
      assert.equal(matches.length, 1, "Gate 5 applicability must match exactly one finding");
      assert.equal(matches[0].PkgIdentifier?.PURL, item.packagePurl, "Gate 5 applicability package identity mismatch");
      const packages = sbom.predicate.packages.filter(pkg => pkg.name === item.PkgName && pkg.versionInfo === item.InstalledVersion);
      assert.equal(packages.length, 1, "Gate 5 applicability SBOM package mismatch");
      const file = sbom.predicate.files.find(candidate => candidate.fileName === item.component.path);
      assert.ok(file?.checksums.some(checksum => checksum.algorithm === "SHA256" && checksum.checksumValue === item.component.sha256) &&
        sbom.predicate.relationships.some(relation => relation.relationshipType === "CONTAINS" &&
          relation.spdxElementId === packages[0].SPDXID && relation.relatedSpdxElement === file.SPDXID),
      "Gate 5 applicability SBOM component mismatch");
      assert.ok(!excluded.has(key), "Duplicate Gate 5 applicability evidence");
      excluded.set(key, { imageRef, finding: key, severity: matches[0].Severity, status: item.status,
        evidenceSha256: report.applicabilitySha256, scannerSha256: report.reportSha256, sbomSha256: statement.sbomSha256,
        issuer: statement.issuer, expiresAt: statement.expiresAt, vendor: item.vendor, component: item.component,
        justification: item.justification });
    }
  }
  const remaining = findings.filter(finding => !excluded.has(findingKey(finding)));
  assert.ok(!remaining.some(finding => finding.Severity === "CRITICAL"), "Gate 5 critical finding");
  const high = remaining.filter(finding => finding.Severity === "HIGH").map(findingKey).sort();
  assert.deepEqual(high, Object.keys(report.highDispositions).sort(), "Gate 5 high findings lack approval");
  assert.ok(Object.values(report.highDispositions).every(justification), "Gate 5 dispositions require a rationale");
  return [...excluded.values()];
}
