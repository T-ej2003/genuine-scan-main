import assert from "node:assert/strict";
import { constants, createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalJson, canonicalSha256 } from "../aws/production-green-stage-b-contract.mjs";
import { ROOT_ATTESTATION_SIGNER_ARN, ROOT_ATTESTATION_KEY_ALIAS_ARN, ROOT_ATTESTATION_SIGNING_ALGORITHM } from "../aws/production-root-attestation-key.mjs";
import { verifyGate5Image } from "../aws/production-app-only-gate5.mjs";

const keys = generateKeyPairSync("rsa", { modulusLength: 3072 });
const pss = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const serialize = data => Buffer.from(JSON.stringify(data));
const image = "368992683803.dkr.ecr.eu-west-2.amazonaws.com/mscqr-backend";
const digest = `sha256:${"1".repeat(64)}`;
const imageRef = `${image}@${digest}`;
const now = Date.parse("2026-12-02T00:00:00.000Z");

function fixture({ editStatement = () => {}, editScan = () => {}, editEnvelope = () => {} } = {}) {
  const crit = { VulnerabilityID: "CVE-2023-45853", PkgName: "zlib1g", InstalledVersion: "1:1.2.13.dfsg-1+deb12u1", Severity: "CRITICAL",
    PkgIdentifier: { PURL: "pkg:deb/debian/zlib1g@1.2.13.dfsg-1%2Bdeb12u1?arch=amd64&epoch=1" } };
  const high = { VulnerabilityID: "CVE-2025-6020", PkgName: "libpam0g", InstalledVersion: "1.5.2", Severity: "HIGH" };
  const scan = { Metadata: { RepoDigests: [imageRef] }, Results: [{ Vulnerabilities: [crit, high] }] };
  editScan(scan);
  const scanBytes = serialize(scan);
  const component = { path: "usr/lib/x86_64-linux-gnu/libz.so.1.2.13", sha256: "2".repeat(64) };
  const sbomBytes = serialize({ predicateType: "https://spdx.dev/Document", subject: [{ name: image, digest: { sha256: digest.slice(7) } }],
    predicate: {
      packages: [{ name: crit.PkgName, versionInfo: crit.InstalledVersion, SPDXID: "SPDXRef-Package" }],
      files: [{ fileName: component.path, SPDXID: "SPDXRef-File", checksums: [{ algorithm: "SHA256", checksumValue: component.sha256 }] }],
      relationships: [{ relationshipType: "CONTAINS", spdxElementId: "SPDXRef-Package", relatedSpdxElement: "SPDXRef-File" }],
    } });
  const statement = { kind: "MSCQR_GATE5_APPLICABILITY_V1", issuer: ROOT_ATTESTATION_SIGNER_ARN,
    imageRef, scanSha256: sha(scanBytes), sbomSha256: sha(sbomBytes),
    issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60_000).toISOString(),
    findings: [{ VulnerabilityID: crit.VulnerabilityID, PkgName: crit.PkgName, InstalledVersion: crit.InstalledVersion,
      packagePurl: crit.PkgIdentifier.PURL, status: "not_affected", component,
      vendor: { url: "https://security-tracker.debian.org/tracker/CVE-2023-45853", sha256: "3".repeat(64) },
      justification: "The affected MiniZip component is absent from the vendor binary." }] };
  editStatement(statement);
  const canonicalBytes = Buffer.from(canonicalJson(statement));
  const envelope = { statement, signatureBase64: sign("sha256", canonicalBytes, { key: keys.privateKey, ...pss }).toString("base64") };
  editEnvelope(envelope);
  const applicabilityBytes = serialize(envelope);
  return { imageRef, report: { digest, decision: "APPROVED", reportSha256: sha(scanBytes), applicabilitySha256: sha(applicabilityBytes),
    highDispositions: { [`${high.VulnerabilityID}|${high.PkgName}|${high.InstalledVersion}`]: "Exact operator disposition for the affected component." } },
  scanBytes, sbomBytes, applicabilityBytes, now, verify: ({ keyArn, signingAlgorithm, digest: signed, signature }) =>
    keyArn === ROOT_ATTESTATION_KEY_ALIAS_ARN && signingAlgorithm === ROOT_ATTESTATION_SIGNING_ALGORITHM &&
    signed.toString("hex") === canonicalSha256(statement) &&
    verify("sha256", canonicalBytes, { key: keys.publicKey, ...pss }, signature) };
}

test("a real signed, scoped MiniZip non-applicability statement passes and preserves raw scan bytes", () => {
  const input = fixture();
  const before = Buffer.from(input.scanBytes);
  const { applicability: [accepted] } = verifyGate5Image(input);
  assert.equal(accepted.finding, "CVE-2023-45853|zlib1g|1:1.2.13.dfsg-1+deb12u1");
  assert.equal(accepted.status, "not_affected");
  assert.equal(accepted.scannerSha256, sha(before));
  assert.deepEqual(input.scanBytes, before);
});

for (const [name, edit, reason] of [
  ["different image", s => { s.imageRef += "0"; }, /image mismatch/],
  ["different scan", s => { s.scanSha256 = "4".repeat(64); }, /scan mismatch/],
  ["different SBOM", s => { s.sbomSha256 = "4".repeat(64); }, /SBOM mismatch/],
  ["different version", s => { s.findings[0].InstalledVersion = "1.2"; }, /exactly one finding/],
  ["different CVE", s => { s.findings[0].VulnerabilityID = "CVE-2026-12345"; }, /exactly one finding/],
  ["different package identity", s => { s.findings[0].packagePurl = "pkg:deb/debian/different"; }, /package identity mismatch/],
  ["different binary", s => { s.findings[0].component.sha256 = "4".repeat(64); }, /component mismatch/],
  ["expired evidence", s => { s.expiresAt = s.issuedAt; }, /validity window/],
  ["untrusted issuer", s => { s.issuer = "operator"; }, /Untrusted/],
  ["affected disposition", s => { s.findings[0].status = "affected"; }, /not_affected/],
  ["unknown disposition", s => { s.findings[0].status = "under_investigation"; }, /not_affected/],
]) test(`Gate 5 rejects ${name}`, () => assert.throws(() => verifyGate5Image(fixture({ editStatement: edit })), reason));

test("Gate 5 rejects unsigned and invalid signatures", () => {
  assert.throws(() => verifyGate5Image(fixture({ editEnvelope: e => { delete e.signatureBase64; } })), /signature encoding/);
  assert.throws(() => verifyGate5Image(fixture({ editEnvelope: e => { e.signatureBase64 = "A".repeat(512); } })), /signature verification failed/);
});

test("missing evidence and unrelated CRITICAL findings fail closed", () => {
  const missing = fixture();
  delete missing.report.applicabilitySha256;
  assert.throws(() => verifyGate5Image(missing), /critical finding/);
  const unrelated = fixture({ editScan: scan => scan.Results[0].Vulnerabilities.push({
    VulnerabilityID: "CVE-2026-12345", PkgName: "other", InstalledVersion: "1.0", Severity: "CRITICAL",
  }) });
  assert.throws(() => verifyGate5Image(unrelated), /critical finding/);
});

test("92 unresolved HIGH findings are reported without dispositions or risk acceptance", () => {
  const input = fixture({ editScan: scan => {
    const [critical, high] = scan.Results[0].Vulnerabilities;
    scan.Results[0].Vulnerabilities = [critical, ...Array.from({ length: 92 }, (_, index) =>
      ({ ...high, PkgName: `package-${index}` }))];
  } });
  delete input.report.highDispositions;
  const result = verifyGate5Image(input);
  assert.equal(result.unresolvedHigh.length, 92);
  assert.ok(result.unresolvedHigh.includes("CVE-2025-6020|package-91|1.5.2"));
  assert.equal(result.applicability.length, 1);
});

test("signed HIGH applicability remains visible and an unrelated HIGH is still unresolved", () => {
  const input = fixture({ editScan: scan => { scan.Results[0].Vulnerabilities[0].Severity = "HIGH"; } });
  delete input.report.highDispositions;
  const result = verifyGate5Image(input);
  assert.equal(result.applicability[0].severity, "HIGH");
  assert.deepEqual(result.unresolvedHigh, ["CVE-2025-6020|libpam0g|1.5.2"]);
});

test("terminal verifies published artifacts and Gate 5 before admitting any production writes", () => {
  const source = readFileSync(new URL("../aws/run-production-backend-cli-activation.mjs", import.meta.url), "utf8");
  assert.match(source, /const verifyImages = async[\s\S]+authenticateAppOnlyImages\([\s\S]+verifyCoordinatedWebRelease\([\s\S]+verifyGate5Image\(/);
  assert.match(source, /const verifiedApplicability = await verifyImages\(\);[\s\S]+await confirm\([\s\S]+await executeCoordinatedRelease\(/);
});
