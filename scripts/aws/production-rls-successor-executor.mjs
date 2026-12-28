import assert from "node:assert/strict";
import { constants, createHash, createPublicKey, verify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import catalogue from "./production-printing-routine-delta-executor.cjs";
import { ROOT_ATTESTATION_PUBLIC_KEY_DER_BASE64 } from "./production-root-attestation-key.mjs";

const { canonicalJson, collectAppOnlyDatabaseCatalogueRows, hashProductionRlsCatalogue } = catalogue;
const root = fileURLToPath(new URL("../../", import.meta.url));
const administrator = "mscqr_prod_admin";
const reliabilityPackageId = "pr927-reliability";
const reliabilityApplicationSource = "1fca141847dc22f472da55cbdd546b723ca42924";
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const digest = (rows) => Object.fromEntries(Object.entries(hashProductionRlsCatalogue(rows))
  .map(([name, entries]) => [name, sha(canonicalJson(entries))]));

export function readSuccessorPackage(direction, repositoryRoot = root, packageId = "acceptance-repair") {
  assert.ok(direction === "forward" || direction === "rollback");
  assert.ok(packageId === "acceptance-repair" || packageId === "operator-diagnostic" || packageId === "batch-accounting" || packageId === "printing-recovery" || packageId === "batch-accounting-printing-recovery" || packageId === "printing-recovery-centre" || packageId === "printing-recovery-centre-pr910" || packageId === "connector-stopped-upgrade-pr912" || packageId === "connector-upgrade-preserve-unissued" || packageId === reliabilityPackageId, "Unknown fixed successor package");
  const reliability = packageId === reliabilityPackageId;
  if (reliability) assert.equal(direction, "forward", "PR #927 uses maintenance safe-stop after commit");
  const files = path.join(repositoryRoot, "scripts/rls/production-successor", packageId);
  const manifests = Object.fromEntries(["forward", "rollback"].map((name) => [
    name, fs.readFileSync(path.join(files, name + ".manifest.json")),
  ]));
  const manifest = JSON.parse(manifests[direction]);
  assert.equal(manifest.kind, "MSCQR_FIXED_RLS_SUCCESSOR_V1");
  assert.equal(manifest.direction, direction);
  assert.equal(manifest.packageId ?? "acceptance-repair", packageId);
  assert.equal(manifest.database, "mscqr_production_rls_green_phase2");
  assert.equal(manifest.databaseResourceId, "db-3C27FYJOJ2IY27X7QGQG5YB4IM");
  const reverse = JSON.parse(manifests[direction === "forward" ? "rollback" : "forward"]);
  assert.equal(reverse.packageId ?? "acceptance-repair", packageId);
  assert.deepEqual(manifest.before, reverse.after);
  assert.deepEqual(manifest.after, reverse.before);
  if (reliability) {
    assert.equal(manifest.applicationSource, reliabilityApplicationSource);
    assert.equal(reverse.recovery, "maintenance-safe-stop");
  }
  const sql = fs.readFileSync(path.join(files, direction + ".sql"), "utf8");
  assert.equal(sha(sql), manifest.sqlSha256);
  // The sealed files contain fixed DDL and line-delimited dollar-quoted bodies.
  const statements = [];
  let pending = "";
  let bodyEnd;
  for (const line of sql.trimEnd().split("\n")) {
    pending += line + "\n";
    if (bodyEnd) {
      if (line.endsWith(bodyEnd + ";")) bodyEnd = undefined;
    } else {
      bodyEnd = line.match(/(?:\bAS (\$\w*\$)$|^DO (\$\w*\$) BEGIN$)/)?.slice(1).find(Boolean);
    }
    if (!bodyEnd && line.endsWith(";")) {
      statements.push(pending.trimEnd());
      pending = "";
    }
  }
  assert.ok(!pending && statements.length && statements.join("\n") + "\n" === sql,
    "Fixed SQL statement framing changed");
  const { prismaMigrations, sourceContractSha256 } = JSON.parse(fs.readFileSync(path.join(repositoryRoot,
    "documents/security/rls-program/generated/full-rls-implementation-manifest.json")));
  assert.equal(prismaMigrations.length, 57);
  if (reliability) {
    assert.equal(manifest.sourceContractSha256, sourceContractSha256);
    assert.equal(sha(canonicalJson(prismaMigrations)), manifest.ledgerSha256);
    assert.equal(sha(fs.readFileSync(path.join(files, "inventory.sql"))), manifest.inventorySha256);
    assert.ok(manifest.stages.every(({ through }, index) =>
      Number.isSafeInteger(through) && through >= (manifest.stages[index - 1]?.through ?? 0)));
    assert.equal(manifest.stages.at(-1).through, statements.length);
    assert.deepEqual(manifest.stages.at(-1).catalogue, manifest.after);
  }
  return { manifest, statements, prismaMigrations, forwardManifestSha256: sha(manifests.forward), rollbackManifestSha256: sha(manifests.rollback) };
}

const publicKey = createPublicKey({ key: Buffer.from(ROOT_ATTESTATION_PUBLIC_KEY_DER_BASE64, "base64"), format: "der", type: "spki" });
const approvalSignatureValid = (body, signature) => verify("sha256", Buffer.from(canonicalJson(body)),
  { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(signature, "base64"));

export function authenticateSuccessorApproval({ statement, signatureBase64 }, pkg, source, { now = Date.now(), verifySignature = approvalSignatureValid } = {}) {
  assert.match(signatureBase64 ?? "", /^[A-Za-z0-9+/]{512}$/);
  assert.ok(verifySignature(statement, signatureBase64), "Invalid successor release authorization");
  const from = Date.parse(statement.authorizedFrom), expires = Date.parse(statement.expiresAt);
  assert.ok(from <= now && now < expires && expires - from <= 30 * 60_000, "Successor authorization window is invalid");
  assert.equal(statement.kind, "MSCQR_RLS_SUCCESSOR_ONE_USE_V1");
  assert.equal(statement.source, source);
  assert.match(source, /^[a-f0-9]{40}$/);
  assert.equal(statement.direction, pkg.manifest.direction);
  assert.equal(statement.packageId ?? "acceptance-repair", pkg.manifest.packageId ?? "acceptance-repair");
  assert.equal(statement.forwardManifestSha256, pkg.forwardManifestSha256);
  assert.equal(statement.rollbackManifestSha256, pkg.rollbackManifestSha256);
  assert.equal(statement.runnerSha256, sha(fs.readFileSync(fileURLToPath(import.meta.url))));
  assert.equal(statement.database, pkg.manifest.database);
  assert.equal(statement.databaseResourceId, pkg.manifest.databaseResourceId);
  assert.match(statement.databaseHostname, /^mscqr-production-rls-green-phase2\.[a-z0-9.-]+\.rds\.amazonaws\.com$/);
  assert.match(statement.caSha256, /^[a-f0-9]{64}$/);
  assert.match(statement.executorImage, /^368992683803\.dkr\.ecr\.eu-west-2\.amazonaws\.com\/mscqr-backend@sha256:[a-f0-9]{64}$/);
  assert.match(statement.oneUseId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.equal(statement.taskRevision, 1);
  assert.equal(statement.taskFamily, "mscqr-production-rls-successor-" + statement.oneUseId);
  return statement;
}

export async function executeSuccessorTransaction(tx, pkg, { collect = collectAppOnlyDatabaseCatalogueRows, beforeCommit = () => {} } = {}) {
  const { manifest, statements, prismaMigrations } = pkg;
  await tx.$executeRawUnsafe("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
  await tx.$executeRawUnsafe("SET LOCAL lock_timeout = '2s'");
  await tx.$executeRawUnsafe("SET LOCAL statement_timeout = '30s'");
  await tx.$queryRawUnsafe("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('mscqr-maintenance-bridge',0))::text");
  const [connection] = await tx.$queryRawUnsafe(`SELECT current_setting('server_version_num') AS version,
    EXISTS (SELECT 1 FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid() AND ssl) AS tls`);
  assert.deepEqual(connection, { version: "180004", tls: true });
  const validateIdentity = (value) => {
    assert.equal(value.database, manifest.database);
    assert.equal(value.role, administrator);
    assert.equal(value.session_role, administrator);
    assert.equal(value.read_only, "off");
    assert.equal(value.rolsuper, false);
    assert.equal(value.rolbypassrls, false);
  };
  const [writers] = await tx.$queryRawUnsafe(`SELECT count(*)::integer AS count FROM pg_catalog.pg_stat_activity
    WHERE datname = current_database() AND pid <> pg_catalog.pg_backend_pid()
      AND usename IN ('mscqr_prd_rls_phase2_app','mscqr_prd_rls_phase2_preauth','mscqr_prd_rls_phase2_worker',
        'mscqr_prd_rls_phase2_migration','mscqr_prd_rls_phase2_scheduled','mscqr_prd_rls_phase2_operator')`);
  assert.equal(writers.count, 0, "Database writers have not drained");

  const checkLedger = async () => {
    await tx.$executeRawUnsafe("SET LOCAL ROLE mscqr_prd_rls_phase2_migration");
    const rows = await tx.$queryRawUnsafe(`SELECT migration_name AS name, checksum AS sha256,
      finished_at IS NOT NULL AND rolled_back_at IS NULL AS complete
      FROM public."_prisma_migrations" ORDER BY migration_name`);
    await tx.$executeRawUnsafe("RESET ROLE");
    assert.deepEqual(rows, prismaMigrations.map((row) => ({ ...row, complete: true })), "Prisma ledger differs");
  };
  await checkLedger();
  assert.deepEqual(digest(await collect(tx, validateIdentity)), manifest.before, "Unexpected production predecessor");
  let start = 0;
  for (const stage of manifest.stages ?? [{ through: statements.length, catalogue: manifest.after }]) {
    for (const statement of statements.slice(start, stage.through)) await tx.$executeRawUnsafe(statement);
    await tx.$executeRawUnsafe("RESET ROLE");
    assert.deepEqual(digest(await collect(tx, validateIdentity)), stage.catalogue,
      stage.id ? `Unexpected catalogue after ${stage.id}` : "Unexpected production successor");
    start = stage.through;
  }
  await checkLedger();
  await beforeCommit();
  return manifest.after;
}

async function main() {
  let client, directory;
  try {
    assert.equal(process.argv.length, 2);
    const envelope = JSON.parse(process.env.MSCQR_SUCCESSOR_APPROVAL);
    const pkg = readSuccessorPackage(envelope.statement.direction, undefined, envelope.statement.packageId);
    const statement = authenticateSuccessorApproval(envelope, pkg, process.env.RELEASE_GIT_SHA);
    const meta = new URL(process.env.ECS_CONTAINER_METADATA_URI_V4);
    assert.equal(meta.origin, "http://169.254.170.2");
    assert.match(meta.pathname, /^\/v4\/[\w-]+$/);
    const res = await fetch(meta.href + "/task", { signal: AbortSignal.timeout(5000), redirect: "error" });
    assert.ok(res.ok);
    const task = await res.json();
    assert.match(task.TaskARN, /^arn:aws:ecs:eu-west-2:368992683803:task\/mscqr-prod-euw2-main\/[a-f0-9]{32}$/);
    assert.equal(task.Family, statement.taskFamily);
    assert.equal(String(task.Revision), String(statement.taskRevision));
    assert.equal(task.Containers.length, 1);
    assert.equal(task.Containers[0].Image, statement.executorImage);
    const ca = Buffer.from(process.env.MSCQR_SUCCESSOR_CA_BASE64, "base64");
    assert.equal(sha(ca), statement.caSha256);
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-successor-"));
    const cert = path.join(directory, "ca.pem");
    fs.writeFileSync(cert, ca, { mode: 0o600, flag: "wx" });
    const url = new URL(`postgresql://${statement.databaseHostname}:5432/${statement.database}`);
    url.username = administrator;
    assert.ok(process.env.MSCQR_SUCCESSOR_DB_PASSWORD);
    url.password = process.env.MSCQR_SUCCESSOR_DB_PASSWORD;
    url.searchParams.set("sslmode", "require");
    url.searchParams.set("sslaccept", "strict");
    url.searchParams.set("sslcert", cert);
    const { PrismaClient } = await import("@prisma/client");
    client = new PrismaClient({ datasources: { db: { url: url.toString() } } });
    const assertWindow = () => assert.ok(Date.now() < Date.parse(statement.expiresAt), "Successor authorization expired");
    assertWindow();
    const successor = await client.$transaction((tx) => executeSuccessorTransaction(tx, pkg, { beforeCommit: assertWindow }),
      { maxWait: 10000, timeout: 180000 });
    const body = { status: "RLS_SUCCESSOR_COMMITTED", taskArn: task.TaskARN, statement, successor };
    console.log(JSON.stringify({ ...body, evidenceSha256: sha(canonicalJson(body)) }));
  } catch {
    process.stderr.write('{"status":"blocked","reason":"rls-successor-failed-closed"}\n');
    process.exitCode = 1;
  } finally {
    if (client) await client.$disconnect();
    if (directory) fs.rmSync(directory, { recursive: true, force: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) await main();
