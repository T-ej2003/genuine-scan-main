import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import test from "node:test";
import { authenticateSuccessorApproval, executeSuccessorTransaction, readSuccessorPackage } from "../aws/production-rls-successor-executor.mjs";
import { prepareSuccessorTask } from "../aws/prepare-production-rls-successor.mjs";

const pkg = readSuccessorPackage("forward");
const source = "a".repeat(40);
const ca = Buffer.from("synthetic CA");
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const now = Date.parse("2026-12-04T18:00:00Z");
const oneUseId = "59e0dd77-1747-48f8-871e-f90b5eb90521";
const statement = {
  kind: "MSCQR_RLS_SUCCESSOR_ONE_USE_V1", source, direction: "forward",
  forwardManifestSha256: pkg.forwardManifestSha256, rollbackManifestSha256: pkg.rollbackManifestSha256,
  runnerSha256: sha(fs.readFileSync(new URL("../aws/production-rls-successor-executor.mjs", import.meta.url))),
  database: pkg.manifest.database, databaseResourceId: pkg.manifest.databaseResourceId,
  databaseHostname: "mscqr-production-rls-green-phase2.example.eu-west-2.rds.amazonaws.com",
  caSha256: sha(ca), oneUseId, taskFamily: "mscqr-production-rls-successor-" + oneUseId, taskRevision: 1,
  executorImage: "368992683803.dkr.ecr.eu-west-2.amazonaws.com/mscqr-backend@sha256:" + "e".repeat(64),
  authorizedFrom: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60000).toISOString(),
};
const envelope = { statement, signatureBase64: "a".repeat(512) };
const verification = { now, verifySignature: () => true };

test("successor authorization fixes source, direction, both manifests, exact revision and validity", () => {
  assert.equal(authenticateSuccessorApproval(envelope, pkg, source, verification), statement);
  for (const [key, value] of Object.entries({ source: "b".repeat(40), direction: "rollback",
    forwardManifestSha256: "0".repeat(64), rollbackManifestSha256: "0".repeat(64),
    runnerSha256: "0".repeat(64), taskRevision: 2, databaseResourceId: "db-other", expiresAt: new Date(now).toISOString() })) {
    assert.throws(() => authenticateSuccessorApproval({ ...envelope, statement: { ...statement, [key]: value } }, pkg, source, verification), key);
  }
  assert.throws(() => authenticateSuccessorApproval(envelope, pkg, source, {
    ...verification, verifySignature: () => false,
  }), /Invalid successor release authorization/);
});

test("operator diagnostic release binds the fixed package and its inverse", () => {
  const forward = readSuccessorPackage("forward", undefined, "operator-diagnostic");
  const rollback = readSuccessorPackage("rollback", undefined, "operator-diagnostic");
  assert.deepEqual(forward.manifest.before, pkg.manifest.after);
  assert.deepEqual(rollback.manifest.after, forward.manifest.before);
  assert.deepEqual(rollback.manifest.before, forward.manifest.after);
  assert.equal(forward.statements.filter(sql => sql.startsWith("CREATE OR REPLACE FUNCTION")).length, 5);
  const approved = { ...statement, packageId: "operator-diagnostic",
    forwardManifestSha256: forward.forwardManifestSha256, rollbackManifestSha256: forward.rollbackManifestSha256 };
  assert.equal(authenticateSuccessorApproval({ ...envelope, statement: approved }, forward, source, verification), approved);
  assert.throws(() => authenticateSuccessorApproval({ ...envelope,
    statement: { ...approved, packageId: "acceptance-repair" } }, forward, source, verification));
  assert.throws(() => readSuccessorPackage("forward", undefined, "../operator-diagnostic"));
});

test("batch accounting successor binds two invoker routines and one scoped read policy", () => {
  const forward = readSuccessorPackage("forward", undefined, "batch-accounting");
  const rollback = readSuccessorPackage("rollback", undefined, "batch-accounting");
  assert.deepEqual(forward.manifest.before, readSuccessorPackage("forward", undefined, "operator-diagnostic").manifest.after);
  assert.deepEqual(rollback.manifest.after, forward.manifest.before);
  assert.deepEqual(rollback.manifest.before, forward.manifest.after);
  for (const name of ["tables", "schemas", "roles"]) {
    assert.equal(forward.manifest.before[name], forward.manifest.after[name]);
  }
  assert.notEqual(forward.manifest.before.policies, forward.manifest.after.policies);
  for (const direction of [forward, rollback]) {
    assert.equal(direction.statements.length, 5);
    assert.match(direction.statements[1], /^CREATE OR REPLACE FUNCTION app_rls.batch_operational_rows\(audit_id text,/);
    assert.match(direction.statements[2], /^CREATE OR REPLACE FUNCTION app_rls.batch_reservable_qr_summaries\(audit_id text,/);
    assert.doesNotMatch(direction.statements.slice(1, 3).join("\n"), /SECURITY DEFINER/);
    assert.match(direction.statements[3], /^ALTER POLICY "full_rls_internal_authowner_qrcode_select" ON public\."QRCode" USING \(/);
  }
  const requestCheck = "(app_rls.current_request_id() ~ '^[A-Za-z0-9._:-]{1,128}$'::text)";
  const statementCheck = `( SELECT ${requestCheck})`;
  assert.ok(forward.statements[3].includes(statementCheck));
  assert.equal(forward.statements[3].replace(statementCheck, () => requestCheck), rollback.statements[3]);
});

test("combined release makes both reviewed deltas one exact atomic successor", () => {
  const packageId = "batch-accounting-printing-recovery";
  for (const direction of ["forward", "rollback"]) {
    const names = direction === "forward" ? ["batch-accounting", "printing-recovery"] : ["printing-recovery", "batch-accounting"];
    const [first, last] = names.map(name => readSuccessorPackage(direction, undefined, name));
    const combined = readSuccessorPackage(direction, undefined, packageId);
    assert.deepEqual(first.manifest.after, last.manifest.before);
    assert.deepEqual(combined.manifest.before, first.manifest.before);
    assert.deepEqual(combined.manifest.after, last.manifest.after);
    assert.deepEqual(combined.statements, [...first.statements, ...last.statements]);
  }
});

test("fixed successor task uses the reviewed private identity and one-use token", () => {
  const database = { DBInstanceIdentifier: "mscqr-production-rls-green-phase2", DbiResourceId: statement.databaseResourceId,
    Endpoint: { Address: statement.databaseHostname, Port: 5432 }, EngineVersion: "18.4", DBInstanceStatus: "available" };
  const { definition, launch } = prepareSuccessorTask({ envelope, ca, source, database, verification });
  assert.equal(launch.clientToken, oneUseId);
  assert.equal(launch.count, 1);
  assert.ok(launch.taskDefinition.endsWith(`/${definition.family}:1`));
  assert.equal(launch.overrides, undefined);
  assert.equal(launch.enableExecuteCommand, false);
  assert.equal(launch.networkConfiguration.awsvpcConfiguration.assignPublicIp, "DISABLED");
  assert.equal(definition.taskRoleArn, undefined);
  const [container] = definition.containerDefinitions;
  assert.equal(container.image, statement.executorImage);
  const [mount] = container.mountPoints;
  assert.equal(mount.readOnly, false);
  assert.deepEqual(container.environment.find(item => item.name === "TMPDIR"), { name: "TMPDIR", value: mount.containerPath });
  const dockerfile = fs.readFileSync(new URL("../../backend/Dockerfile", import.meta.url), "utf8");
  const executor = dockerfile.split("AS production-rls-executor")[1].split("\nFROM ")[0];
  assert.ok(executor.includes(`install -d -m 0700 -o node -g node ${mount.containerPath}`));
  assert.ok(executor.includes(`VOLUME ["${mount.containerPath}"]`));
  assert.ok(executor.includes("USER node"));
  assert.throws(() => prepareSuccessorTask({ envelope, ca, source, database: { ...database, DbiResourceId: "db-other" }, verification }));
});

test("printing recovery successor keeps the helper private and binds the two scoped policy replacements", () => {
  const accounting = readSuccessorPackage("forward", undefined, "batch-accounting");
  const forward = readSuccessorPackage("forward", undefined, "printing-recovery");
  const rollback = readSuccessorPackage("rollback", undefined, "printing-recovery");
  assert.deepEqual(forward.manifest.before, accounting.manifest.after);
  assert.deepEqual(forward.manifest.after, rollback.manifest.before);
  assert.deepEqual(forward.manifest.before, rollback.manifest.after);
  for (const name of ["tables", "schemas", "roles"]) {
    assert.equal(forward.manifest.before[name], forward.manifest.after[name]);
  }
  assert.ok(forward.statements.includes("REVOKE ALL ON FUNCTION app_rls.printing_prior_job_recovery_required(text,text,jsonb) FROM PUBLIC;"));
  assert.ok(!forward.statements.some(sql => /^GRANT EXECUTE/.test(sql)));
  assert.equal(forward.statements.filter(sql => /^ALTER POLICY/.test(sql)).length, 2);
  assert.ok(rollback.statements.includes("DROP FUNCTION app_rls.printing_prior_job_recovery_required(text, text, jsonb);"));
});

test("successor transaction checks exact ledger, writer drain and predecessor before DDL", async () => {
  const writes = [];
  const tx = {
    $executeRawUnsafe: async (sql) => writes.push(sql),
    $queryRawUnsafe: async (sql) => {
      if (sql.includes("server_version_num")) return [{ version: "180004", tls: true }];
      if (sql.includes("pg_stat_activity")) return [{ count: 0 }];
      if (sql.includes("_prisma_migrations")) {
        assert.equal(writes.at(-1), "SET LOCAL ROLE mscqr_prd_rls_phase2_migration");
        return pkg.prismaMigrations.map(row => ({ ...row, complete: true }));
      }
      return [];
    },
  };
  await assert.rejects(executeSuccessorTransaction(tx, pkg, { collect: async () =>
    ({ routines: [], tables: [], policies: [], schemas: [], roles: [] }) }), /Unexpected production predecessor/);
  assert.equal(writes.pop(), "RESET ROLE");
  assert.ok(writes.every(sql => sql.startsWith("SET")));
});

test("PR927 seals the reviewed forward chain, inventory and safe-stop boundary", () => {
  const packageId = "pr927-reliability";
  const forward = readSuccessorPackage("forward", undefined, packageId);
  const predecessor = readSuccessorPackage("forward", undefined, "connector-stopped-upgrade-pr912");
  assert.deepEqual(forward.manifest.before, predecessor.manifest.after);
  assert.throws(() => readSuccessorPackage("rollback", undefined, packageId), /maintenance safe-stop/);
  const reviewedRoot = new URL("../../", import.meta.url);
  let start = 0;
  for (const stage of forward.manifest.stages) {
    const reviewed = fs.readFileSync(new URL(stage.reviewedSource, reviewedRoot), "utf8");
    assert.equal(sha(reviewed), stage.reviewedSha256, stage.id);
    const compiled = forward.statements.slice(start, stage.through).join("\n");
    if (stage.id === "workflow-evidence-successor") assert.equal(compiled, "");
    else assert.ok(compiled.includes(reviewed.trimEnd()), stage.id);
    start = stage.through;
  }
  const approved = { ...statement, packageId, forwardManifestSha256: forward.forwardManifestSha256,
    rollbackManifestSha256: forward.rollbackManifestSha256 };
  assert.equal(authenticateSuccessorApproval({ ...envelope, statement: approved }, forward, source, verification), approved);
  assert.throws(() => authenticateSuccessorApproval({ ...envelope, statement: approved }, forward, source, { now }),
    /Invalid successor release authorization/);
  assert.throws(() => authenticateSuccessorApproval({ ...envelope, statement: { ...approved, direction: "rollback" } },
    forward, source, verification));
});
