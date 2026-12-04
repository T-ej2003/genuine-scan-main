import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { TABLE_INVENTORY_BASELINE } from "../rls/lib/table-inventory-baseline.mjs";
import { fileURLToPath } from "node:url";

import {
  assertSafeAdminUrl,
  certificationEvidencePath,
  FullRlsCertificationSafetyError,
  writeCertificationEvidence,
} from "../rls/certify-full-database.mjs";
import { calculateCleanRoomSourceContract } from "../rls/lib/clean-room-source-contract.mjs";
import { validateGeneratedPackage } from "../rls/verify-full-rls-package.mjs";
import "./production-rls-successor.test.mjs";

const root = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(root, "documents/security/rls-program", name), "utf8"));
const packageInputs = () => ({
  manifest: readJson("generated/full-rls-implementation-manifest.json"),
  policies: readJson("generated/policy-inventory-report.json"),
  privileges: readJson("generated/column-privilege-report.json"),
  commandSemantics: readJson("command-semantics.json"),
});
const clone = (value) => structuredClone(value);

test("generated package is bound to the current source contract", () => {
  const checksums = readJson("generated/checksums.json");
  const source = calculateCleanRoomSourceContract(root);
  assert.equal(checksums.sourceContractSha256, source.sourceContractSha256);
  assert.deepEqual(checksums.sourceContractInputs, source.inputs);
  assert.equal(checksums.migrationSetDigest, source.migrationSetDigest);
});

test("operational read policies validate the session once per SQL statement", () => {
  const policies = packageInputs().policies.rows.filter((row) =>
    row.scopePredicate?.includes("app_rls.operational_read_session_valid()")
  );
  assert(policies.length > 0);
  for (const policy of policies) {
    assert(!policy.scopePredicate.replaceAll("(SELECT app_rls.operational_read_session_valid())", "")
      .includes("app_rls.operational_read_session_valid()"), policy.policyName);
    assert(policy.scopePredicate.includes("clock_timestamp()<(SELECT app_rls.operational_read_session_deadline())"), policy.policyName);
  }
});

test("QRCode operational policy caches only request-stable context", () => {
  const policy = packageInputs().policies.rows.find((row) => row.policyName === "full_rls_internal_authowner_qrcode_select");
  assert(policy);
  for (const helper of ["attributed_request", "current_purpose", "current_role", "current_assurance", "current_licensee_id"]) {
    const call = `app_rls.${helper}()`;
    assert(policy.scopePredicate.includes(`(SELECT ${call})`), helper);
    assert(!policy.scopePredicate.replaceAll(`(SELECT ${call})`, "").includes(call), helper);
  }
  assert(policy.scopePredicate.includes("(SELECT app_rls.operational_read_session_valid())"));
  assert(policy.scopePredicate.includes("clock_timestamp()<(SELECT app_rls.operational_read_session_deadline())"));
  assert(!policy.scopePredicate.includes("(SELECT clock_timestamp())"));
});

test("B03 policies validate the session once per SQL statement", () => {
  const policies = packageInputs().policies.rows.filter((row) =>
    row.scopePredicate?.includes("app_rls.b03_authenticated_context_valid()")
  );
  assert(policies.length > 0);
  for (const policy of policies) {
    assert(!policy.scopePredicate.replaceAll("(SELECT app_rls.b03_authenticated_context_valid())", "")
      .includes("app_rls.b03_authenticated_context_valid()"), policy.policyName);
    assert(policy.scopePredicate.includes("clock_timestamp()<(SELECT app_rls.operational_read_session_deadline())"), policy.policyName);
  }
});

test("focused certification writes a family artifact without replacing full evidence", () => {
  assert.match(certificationEvidencePath({}), /disposable-certification-result\.json$/);
  assert.match(
    certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_FAMILY: "printing-lifecycle" }),
    /disposable-certification-result\.printing-lifecycle\.json$/
  );
  assert.throws(
    () => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_FAMILY: "../full" }),
    /family identifier is invalid/
  );
});

test("release certification evidence can be kept outside the protected checkout", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-full-rls-evidence-"));
  const external = path.join(directory, "disposable-certification-result.json");
  const defaultPath = path.join(root, "documents/security/rls-program/generated/disposable-certification-result.json");
  assert.equal(certificationEvidencePath({}), defaultPath);
  assert.equal(certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: external }), path.resolve(external));
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: "relative.json" }), /absolute path/);
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: path.join(root, "result.json") }), /outside the repository/);
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: path.join(root, "..", path.basename(root), "result.json") }), /outside the repository/);
  const parentLink = path.join(directory, "repository-link");
  fs.symlinkSync(root, parentLink);
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: path.join(parentLink, "result.json") }), /outside the repository/);
  const symlink = path.join(directory, "symlink.json");
  fs.symlinkSync(defaultPath, symlink);
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: symlink }), /symlink/);
  assert.throws(() => certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: directory }), /regular non-symlink/);
  const previous = process.cwd();
  try {
    process.chdir(path.join(root, "scripts"));
    assert.equal(certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: external }), path.resolve(external));
  } finally { process.chdir(previous); }
  const before = fs.readFileSync(defaultPath);
  writeCertificationEvidence(certificationEvidencePath({ MSCQR_FULL_RLS_CERTIFICATION_EVIDENCE_PATH: external }), { status: "passed" });
  assert.deepEqual(fs.readFileSync(defaultPath), before);
  assert.deepEqual(JSON.parse(fs.readFileSync(external)), { status: "passed" });
  assert.equal(fs.statSync(external).mode & 0o777, 0o600);
});
const sha256 = (value) => crypto.createHash("sha256").update(value).digest("hex");
const requireAuthOwnerOrganizationSelect = (policies) => {
  const expectedOwner = "authOwner";
  const policy = policies.rows.find(
    (entry) => entry.policyName === "full_rls_internal_authowner_organization_select"
  );
  if (!policy) {
    throw new Error("Organization SELECT policy missing: expected=full_rls_internal_authowner_organization_select");
  }
  assert.equal(policy.table, "Organization");
  assert.equal(policy.command, "SELECT");
  if (policy.roleKey !== expectedOwner) {
    throw new Error(`Organization SELECT policy owner mismatch: expected=${expectedOwner}, actual=${policy.roleKey}`);
  }
  assert.equal(policy.internalHelperOnly, true);
  assert.match(policy.scopePredicate, /current_user='mscqr_rls_cert_auth_owner'/);
  assert.match(policy.scopePredicate, /app_rls\.current_purpose\(\)='dashboard-snapshot-read'/);
  assert.match(policy.scopePredicate, /l\."orgId"="Organization"\."id"/);
  return policy;
};

test("full RLS generator covers all tables with fail-closed dispositions", () => {
  const generated = readJson("generated/full-rls-implementation-manifest.json");
  assert.equal(generated.tables.length, TABLE_INVENTORY_BASELINE.tables);
  assert.equal(generated.tables.filter((table) => table.rls === "ENABLE AND FORCE").length, TABLE_INVENTORY_BASELINE.forceRlsTargets);
  assert.equal(generated.tables.filter((table) => table.rls.startsWith("not-applicable")).length, 2);
  assert.equal(new Set(generated.tables.map((table) => table.table)).size, TABLE_INVENTORY_BASELINE.tables);
  assert.ok(generated.tables.every((table) => table.policyFamily && table.disposition && table.postgresqlCertification === "pending"));
  assert.ok(generated.tables.filter((table) => table.disposition === "fail-closed-no-runtime-grant").length > 0);
});

test("generated direct policies preserve exact actor, assurance, purpose and column semantics", () => {
  const inputs = packageInputs();
  const result = validateGeneratedPackage(inputs);
  assert.equal(result.policies, inputs.manifest.counts.generatedPolicies);
  assert.equal(result.directPolicySlices, inputs.manifest.counts.directPolicySlices);
  assert.equal(result.columnPrivilegeCells, inputs.manifest.counts.columnPrivilegeCells);
  assert.ok(inputs.policies.rows.filter((policy) => !policy.internalHelperOnly && policy.actors.includes("platform-admin")).every((policy) => policy.assurance === "mfa-verified"));
  const riskProfiles = inputs.commandSemantics.sqlCertificationProfiles.filter(
    (profile) => profile.workflowId === "workflow-internal-backend-src-services-analytics-service-ts-get-risk-analytics"
  );
  assert.equal(riskProfiles.length, 2);
  assert.ok(riskProfiles.every((profile) =>
    profile.status === "named-function-candidate" &&
    profile.functionSignature === "app_rls.risk_analytics_snapshot(text,text,text,text,text,integer,integer,timestamp without time zone)"
  ));
  requireAuthOwnerOrganizationSelect(inputs.policies);
  assert.equal(
    inputs.policies.rows.some((policy) => policy.policyName === "full_rls_internal_organization_select"),
    false,
    "deprecated unqualified owner policy must not be required"
  );
  const internalPolicies = inputs.policies.rows.filter((policy) => policy.internalHelperOnly);
  assert.equal(new Set(internalPolicies.map((policy) => policy.policyName)).size, internalPolicies.length,
    "owner policy names must remain unique");
  assert.ok(internalPolicies.filter((policy) => policy.policyName.startsWith("full_rls_internal_")).every((policy) =>
    policy.policyName.startsWith(`full_rls_internal_${String(policy.roleKey || "owner").toLowerCase()}_`)
  ), "internal policy names must remain qualified by their exact owner key");
  assert.equal(new Set(internalPolicies.map((policy) => `${policy.table}:${policy.command}:${policy.scopePredicate}`)).size, internalPolicies.length,
    "owner policies must retain distinct operation-specific scopes");
  const auditInserts = inputs.policies.rows.filter((policy) => policy.table === "AuditLog" && policy.command === "INSERT" && !policy.internalHelperOnly);
  assert.ok(auditInserts.every((policy) => policy.scopePredicate.includes('"userId" = app_rls.current_user_id()') || policy.scopePredicate.includes('"userId"=app_rls.current_user_id()')));
  assert.ok(auditInserts.filter((policy) => policy.actors.includes("platform-admin")).every((policy) => policy.scopePredicate.includes('scope_licensee."orgId"="AuditLog"."orgId"')));
  const orgAudit = inputs.commandSemantics.sqlCertificationProfiles.find((profile) => profile.id === "sql-profile-audit-log-org-admin");
  assert.deepEqual(orgAudit.roleValues, ["ORG_ADMIN"]);
  assert.equal(orgAudit.minimumAssurance, "mfa-verified");
  assert.ok(inputs.policies.rows.some((policy) => policy.profileId === orgAudit.id && policy.assurance === "mfa-verified"));
  const auditSql = fs.readFileSync(path.join(root, "scripts/rls/sql/generated/30-policies.sql"), "utf8");
  const auditPolicy = (profileId) => {
    const name = inputs.policies.rows.find((policy) => policy.table === "AuditLog" && policy.profileId === profileId)?.policyName;
    return auditSql.split("\n").find((line) => line.startsWith(`CREATE POLICY "${name}" ON public."AuditLog"`));
  };
  assert.match(auditPolicy("sql-profile-audit-log-org-admin") || "", /current_role\(\) IN \('ORG_ADMIN'\).*current_assurance\(\) IN \('mfa-verified'/);
  assert.doesNotMatch(auditPolicy("sql-profile-audit-log-org-admin") || "", /password-verified/);
  assert.match(auditPolicy("sql-profile-audit-log-licensee-admin") || "", /current_role\(\) IN \('LICENSEE_ADMIN'\).*current_assurance\(\) IN \('password-verified'/);
});

test("owner-qualified Organization verification rejects missing or wrongly owned policies", () => {
  const missing = clone(packageInputs()).policies;
  missing.rows = missing.rows.filter(
    (entry) => entry.policyName !== "full_rls_internal_authowner_organization_select"
  );
  assert.throws(
    () => requireAuthOwnerOrganizationSelect(missing),
    (error) => error instanceof Error &&
      error.message === "Organization SELECT policy missing: expected=full_rls_internal_authowner_organization_select"
  );

  const wrongOwner = clone(packageInputs()).policies;
  wrongOwner.rows.find(
    (entry) => entry.policyName === "full_rls_internal_authowner_organization_select"
  ).roleKey = "owner";
  assert.throws(
    () => requireAuthOwnerOrganizationSelect(wrongOwner),
    (error) => error instanceof Error &&
      error.message === "Organization SELECT policy owner mismatch: expected=authOwner, actual=owner"
  );
});

test("risk analytics uses an exact function while direct User privilege stays audit-display-only", () => {
  const { policies, privileges } = packageInputs();
  const userSelect = privileges.rows.find((grant) => grant.table === "User" && grant.command === "SELECT");
  assert.deepEqual(userSelect.columns, ["id", "name"]);
  assert.deepEqual(userSelect.sourceCommandRuleIds, ["command-user-select-97535583a8fe"]);
  for (const prohibited of ["email", "pendingEmail", "passwordHash", "metadata", "failedLoginAttempts", "lockedUntil", "emailVerifiedAt"]) {
    assert(!userSelect.columns.includes(prohibited), `generated grant exposes User.${prohibited}`);
  }
  const riskPolicy = policies.rows.find((policy) =>
    policy.table === "User" && policy.policyName === "full_rls_internal_owner_user_select"
  );
  assert.match(riskPolicy.scopePredicate, /"id"=app_rls\.current_user_id\(\)/);
  assert.match(riskPolicy.scopePredicate, /current_purpose\(\)='tenant-risk-analytics'/);
  const auditPolicies = policies.rows.filter((policy) => policy.table === "User" && policy.workflowId === "workflow-http-backend-src-controllers-audit-controller-ts-get-logs");
  assert.equal(auditPolicies.length, 3);
  assert.ok(auditPolicies.every((policy) => policy.scopePredicate.includes('"id" = app_rls.current_user_id()')));
});

test("package validation rejects broader actors, weaker assurance and omitted purpose", () => {
  for (const mutate of [
    (candidate) => candidate.policies.rows.find((policy) => !policy.internalHelperOnly).actors.push("platform-admin"),
    (candidate) => { candidate.policies.rows.find((policy) => !policy.internalHelperOnly && policy.assurance === "mfa-verified").assurance = "password-verified"; },
    (candidate) => { candidate.policies.rows.find((policy) => !policy.internalHelperOnly).purpose = []; },
  ]) {
    const candidate = clone(packageInputs());
    mutate(candidate);
    assert.throws(() => validateGeneratedPackage(candidate), /actor|assurance|purpose|platform|incomplete direct slice|source profile/i);
  }
});

test("package validation rejects missing source rules and broadened column grants", () => {
  const noSource = clone(packageInputs());
  noSource.policies.rows.find((policy) => !policy.internalHelperOnly).sourceCommandRuleIds = [];
  assert.throws(() => validateGeneratedPackage(noSource), /source rule/i);

  const broadGrant = clone(packageInputs());
  broadGrant.privileges.rows.find((grant) => grant.table === "User").columns.push("passwordHash");
  broadGrant.privileges.cells += 1;
  assert.throws(() => validateGeneratedPackage(broadGrant), /column (?:grant|privilege)/i);

  const legacyUserScope = clone(packageInputs());
  legacyUserScope.policies.rows.find((policy) =>
    policy.table === "User" && policy.policyName === "full_rls_internal_owner_user_select"
  ).scopePredicate = '("licenseeId" = app_rls.current_licensee_id() AND "orgId" = app_rls.current_organization_id())';
  assert.throws(() => validateGeneratedPackage(legacyUserScope), /actor hydration|manufacturer projection/i);
});

test("package validation rejects an actor outside the exact certification profile", () => {
  const candidate = clone(packageInputs());
  const policy = candidate.policies.rows.find((entry) => !entry.internalHelperOnly);
  policy.actors = ["worker"];
  assert.throws(() => validateGeneratedPackage(candidate), /compatible direct certification profile|source profile/i);
});

test("package validation rejects dashboard named-function profile drift", () => {
  for (const mutate of [
    (candidate) => { candidate.commandSemantics.sqlCertificationProfiles.find((profile) => profile.id === "sql-profile-dashboard-snapshot-scope-manufacturer").minimumAssurance = "mfa-verified"; },
    (candidate) => { candidate.commandSemantics.sqlCertificationProfiles.find((profile) => profile.id === "sql-profile-dashboard-snapshot-data-platform-admin").routes.pop(); },
  ]) {
    const candidate = clone(packageInputs());
    mutate(candidate);
    assert.throws(() => validateGeneratedPackage(candidate), /assurance|route/i);
  }
});

test("ORG_ADMIN audit access keeps its prior MFA bound", () => {
  for (const mutate of [
    (profile) => { profile.minimumAssurance = "password-verified"; },
    (profile) => { profile.roleValues.push("LICENSEE_ADMIN"); },
  ]) {
    const candidate = clone(packageInputs());
    mutate(candidate.commandSemantics.sqlCertificationProfiles.find((profile) => profile.id === "sql-profile-audit-log-org-admin"));
    assert.throws(() => validateGeneratedPackage(candidate), /assurance|source profile/i);
  }
});

test("generated role lifecycle is clean-room-only and leaves no legacy restoration path", () => {
  const sqlRoot = path.join(root, "scripts/rls/sql/generated");
  const preflight = fs.readFileSync(path.join(sqlRoot, "00-preflight.sql"), "utf8");
  const roles = fs.readFileSync(path.join(sqlRoot, "10-roles.sql"), "utf8");
  const ownership = fs.readFileSync(path.join(sqlRoot, "11-ownership-grants.sql"), "utf8");
  const migration = fs.readFileSync(path.join(sqlRoot, "15-migration-preflight.sql"), "utf8");
  const runtimeGrants = fs.readFileSync(path.join(sqlRoot, "21-runtime-grants.sql"), "utf8");
  const cleanup = fs.readFileSync(path.join(sqlRoot, "90-clean-room-role-cleanup.sql"), "utf8");
  const lifecycle = readJson("generated/role-lifecycle-report.json");
  assert.match(preflight, /pre-existing managed role/);
  assert.match(preflight, /pre-existing application objects/);
  assert.match(preflight, /pre-existing default ACLs/);
  assert.match(preflight, /pre-existing database grants/);
  assert.doesNotMatch(preflight, /CREATE\s+(?:ROLE|SCHEMA|TABLE)/i);
  assert.equal((roles.match(/CREATE ROLE/g) || []).length, 9);
  assert.match(roles, /clean-room preflight refuses a pre-existing managed role/);
  assert.ok(roles.indexOf("clean-room preflight refuses") < roles.indexOf("CREATE ROLE"));
  assert.match(roles, /CREATE SCHEMA mscqr_rls_install/);
  assert.match(migration, /zero-migration clean/);
  assert.doesNotMatch(migration, /SET\s+(?:LOCAL\s+)?ROLE/i);
  assert.match(ownership, /post-migration table inventory/);
  assert.match(ownership, /ALTER TABLE public/);
  assert.match(runtimeGrants, /exact clean-room package marker/);
  assert.match(cleanup, /green database must be dropped before package-role cleanup/);
  assert.match(cleanup, /role cleanup refuses an unmarked or drifted role/);
  assert.match(cleanup, /DROP ROLE %I/);
  for (const name of [
    "00-preflight.sql", "10-roles.sql", "15-migration-preflight.sql", "11-ownership-grants.sql", "20-context-helpers.sql", "21-runtime-grants.sql", "30-policies.sql",
    "40-post-apply-verification.sql", "50-certification-fixtures.sql", "90-clean-room-role-cleanup.sql",
  ]) {
    const phase = fs.readFileSync(path.join(sqlRoot, name), "utf8");
    assert.match(phase, /^\\set ON_ERROR_STOP on\nBEGIN;\n/);
    assert.match(phase, /\nCOMMIT;\n$/);
    assert.equal((phase.match(/^BEGIN;$/gm) || []).length, 1, `${name} must have one phase transaction`);
    assert.equal((phase.match(/^COMMIT;$/gm) || []).length, 1, `${name} must have one phase commit`);
  }
  assert.equal(lifecycle.schemaVersion, 5);
  assert.equal(lifecycle.deploymentModel, "clean-room-blue-green");
  assert.equal(lifecycle.legacyRoleRestoration, false);
  assert.equal(lifecycle.legacyAclRestoration, false);
  assert.equal(lifecycle.legacyDefaultAclRestoration, false);
  assert.equal(lifecycle.legacyOwnershipRestoration, false);
  assert.equal(lifecycle.dropOwnedAllowed, false);
  assert.doesNotMatch(`${preflight}\n${roles}\n${ownership}\n${runtimeGrants}\n${cleanup}`, /DROP OWNED|existed_before|schema_privileges_before|default_privileges_before/i);
});

test("generated package assigns every artifact to one exact executor phase", () => {
  const sqlRoot = path.join(root, "scripts/rls/sql/generated");
  const report = readJson("generated/package-execution-report.json");
  const checksums = readJson("generated/checksums.json").files;
  const expectedPhases = ["admin-bootstrap", "migration", "admin-ownership", "runtime-policy", "verification", "clean-room-destroy"];
  assert.equal(report.schemaVersion, 2);
  assert.equal(report.deploymentModel, "clean-room-blue-green");
  assert.equal(report.blueDatabaseMutationAllowed, false);
  assert.deepEqual(report.phases.map(({ id, order }) => ({ id, order })), expectedPhases.map((id, index) => ({ id, order: index + 1 })));

  const phaseById = new Map(report.phases.map((phase) => [phase.id, phase]));
  const adminRole = {
    certification: "certification-administrator",
    development: "mscqr_dev_admin",
    staging: "mscqr_staging_admin",
    production: "mscqr_prod_admin",
  }[report.targetEnvironment];
  const manifest = readJson("generated/full-rls-implementation-manifest.json");
  const migrationRole = manifest.roles.migration;
  assert.ok(adminRole && migrationRole, `unsupported package environment ${report.targetEnvironment}`);
  for (const id of ["admin-bootstrap", "admin-ownership", "runtime-policy", "verification", "clean-room-destroy"]) assert.equal(phaseById.get(id).executorRole, adminRole);
  assert.equal(phaseById.get("admin-bootstrap").executorClass, phaseById.get("runtime-policy").executorClass);
  assert.equal(phaseById.get("admin-bootstrap").executorClass, phaseById.get("admin-ownership").executorClass);
  assert.notEqual(phaseById.get("migration").executorClass, phaseById.get("admin-bootstrap").executorClass);
  assert.equal(phaseById.get("migration").executorRole, migrationRole);
  assert.deepEqual(report.phases.map((phase) => phase.mutating), [true, true, true, true, false, true]);
  assert.ok(report.phases.every((phase) => phase.executorClass && Array.isArray(phase.requiredCapabilities) && phase.requiredCapabilities.length > 0));
  assert.match(phaseById.get("clean-room-destroy").failureDisposition, /role-cleanup/);
  assert.ok(phaseById.get("clean-room-destroy").externalPrerequisites.includes("green-database-dropped-from-maintenance-database"));

  const phaseFiles = report.phases.flatMap((phase) => {
    assert.equal(phase.entrypoint, phase.files[0], `${phase.id} must name one executable entrypoint before its checksum-only dependencies`);
    const entrypoint = fs.readFileSync(path.join(sqlRoot, phase.entrypoint), "utf8");
    const entrypointLines = entrypoint.split(/\r?\n/);
    for (const dependency of phase.files.slice(1)) assert.equal(entrypointLines.filter((line) => line === `\\ir ${dependency}`).length, 1, `${phase.id} entrypoint must include ${dependency} once`);
    assert.deepEqual(Object.keys(phase.fileChecksums).sort(), [...phase.files].sort(), `${phase.id} checksum coverage drifted`);
    for (const name of phase.files) {
      const contents = fs.readFileSync(path.join(sqlRoot, name));
      assert.equal(phase.fileChecksums[name], sha256(contents), `${phase.id}/${name} phase checksum drifted`);
      assert.equal(checksums[name], phase.fileChecksums[name], `${phase.id}/${name} global checksum drifted`);
    }
    return phase.files;
  });
  const allSql = fs.readdirSync(sqlRoot).filter((name) => name.endsWith(".sql")).sort();
  const classified = [...phaseFiles, ...report.certificationOnlyFiles].sort();
  assert.equal(new Set(classified).size, classified.length, "a generated SQL file is assigned more than once");
  assert.deepEqual(classified, allSql, "every generated SQL file must have one executor or be certification-only");
  assert.equal(checksums["package-execution-report.json"], sha256(fs.readFileSync(path.join(root, "documents/security/rls-program/generated/package-execution-report.json"))));

  const migrationRoot = path.join(root, "backend/prisma/migrations");
  const migrationEntries = fs.readdirSync(migrationRoot)
    .filter((directory) => fs.existsSync(path.join(migrationRoot, directory, "migration.sql")))
    .sort()
    .map((name) => ({ name, sha256: sha256(fs.readFileSync(path.join(migrationRoot, name, "migration.sql"))) }));
  assert.deepEqual(report.prismaMigrations, migrationEntries);

  const migrationSql = [...phaseById.get("migration").files.map((name) => fs.readFileSync(path.join(sqlRoot, name), "utf8")), ...migrationEntries.map(({ name }) => fs.readFileSync(path.join(migrationRoot, name, "migration.sql"), "utf8"))].join("\n");
  for (const forbidden of [
    /\b(?:CREATE|ALTER|DROP)\s+ROLE\b/i,
    /\bGRANT\s+(?![^;]*\bON\b)[^;]+\bTO\b/i,
    /\bSET\s+(?:LOCAL\s+)?ROLE\b/i,
    /\bALTER\s+(?:TABLE|SCHEMA|SEQUENCE|FUNCTION|PROCEDURE|TYPE|VIEW|MATERIALIZED\s+VIEW)\b[^;]*\bOWNER\s+TO\b/is,
    /\b(?:REASSIGN|DROP)\s+OWNED\b/i,
    /\b(?:CREATE|ALTER|DROP)\s+POLICY\b/i,
    /\bALTER\s+TABLE\b[^;]*\b(?:ENABLE|DISABLE|FORCE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/is,
  ]) assert.doesNotMatch(migrationSql, forbidden, `migration package contains administrative SQL: ${forbidden}`);

  const dockerfile = fs.readFileSync(path.join(root, "backend/Dockerfile"), "utf8");
  const stages = dockerfile.split(/(?=^[ \t]*FROM[ \t])/im).filter((stage) => /^[ \t]*FROM[ \t]/i.test(stage));
  const stageNames = stages.map((stage) => stage.split("\n", 1)[0].match(/\sAS\s+(\S+)\s*$/i)?.[1]);
  const executorIndex = stageNames.indexOf("production-rls-executor");
  assert.ok(stageNames.includes("runtime") && executorIndex >= 0, "both named build targets must exist");
  for (const asset of ["scripts/rls/sql/generated", "documents/security/rls-program/generated"]) {
    assert.ok(stages[executorIndex].split("\n").some((line) =>
      /^\s*COPY\s/i.test(line) && line.trim().split(/\s+/).includes(asset)), `executor must copy ${asset}`);
    for (const [index, stage] of stages.entries()) {
      if (index !== executorIndex) assert.ok(!stage.includes(asset), `${stageNames[index]} must not include ${asset}`);
    }
  }
  const executorReference = new RegExp(
    `(?:^[ \t]*FROM\\s+(?:--platform=\\S+\\s+)?|--from=|[,=]from=)(?:production-rls-executor|${executorIndex})(?=[\\s,]|$)`, "im");
  for (const [index, stage] of stages.entries()) {
    if (index !== executorIndex) assert.doesNotMatch(stage, executorReference, "application stages must not import executor layers");
  }
  const publisher = fs.readFileSync(path.join(root, "scripts/aws/publish-ecs-images.sh"), "utf8");
  assert.match(publisher, /backend\|worker\) printf 'runtime'/);
  assert.match(publisher, /rls-executor\) printf 'production-rls-executor'/);
});

test("installer, verifier, and cleanup share fail-closed platform membership contracts", () => {
  const roles = fs.readFileSync(path.join(root, "scripts/rls/sql/generated/10-roles.sql"), "utf8");
  const installerParents = [...roles.matchAll(/^GRANT "([^"]+)" TO "certification-administrator" WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;$/gm)]
    .map((match) => match[1]).sort();
  assert.equal(installerParents.length, 9);
  const verifierFiles = [
    "15-migration-preflight.sql",
    "11-ownership-grants.sql",
    "20-context-helpers.sql",
    "21-runtime-grants.sql",
    "30-policies.sql",
    "40-post-apply-verification.sql",
    "90-clean-room-role-cleanup.sql",
  ];
  for (const name of verifierFiles) {
    const sql = fs.readFileSync(path.join(root, "scripts/rls/sql/generated", name), "utf8");
    const administrator = name === "90-clean-room-role-cleanup.sql" ? "current_user" : "'certification-administrator'";
    const verifierParents = [...sql.match(/parent\.rolname IN \(([^)]+)\)/)[1].matchAll(/'([^']+)'/g)]
      .map((match) => match[1]).sort();
    assert.deepEqual(verifierParents, installerParents);
    assert.match(sql, /pg_auth_members[\s\S]*?\)<>18/);
    assert.match(sql, /grantor\.oid=10 AND grantor\.rolsuper AND m\.admin_option AND NOT m\.inherit_option AND NOT m\.set_option\)<>1/);
    assert.match(sql, new RegExp(`grantor\\.rolname=${administrator} AND NOT m\\.admin_option AND NOT m\\.inherit_option AND m\\.set_option\\)<>1`));
    assert.match(sql, /managed role membership platform identity is ambiguous/);
  }

  const generator = fs.readFileSync(path.join(root, "scripts/rls/generate-clean-room-rls-sql.mjs"), "utf8");
  assert.equal(generator.match(/exactManagedMembershipStateSqlFor\(/g)?.length, 2);
  assert.match(generator, /targetEnvironment === "production"[\s\S]*rolname='rdsadmin' AND rolsuper[\s\S]*rolname='rds_superuser'[\s\S]*pg_has_role\(\$\{lit\(administrativeExecutorRole\)\},r\.oid,'MEMBER'\)/);
  assert.doesNotMatch(generator, /pg_has_role\(current_user,r\.oid,'MEMBER'\)/);
  assert.match(generator, /roleSpecs\.length\}[\s\S]*grantor\.rolname<>'rdsadmin' OR m\.admin_option OR m\.inherit_option OR NOT m\.set_option/);
  assert.match(generator, /grantor\.rolname='rdsadmin' AND NOT m\.admin_option AND NOT m\.inherit_option AND m\.set_option\)<>1/);
  assert.match(generator, /roleSpecs\.length \* 2\}/);
  assert.match(generator, /exactManagedMembershipStateSqlFor\("current_user", "role cleanup refuses unexpected managed-role membership"\)/);

  const init = fs.readFileSync(path.join(root, "scripts/p2-postgres18-init.sql"), "utf8");
  assert.match(init, /LOGIN\s+NOSUPERUSER\s+CREATEDB\s+CREATEROLE/);
  assert.doesNotMatch(init, /\bSUPERUSER\b/);
});

test("reduced surface has no prematurely enabled protected workflow", () => {
  const allowlist = readJson("essential-workflow-allowlist.json");
  const shutdown = readJson("unsupported-workflow-shutdown.json");
  assert.equal(allowlist.launchBlocked, true);
  assert.equal(allowlist.certification.enabledWorkflowCount, 0);
  assert.equal(allowlist.certification.essentialWorkflowCount, allowlist.workflows.length);
  assert.deepEqual(allowlist.protectedRouteGate.enabledRoutes, []);
  assert.deepEqual(shutdown.enabledProtectedRoutes, []);
  assert.equal(shutdown.overrides.production, "startup failure");
});

test("disposable certification URL guard rejects remote and production targets", () => {
  assert.throws(() => assertSafeAdminUrl("postgresql://user@example.com/mscqr_full_rls_test"), FullRlsCertificationSafetyError);
  assert.throws(() => assertSafeAdminUrl("postgresql://user@127.0.0.1/production"), FullRlsCertificationSafetyError);
  assert.throws(() => assertSafeAdminUrl("postgresql://user@127.0.0.1/postgres"), FullRlsCertificationSafetyError);
  assert.doesNotThrow(() => assertSafeAdminUrl("postgresql://mscqr_rls_cert_admin@127.0.0.1:55434/mscqr_full_rls_admin"));
});
