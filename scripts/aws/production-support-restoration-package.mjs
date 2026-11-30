import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const predecessorSource = "76e2f2b6b956cd40d837ba873e6ef46d491bdc2e";
const production = { prefix: "mscqr_prd_rls_phase2_", administrator: "mscqr_prod_admin", database: "mscqr_production_rls_green_phase2" };
const certification = { prefix: "mscqr_rls_cert_", administrator: "certification-administrator" };
const reviewSignature = "app_rls.b03_request_access_review(text,integer,integer,text,text,boolean,text,boolean,text)";
const policyTargets = [
  ["RequestAccess", "support_request_review_requestaccess_select"],
  ["RequestAccess", "support_request_review_requestaccess_update"],
  ["User", "support_request_review_user_select"],
  ["AuditLog", "support_request_review_auditlog_insert"],
];

const readSql = (ref, file) => execFileSync("git", ["show", `${ref}:scripts/rls/sql/generated/${file}`], {
  encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
});
const routine = (source, name, delimiter, expectedCount) => {
  const marker = `CREATE OR REPLACE FUNCTION ${name}(`;
  assert.equal(source.split(marker).length - 1, expectedCount, `Unexpected definitions for ${name}`);
  const start = source.lastIndexOf(marker);
  const end = source.indexOf(`\n${delimiter};`, start);
  assert.ok(end > start, `Unterminated definition for ${name}`);
  return source.slice(start, end + delimiter.length + 2);
};
const policySql = (source) => policyTargets.flatMap(([table, name]) => {
  const lines = source.split("\n").filter((line) =>
    line.startsWith(`CREATE POLICY "${name}" ON public."${table}" `) ||
    line.startsWith(`COMMENT ON POLICY "${name}" ON public."${table}" IS `));
  assert.equal(lines.length, 2, `Expected policy definition and comment for ${name}`);
  return lines;
});
const requestAccessColumnGrants = (sql) => {
  const result = new Map([["SELECT", new Set()], ["UPDATE", new Set()]]);
  for (const [, privilege, columns] of sql.matchAll(/^GRANT (SELECT|UPDATE) \(([^\n]+)\) ON TABLE public\."RequestAccess" TO "mscqr_rls_cert_auth_owner";$/gm)) {
    for (const column of columns.split(", ")) result.get(privilege).add(column);
  }
  return result;
};

export const supportCatalogueFingerprintSql = `
SELECT encode(sha256(convert_to(jsonb_build_object(
  'routines', (SELECT jsonb_agg(jsonb_build_object('name',p.proname,'definition',pg_get_functiondef(p.oid),
    'owner',p.proowner::regrole::text,'acl',p.proacl::text) ORDER BY p.proname)
    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE (n.nspname,p.proname) IN (('app_rls','b03_request_access_review'),('app_public','submit_public_support'))),
  'policies', (SELECT jsonb_agg(to_jsonb(p) ORDER BY tablename,policyname) FROM pg_policies p
    WHERE schemaname='public' AND (tablename='RequestAccess' OR starts_with(policyname,'support_request_review_'))),
  'columns', (SELECT jsonb_agg(jsonb_build_object('column',a.attname,'grantor',g.grantor::regrole::text,
    'grantee',CASE WHEN g.grantee=0 THEN 'PUBLIC' ELSE g.grantee::regrole::text END,'privilege',g.privilege_type,
    'grantable',g.is_grantable) ORDER BY a.attname,g.grantor::regrole::text,g.grantee::regrole::text,g.privilege_type)
    FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    CROSS JOIN LATERAL aclexplode(a.attacl) g
    WHERE n.nspname='public' AND c.relname='RequestAccess' AND a.attnum>0 AND NOT a.attisdropped),
  'tables', (SELECT jsonb_agg(jsonb_build_object('name',c.relname,'rls',c.relrowsecurity,'force',c.relforcerowsecurity,
    'owner',c.relowner::regrole::text,'acl',c.relacl::text) ORDER BY c.relname)
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname IN ('RequestAccess','User','AuditLog')),
  'schemas', (SELECT jsonb_agg(jsonb_build_object('name',nspname,'owner',nspowner::regrole::text,
    'acl',nspacl::text) ORDER BY nspname) FROM pg_namespace WHERE nspname IN ('app_rls','app_public'))
)::text,'UTF8')),'hex') AS fingerprint`.trim();

export const readSupportCatalogueSql = `BEGIN READ ONLY;\nSET LOCAL search_path = pg_catalog;\n${supportCatalogueFingerprintSql};\nCOMMIT;\n`;

export function buildSupportRestorationSql({ sourceSha, predecessorFingerprint, successorFingerprint, direction, certify = false }) {
  assert.match(sourceSha, /^[0-9a-f]{40}$/);
  for (const hash of [predecessorFingerprint, successorFingerprint]) assert.match(hash, /^[0-9a-f]{64}$/);
  assert.notEqual(predecessorFingerprint, successorFingerprint);
  assert.ok(direction === "forward" || direction === "rollback");
  execFileSync("git", ["merge-base", "--is-ancestor", predecessorSource, sourceSha]);
  const profile = certify ? certification : production;
  const { prefix, administrator } = profile;
  const auth = `"${prefix}auth_owner"`;
  const owner = `"${prefix}owner"`;
  const app = `"${prefix}app"`;
  const forward = direction === "forward";
  const from = forward ? predecessorFingerprint : successorFingerprint;
  const to = forward ? successorFingerprint : predecessorFingerprint;
  const oldGrants = requestAccessColumnGrants(readSql(predecessorSource, "21-runtime-grants.sql"));
  const newGrants = requestAccessColumnGrants(readSql(sourceSha, "21-runtime-grants.sql"));
  const grants = [...newGrants].map(([privilege, columns]) => {
    assert.ok([...oldGrants.get(privilege)].every(column => columns.has(column)));
    const added = [...columns].filter(column => !oldGrants.get(privilege).has(column));
    assert.equal(added.length, privilege === "SELECT" ? 19 : 5);
    return `${forward ? "GRANT" : "REVOKE"} ${privilege} (${added.join(", ")}) ON TABLE public."RequestAccess" ${forward ? "TO" : "FROM"} ${auth};`;
  });
  const source = readSql(forward ? sourceSha : predecessorSource, "20-context-helpers.sql");
  const support = routine(source, "app_public.submit_public_support", "$$", forward ? 2 : 1);
  const review = forward ? [
    routine(source, "app_rls.b03_request_access_review", "$fn$", 1),
    `REVOKE ALL ON FUNCTION ${reviewSignature} FROM PUBLIC;`,
    `GRANT EXECUTE ON FUNCTION ${reviewSignature} TO ${app};`,
  ] : [`DROP FUNCTION ${reviewSignature};`];
  const policies = forward
    ? policySql(readSql(sourceSha, "30-policies.sql")).map(sql => sql.replaceAll(certification.prefix, prefix))
    : policyTargets.map(([table, name]) => `DROP POLICY "${name}" ON public."${table}";`);
  const verify = (hashes) => `DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM (${supportCatalogueFingerprintSql}) snapshot
    WHERE fingerprint IN (${hashes.map(hash => `'${hash}'`).join(", ")}))
  THEN RAISE EXCEPTION 'SUPPORT_RESTORATION_CATALOGUE_MISMATCH'; END IF;
END
$guard$;`;
  return [
    "-- MSCQR Support restoration. Execute only under an independently approved database change.",
    `-- source=${sourceSha} predecessor=${predecessorSource} direction=${direction}`,
    "\\set ON_ERROR_STOP on", "BEGIN ISOLATION LEVEL SERIALIZABLE;",
    "SET LOCAL search_path = pg_catalog;", "SET LOCAL lock_timeout = '15s';", "SET LOCAL statement_timeout = '60s';",
    "SELECT pg_advisory_xact_lock(hashtextextended('mscqr-support-restoration',0));",
    `DO $guard$
BEGIN
  IF current_user <> '${administrator}' OR session_user <> '${administrator}'
     OR ${certify ? "current_database() !~ '^mscqr_full_rls_cert_p2_'" : `current_database() <> '${production.database}'`}
     OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls))
  THEN RAISE EXCEPTION 'SUPPORT_RESTORATION_EXECUTOR_INVALID'; END IF;
END
$guard$;`,
    verify([from, to]),
    `SELECT fingerprint = '${from}' AS apply FROM (${supportCatalogueFingerprintSql}) snapshot\\gset`,
    "\\if :apply",
    `SET LOCAL ROLE ${owner};`,
    ...(forward ? [`GRANT CREATE ON SCHEMA app_rls TO ${auth};`, ...grants, ...policies] : policies),
    `SET LOCAL ROLE ${auth};`, support, ...review,
    `SET LOCAL ROLE ${owner};`,
    ...(forward ? [`REVOKE CREATE ON SCHEMA app_rls FROM ${auth};`] : grants),
    "RESET ROLE;", "\\endif", verify([to]), "COMMIT;", "",
  ].join("\n");
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [direction, sourceSha, predecessorFingerprint, successorFingerprint] = process.argv.slice(2);
  if (direction === "fingerprint" && process.argv.length === 3) {
    process.stdout.write(readSupportCatalogueSql);
  } else {
    assert.equal(process.argv.length, 6);
    process.stdout.write(buildSupportRestorationSql({ direction, sourceSha, predecessorFingerprint, successorFingerprint }));
  }
}
