const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const path = require("node:path");

const repository = path.resolve(__dirname, "../../../..");
const directory = "backend/src/rls-waves/session-c/c02";
const sourceFile = "printingUpgradeNoReplayDefinitions.sql";
const signatures = [
  "printing_maintenance_gate(text,text,text,jsonb)",
  "printing_printer_administration(text,text,text,text,text,jsonb)",
  "printing_upgrade_handoff(text,text,jsonb)",
];
const select = signatures.map(signature => `'app_rls.${signature}'::regprocedure`).join(",");
const catalogue = `SELECT jsonb_object_agg(p.proname, jsonb_build_object(
  'definition', encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex'),
  'acl', p.proacl, 'owner', p.proowner::regrole::text, 'definer', p.prosecdef,
  'oid', p.oid)) FROM pg_proc p WHERE p.oid IN (${select})`;
const readBase = (sha, file) => execFileSync("git", ["show", `${sha}:${directory}/${file}`], {
  cwd: repository, encoding: "utf8",
});

const definitions = (file, gateFile) => signatures.map((signature, i) => {
  const name = signature.split("(")[0];
  const source = i === 0 ? gateFile : file;
  const start = source.indexOf(`CREATE OR REPLACE FUNCTION app_rls.${name}(`);
  const delimiter = "\n$fn$;";
  const end = source.indexOf(delimiter, start);
  assert(start >= 0 && end > start, name);
  return source.slice(start, end + delimiter.length)
    .replaceAll("{{APP_ROLE}}", "'mscqr_rls_cert_app'")
    .replaceAll("{{WORKER_ROLE}}", "'mscqr_rls_cert_worker'");
}).join("\n");

const installDefinitions = (body) => `
  SET LOCAL ROLE mscqr_rls_cert_owner;
  GRANT CREATE ON SCHEMA app_rls TO mscqr_rls_cert_auth_owner;
  RESET ROLE;
  SET LOCAL ROLE mscqr_rls_cert_auth_owner;
  ${body}
  RESET ROLE;
  SET LOCAL ROLE mscqr_rls_cert_owner;
  REVOKE CREATE ON SCHEMA app_rls FROM mscqr_rls_cert_auth_owner;
  RESET ROLE;`;

const sqlValue = (value) => `'${JSON.stringify(value).replaceAll("'", "''")}'::jsonb`;
const assertCatalogue = (expected, error) => `DO $check$ BEGIN
  IF (${catalogue}) IS DISTINCT FROM ${sqlValue(expected)}
    OR has_schema_privilege('mscqr_rls_cert_auth_owner','app_rls','CREATE')
  THEN RAISE EXCEPTION '${error}'; END IF;
END $check$;`;

module.exports = function certifyMaintenanceBridge({ admin, psql, json, denied }) {
  const baseline = "fd70d95aafa1eee645e873b988bd9ff85ddf7046";
  const released = "fe757c25c2a7f0b3316fb34368adea72d4f40d9d";
  const previous = sha => definitions(readBase(sha, sourceFile), readBase(sha, "printingLifecycle.sql"));
  const previousSql = previous(baseline);
  assert.equal(previousSql, previous(released), "the source-backed predecessor must match the released definitions");
  const mergedBridge = "4f03dca98702d5ba6a61e9651c849ebce20120bd";
  const mergedDefinitions = readBase(mergedBridge, sourceFile);
  const bridgeSql = definitions(mergedDefinitions, mergedDefinitions);
  const recoveryPredecessor = readBase("d921356f530d3011c7151a1b89e0f27d356397bb", sourceFile);
  assert.equal(definitions(recoveryPredecessor, recoveryPredecessor), bridgeSql,
    "the reviewed recovery predecessor must retain the exact bridge definitions");
  const snapshot = () => json(admin, catalogue);
  const checkpointSnapshot = () => json(admin, `SELECT jsonb_build_object(
    'table', c.oid, 'owner', c.relowner, 'acl', c.relacl,
    'rls', c.relrowsecurity, 'forceRls', c.relforcerowsecurity,
    'policies', (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.polname) FROM pg_policy p WHERE p.polrelid=c.oid),
    'checkpoints', (SELECT encode(sha256(convert_to(coalesce(jsonb_agg(to_jsonb(s) ORDER BY key)::text,''),'UTF8')),'hex')
      FROM public."SystemCheckpoint" s))
    FROM pg_class c WHERE c.oid='public."SystemCheckpoint"'::regclass`);
  psql(admin, `BEGIN; ${installDefinitions(bridgeSql)} COMMIT;`);
  const bridge = snapshot();
  psql(admin, `BEGIN; ${installDefinitions(previousSql)} COMMIT;`);
  const predecessor = snapshot();
  for (const signature of signatures) {
    const name = signature.split("(")[0];
    const { definition: before, ...beforeAuthority } = predecessor[name];
    const { definition: after, ...afterAuthority } = bridge[name];
    assert.notEqual(before, after, name);
    assert.deepEqual(beforeAuthority, afterAuthority, name);
    assert.equal(afterAuthority.owner, "mscqr_rls_cert_auth_owner", name);
    assert.equal(afterAuthority.definer, true, name);
  }
  const checkpoint = checkpointSnapshot();
  assert.equal(checkpoint.forceRls, true);
  const transition = (expected, target, sql, { rollback = false, inject = false } = {}) => `\\set ON_ERROR_STOP on
  BEGIN;
  SELECT (${catalogue}) = ${sqlValue(target)} AS already_current \\gset
  \\if :already_current
    ${assertCatalogue(target, "BRIDGE_TARGET_INVALID")}
  \\else
    ${assertCatalogue(expected, "BRIDGE_PREDECESSOR_INVALID")}
    ${rollback ? `DO $active$ BEGIN IF EXISTS (SELECT FROM public."SystemCheckpoint" WHERE value ? 'hold')
        THEN RAISE EXCEPTION 'BRIDGE_HOLD_ACTIVE'; END IF; END $active$;` : ""}
    ${installDefinitions(sql)}
    ${assertCatalogue(target, "BRIDGE_TARGET_INVALID")}
    ${inject ? "DO $$ BEGIN RAISE EXCEPTION 'BRIDGE_INJECTED_FAILURE'; END $$;" : ""}
  \\endif
  COMMIT;`;
  const forward = (options) => transition(predecessor, bridge, bridgeSql, options);
  const rollback = () => transition(bridge, predecessor, previousSql, { rollback: true });
  const unchanged = (expected) => {
    assert.deepEqual(snapshot(), expected);
    assert.deepEqual(checkpointSnapshot(), checkpoint);
  };
  denied(admin, forward({ inject: true }), /BRIDGE_INJECTED_FAILURE/);
  unchanged(predecessor);
  const tampered = structuredClone(predecessor);
  tampered.printing_maintenance_gate.definition = "0".repeat(64);
  denied(admin, transition(tampered, bridge, bridgeSql), /BRIDGE_PREDECESSOR_INVALID/);
  unchanged(predecessor);
  psql(admin, forward());
  unchanged(bridge);
  psql(admin, forward());
  unchanged(bridge);
  psql(admin, rollback());
  unchanged(predecessor);
  psql(admin, rollback());
  unchanged(predecessor);
  psql(admin, forward());
  unchanged(bridge);
  return {
    rejectActiveRollback: () => denied(admin, rollback(), /BRIDGE_HOLD_ACTIVE/),
    verifyReleasedRollback: () => {
      const releasedCheckpoint = checkpointSnapshot();
      assert.notEqual(releasedCheckpoint.checkpoints, checkpoint.checkpoints);
      psql(admin, rollback());
      assert.deepEqual(snapshot(), predecessor);
      assert.deepEqual(checkpointSnapshot(), releasedCheckpoint);
      psql(admin, forward());
      assert.deepEqual(snapshot(), bridge);
      assert.deepEqual(checkpointSnapshot(), releasedCheckpoint);
    },
  };
};
