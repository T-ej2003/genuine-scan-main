import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { manifests, publishReviewed, scanProductionAccess, verifyReviewedCoverage } from "../rls/lib/program-inventory.mjs";
import { publicRoutes, validateExecutors } from "../rls/lib/execution-contracts.mjs";

const inputs = manifests();
const workflows = inputs.workflows.workflows;
const rules = inputs.commandSemantics.rules;

test("equal counts cannot mask omitted owners, command drift or executor changes", () => {
  const { accesses } = scanProductionAccess();
  verifyReviewedCoverage(workflows, accesses);
  const moved = { ...accesses[0], line: accesses[0].line + 1 };
  verifyReviewedCoverage(workflows, [moved, ...accesses.slice(1)]);
  assert.throws(() => verifyReviewedCoverage([{ id: "other" }, ...workflows.slice(1)], accesses), /workflow identities/);
  assert.throws(() => verifyReviewedCoverage(workflows, [{ ...moved, command: "ALTER" }, ...accesses.slice(1)]), /authority changed/);
  assert.equal(validateExecutors(workflows, rules).size, 3);
  const owners = workflows.filter(w => w.executeOnly);
  assert.equal(owners.length, 13);
  for (const w of owners) {
    assert.throws(() => validateExecutors(workflows.filter(x => x !== w), rules), /missing reviewed/);
    const rule = rules.find(r => r.supportingWorkflowIds.includes(w.id));
    for (const change of [{ command: "ALTER" }, { allowedColumns: ["*"] },
      { runtimeIdentities: ["identity-operator"] }, { requiresNamedFunction: false }]) {
      assert.throws(() => validateExecutors(workflows, rules.map(r => r === rule ? { ...r, ...change } : r)));
    }
  }
});

test("public proof contracts retain customer, CSRF and CSP admission boundaries", () => {
  const router = fs.readFileSync("backend/src/routes/index.ts", "utf8");
  for (const handler of Object.values(publicRoutes).flat()) {
    const routes = router.split(");").filter(s => s.trimEnd().endsWith(",\n  " + handler));
    assert.equal(routes.length, 1, handler);
    const [route] = routes;
    if (handler === "captureCspViolationReport") {
      assert.match(route, /cspTelemetryPreAuthRouteLimiter,[^;]+cspReportIpLimiter,\s+cspReportActorLimiter/);
      continue;
    }
    const assertion = handler.endsWith("Assertion");
    assert.match(route, assertion || handler === "claimProductOwnership" ? /optionalCustomerVerifyAuth,/ : /requireCustomerVerifyAuth,/);
    if (!assertion) assert.match(route, /requireCustomerVerifyCsrf,/);
  }
});

test("a failed multi-file publication restores the original inventory", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "inventory-"));
  try {
    const file = path.join(dir, "manifest");
    fs.writeFileSync(file, "before");
    const other = path.join(dir, "second");
    fs.writeFileSync(other, "before");
    const change = { toJSON() { fs.writeFileSync(other, "concurrent"); return {}; } };
    assert.throws(() => publishReviewed([[file, "changed"], [other, change]]), /concurrent inventory edit/);
    assert.equal(fs.readFileSync(file, "utf8"), "before");
    assert.equal(fs.readFileSync(other, "utf8"), "concurrent");
    assert.equal(fs.readdirSync(dir).length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
