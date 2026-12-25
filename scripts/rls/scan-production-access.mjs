#!/usr/bin/env node
import { buildContextBoundaryPlan } from "./context-boundary-plan.mjs";
import { reviewAccesses } from "./lib/access-review.mjs";
import { validateWorkflowDelegations } from "./lib/workflow-delegation-registry.mjs";
import { manifests, repoRoot, scanProductionAccess, buildWorkflowManifest, rel, workflowManifestPath } from "./lib/program-inventory.mjs";

if (process.argv.includes("--review")) {
  const review = reviewAccesses(scanProductionAccess().accesses, manifests().workflows.workflows,
    validateWorkflowDelegations({ repoRoot }));
  console.log(JSON.stringify(review, null, 2));
  if (review.missing.length || review.stale.length) process.exitCode = 1;
} else {
  const manifest = buildWorkflowManifest(buildContextBoundaryPlan);
  console.log(JSON.stringify({ output: rel(workflowManifestPath), workflows: manifest.workflows.length, productionAccessSites: manifest.generatedEvidence.productionAccessSites, potentiallyDeadAccessSites: manifest.generatedEvidence.unregisteredPotentiallyDeadAccesses.length }));
}
