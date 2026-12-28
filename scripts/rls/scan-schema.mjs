#!/usr/bin/env node
import { buildTableManifest, rel, tableManifestPath } from "./lib/program-inventory.mjs";

const manifest = buildTableManifest();
console.log(JSON.stringify({ pendingPublicationWithWorkflowScan: rel(tableManifestPath), tables: manifest.tables.length }));
