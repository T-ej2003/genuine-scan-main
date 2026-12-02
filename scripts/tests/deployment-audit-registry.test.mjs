import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { load } from "js-yaml";
import { readApprovedImages, ciImageReference, assertPinnedDockerfiles, assertPinnedImageInputs, assertDisposablePostgresImage, verifyApprovedImage } from "../lib/container-image-identity.mjs";

const images = readApprovedImages();
test("frontend runtimes retain the exact signed security updates", () => {
  for (const file of ["Dockerfile", "Dockerfile.ecs-frontend"]) {
    const runtime = readFileSync(file, "utf8").split(`FROM ${images.nginx.reference}`)[1];
    assert.ok(runtime.includes("RUN sed -i 's|^http://|https://|' /etc/apk/repositories"));
    const install = runtime.split("\n\n").find(block => block.includes("apk add --no-cache"));
    const pins = install.split("apk add --no-cache ")[1].replaceAll("\\", "").trim().split(/\s+/);
    const expected = ["brotli-libs=1.2.1-r0", "zlib=1.4-r0"];
    if (file === "Dockerfile.ecs-frontend") expected.push(
      "busybox=1.37.0-r31", "busybox-binsh=1.37.0-r31", "ssl_client=1.37.0-r31",
      "c-ares=1.34.9-r0", "curl=8.23.0-r0", "libcurl=8.23.0-r0",
      "libcrypto3=3.5.10-r0", "libssl3=3.5.10-r0", "libexpat=2.11.0-r0", "libuuid=2.41.6-r1",
      "libxml2=2.13.9-r2", "libxslt=1.1.43-r4", "musl=1.2.5-r24", "musl-utils=1.2.5-r24",
      "nghttp2-libs=1.69.0-r0", "pcre2=10.49-r0", "tiff=4.7.2-r0",
    );
    assert.deepEqual(pins.sort(), expected.sort(), `Unexpected vendor fixes in ${file}`);
    assert.doesNotMatch(runtime, /--allow-untrusted|apk upgrade/);
  }
});
const sha = value => `sha256:${createHash("sha256").update(value).digest("hex")}`;
const bytes = value => Buffer.from(JSON.stringify(value));
const files = ["Dockerfile", "Dockerfile.ecs-frontend", "backend/Dockerfile", ".github/workflows/auth-security-tests.yml", ".github/workflows/quality-gate.yml", ".github/workflows/release-gate.yml", ".github/workflows/deployment-audit.yml", ".github/workflows/production-web-image.yml", "docker-compose.p2-test.yml", "docker-compose.production-read-only-rls-canary-test.yml", "docker-compose.rls-certification.yml", "docker/base-image-identities.json"];
function checkout(run) {
  const root = mkdtempSync(path.join(os.tmpdir(), "mscqr-image-contract-"));
  try {
    for (const file of files) { mkdirSync(path.dirname(path.join(root, file)), { recursive: true }); writeFileSync(path.join(root, file), readFileSync(file)); }
    return run(root);
  } finally { rmSync(root, { recursive: true, force: true }); }
}
function fixture() {
  const resources = new Map();
  const image = { upstream: "nginx:1.29-alpine", platforms: {} };
  const descriptors = [];
  for (const architecture of ["amd64", "arm64"]) {
    const config = bytes({ architecture, os: "linux" }); const configDigest = sha(config);
    const layers = [sha(`${architecture}:layer`)];
    const manifest = bytes({ config: { digest: configDigest }, layers: layers.map(digest => ({ digest })) });
    const manifestDigest = sha(manifest);
    descriptors.push({ platform: { architecture, os: "linux" }, digest: manifestDigest });
    image.platforms[architecture] = { manifestDigest, configDigest, layerDigests: layers };
    resources.set(manifestDigest, manifest); resources.set(configDigest, config);
  }
  const index = bytes({ manifests: descriptors }); image.digest = sha(index);
  image.reference = `public.ecr.aws/docker/library/nginx@${image.digest}`;
  resources.set(image.digest, index); resources.set("1.29-alpine", index);
  const requests = [];
  const fetcher = async url => {
    requests.push(url);
    if (url.includes("/token")) return new Response(JSON.stringify({ token: "fixture-public-pull-token" }));
    const body = resources.get(url.split("/").at(-1));
    return new Response(body || "missing", { status: body ? 200 : 404 });
  };
  return { image, resources, fetcher, requests };
}

test("public audit builds the same approved nginx and Node bytes as production", () => {
  assertPinnedImageInputs();
  const steps = load(readFileSync(".github/workflows/deployment-audit.yml", "utf8")).jobs.audit.steps;
  const command = steps.find(step => step.name === "Build container for scan").run;
  assert.match(command, /node scripts\/ci\/render-pinned-dockerfiles\.mjs "\$RUNNER_TEMP"/);
  assert.match(command, /docker build -t deployment-audit:latest -f "\$RUNNER_TEMP\/frontend\.Dockerfile"/);
  for (const file of ["Dockerfile", "Dockerfile.ecs-frontend"]) {
    assert.ok(readFileSync(file, "utf8").includes(`FROM ${images.nginx.reference}`));
    assert.ok(readFileSync(file, "utf8").includes(`FROM ${images.node.reference} AS builder`));
  }
  assert.equal(steps.find(step => step.name === "Trivy container scan").with["image-ref"], "deployment-audit:latest");
  assert.equal(steps.find(step => step.name === "Trivy IaC scan").with["scan-type"], "config");
  assert.equal(steps.find(step => step.name === "Generate SBOM").with.format, "spdx-json");
  assert.equal(steps.find(step => step.name === "Run OSV Scanner").run, "node scripts/check-osv-runtime.mjs audit-artifacts/osv-source.json");
  assert.equal(load(readFileSync(".github/workflows/deployment-audit.yml", "utf8")).jobs.audit["continue-on-error"], undefined);
  for (const name of ["Trivy container scan", "Trivy IaC scan", "Generate SBOM", "Run OSV Scanner"]) {
    const step = steps.find(value => value.name === name);
    assert.equal(step["continue-on-error"], undefined);
    assert.doesNotMatch(step.if || "", /always|failure|cancelled/);
  }
  assert.equal(steps.find(step => step.name === "Verify approved base image provenance").run, "node scripts/verify-container-image-provenance.mjs --ci");
});

test("CI Dockerfiles change only the registry host for exact approved base digests", () => {
  const output = mkdtempSync(path.join(os.tmpdir(), "mscqr-ci-dockerfiles-"));
  try {
    execFileSync(process.execPath, ["scripts/ci/render-pinned-dockerfiles.mjs", output]);
    for (const [file, rendered] of [["Dockerfile", "frontend.Dockerfile"], ["Dockerfile.ecs-frontend", "ecs-frontend.Dockerfile"], ["backend/Dockerfile", "backend.Dockerfile"]]) {
      let expected = readFileSync(file, "utf8");
      for (const key of ["node", "nginx"]) expected = expected.replaceAll(images[key].reference, ciImageReference(images[key]));
      assert.equal(readFileSync(path.join(output, rendered), "utf8"), expected);
    }
  } finally { rmSync(output, { recursive: true, force: true }); }
});

test("production web publication verifies and builds the same pinned mirror inputs", () => {
  const workflow = load(readFileSync(".github/workflows/production-web-image.yml", "utf8"));
  const publish = workflow.jobs.publish.steps.find(step => step.name === "Publish exact immutable web image").run;
  assert.match(publish, /node "\$GITHUB_WORKSPACE\/scripts\/verify-container-image-provenance\.mjs" --production-mirror/);
  assert.match(publish, /node "\$GITHUB_WORKSPACE\/scripts\/ci\/render-pinned-dockerfiles\.mjs" "\$RUNNER_TEMP\/web-pinned-inputs"/);
  assert.equal(workflow.jobs.publish.steps.find(step => step.name === "Publish exact immutable web image")["working-directory"], "release-source");
  assert.match(publish, /--file "\$RUNNER_TEMP\/web-pinned-inputs\/ecs-frontend\.Dockerfile"/);
  assert.doesNotMatch(publish, /--review-upstream|\|\| true/);
});

test("trusted renderer accepts a release checkout without the new tooling and preserves its application bytes", () => {
  const release = mkdtempSync(path.join(os.tmpdir(), "mscqr-historical-release-"));
  const output = mkdtempSync(path.join(os.tmpdir(), "mscqr-historical-render-"));
  const renderer = path.resolve("scripts/ci/render-pinned-dockerfiles.mjs");
  try {
    for (const file of ["Dockerfile", "Dockerfile.ecs-frontend", "backend/Dockerfile", "docker/base-image-identities.json"]) {
      mkdirSync(path.dirname(path.join(release, file)), { recursive: true });
      writeFileSync(path.join(release, file), readFileSync(file));
    }
    const dockerfile = path.join(release, "Dockerfile.ecs-frontend");
    const historical = readFileSync(dockerfile, "utf8") + "\nLABEL release-fixture=historical\n";
    writeFileSync(dockerfile, historical);
    assert.deepEqual(assertPinnedDockerfiles(release), images);
    execFileSync(process.execPath, [renderer, output], { cwd: release });
    let expected = historical;
    for (const key of ["node", "nginx"]) expected = expected.replaceAll(images[key].reference, ciImageReference(images[key]));
    assert.equal(readFileSync(path.join(output, "ecs-frontend.Dockerfile"), "utf8"), expected);
    writeFileSync(dockerfile, historical.replace(images.nginx.reference, "foreign.example/nginx:latest"));
    assert.throws(() => execFileSync(process.execPath, [renderer, output], { cwd: release, stdio: "pipe" }));
  } finally { rmSync(release, { recursive: true, force: true }); rmSync(output, { recursive: true, force: true }); }
});

for (const file of ["Dockerfile", "Dockerfile.ecs-frontend", "backend/Dockerfile"]) {
  test(`${file}: unapproved or mutable base substitution fails`, () => checkout(root => {
    const key = file === "backend/Dockerfile" ? "node" : "nginx";
    const target = path.join(root, file);
    writeFileSync(target, readFileSync(target, "utf8").replace(images[key].reference, images[key].upstream));
    assert.throws(() => assertPinnedImageInputs(root), /unapproved/);
  }));
}
test("old audit-only override cannot silently replace production content", () => checkout(root => {
  const target = path.join(root, ".github/workflows/deployment-audit.yml");
  writeFileSync(target, readFileSync(target, "utf8").replace("docker build -t", "docker build --build-context nginx=docker-image://untrusted/image -t"));
  assert.throws(() => assertPinnedImageInputs(root));
}));
test("approved updates advance audit and production together", async () => {
  const f = fixture();
  await verifyApprovedImage(f.image, { fetcher: f.fetcher });
  await verifyApprovedImage(f.image, { fetcher: f.fetcher, upstream: true });
  checkout(root => {
    for (const file of ["Dockerfile", "Dockerfile.ecs-frontend"]) writeFileSync(path.join(root, file), readFileSync(file, "utf8").replace(images.nginx.reference, f.image.reference));
    assert.throws(() => assertPinnedImageInputs(root));
    const lockFile = path.join(root, "docker/base-image-identities.json"); const lock = JSON.parse(readFileSync(lockFile)); lock.images.nginx = f.image;
    writeFileSync(lockFile, JSON.stringify(lock)); assertPinnedImageInputs(root);
  });
});
test("routine mirror reads require immutable approved amd64 and arm64 content, without Docker Hub", async () => {
  const f = fixture(); await verifyApprovedImage(f.image, { fetcher: f.fetcher });
  assert.ok(f.requests.every(url => url.startsWith("https://public.ecr.aws/")));
  assert.ok(!f.requests.some(url => url.endsWith("/manifests/1.29-alpine")));
  for (const platform of Object.values(f.image.platforms)) assert.ok(f.requests.some(url => url.endsWith(platform.configDigest)));
});
test("approved Node production reads use Docker Hub at the same immutable digest", async () => {
  const f = fixture();
  f.image.upstream = "node:24-bookworm-slim";
  f.image.reference = `docker.io/library/node@${f.image.digest}`;
  await verifyApprovedImage(f.image, { fetcher: f.fetcher });
  assert.ok(f.requests.every(url => url.startsWith("https://auth.docker.io/") || url.startsWith("https://registry-1.docker.io/")));
  assert.ok(f.requests.some(url => url.endsWith(`/manifests/${f.image.digest}`)));
  assert.equal(ciImageReference(f.image), f.image.reference);
  assert.throws(() => ciImageReference({ ...f.image, upstream: "nginx:1.29-alpine" }));
});
test("CI reads Docker Hub by immutable digest and authenticates both architectures", async () => {
  const f = fixture(); await verifyApprovedImage(f.image, { fetcher: f.fetcher, ci: true });
  assert.ok(f.requests.every(url => url.startsWith("https://auth.docker.io/") || url.startsWith("https://registry-1.docker.io/")));
  assert.ok(f.requests.some(url => url.endsWith(`/manifests/${f.image.digest}`)));
  assert.ok(!f.requests.some(url => url.endsWith("/manifests/1.29-alpine")));
  assert.equal(ciImageReference(f.image), `docker.io/library/nginx@${f.image.digest}`);
});
test("CI registry denial or substituted content fails closed", async () => {
  const denied = fixture();
  await assert.rejects(verifyApprovedImage(denied.image, { ci: true, fetcher: async () => new Response("throttled", { status: 429 }), wait: async () => {} }), /HTTP 429/);
  const substituted = fixture(); substituted.resources.set(substituted.image.digest, bytes({ substituted: true }));
  await assert.rejects(verifyApprovedImage(substituted.image, { ci: true, fetcher: substituted.fetcher }), /substituted/);
});
test("mutable upstream tag advancement fails explicit image update review", async () => {
  const f = fixture(); f.resources.set("1.29-alpine", bytes({ newer: true }));
  await assert.rejects(verifyApprovedImage(f.image, { fetcher: f.fetcher, upstream: true }), /substituted/);
});
for (const target of ["index", "manifest", "config"]) {
  test(`mirror ${target} substitution fails closed`, async () => {
    const f = fixture(); const digest = target === "index" ? f.image.digest : target === "manifest" ? f.image.platforms.amd64.manifestDigest : f.image.platforms.amd64.configDigest;
    f.resources.set(digest, bytes({ unapproved: true }));
    await assert.rejects(verifyApprovedImage(f.image, { fetcher: f.fetcher }), /substituted/);
  });
}
for (const field of ["manifestDigest", "configDigest", "layerDigests"]) {
  test(`incorrect arm64 ${field} cannot pass approved index verification`, async () => {
    const f = fixture(); f.image.platforms.arm64[field] = field === "layerDigests" ? [sha("foreign")] : sha("foreign");
    await assert.rejects(verifyApprovedImage(f.image, { fetcher: f.fetcher }));
  });
}
for (const status of [401, 429, 500]) {
  test(`registry HTTP ${status} never falls back or passes`, async () => {
    const f = fixture(); await assert.rejects(verifyApprovedImage(f.image, { fetcher: async () => new Response("unavailable", { status }), wait: async () => {} }), /Registry read failed/);
  });
}
test("bounded read-only registry retries still authenticate every immutable byte", async () => {
  const f = fixture(); let attempts = 0; const delays = [];
  await verifyApprovedImage(f.image, { fetcher: async url => attempts++ === 0 ? new Response("throttled", { status: 429, headers: { "retry-after": "2" } }) : f.fetcher(url), wait: async delay => delays.push(delay), random: () => 0 });
  assert.deepEqual(delays, [5000]);
  const invalid = fixture(); invalid.resources.set(invalid.image.digest, bytes({ substituted: true }));
  let retry = true;
  await assert.rejects(verifyApprovedImage(invalid.image, { fetcher: async url => { if (retry) { retry = false; return new Response("throttled", { status: 429 }); } return invalid.fetcher(url); }, wait: async () => {} }), /substituted/);
  let reads = 0;
  await assert.rejects(verifyApprovedImage(f.image, { fetcher: async () => { reads++; return new Response("throttled", { status: 429 }); }, wait: async () => {} }), /HTTP 429/);
  assert.equal(reads, 6);
});
test("registry throttling has bounded jittered backoff and honors HTTP-date Retry-After", async () => {
  const f = fixture(); const delays = []; let reads = 0;
  await verifyApprovedImage(f.image, { fetcher: async url => reads++ < 5 ? new Response("busy", { status: 503 }) : f.fetcher(url),
    wait: async delay => delays.push(delay), random: () => 0.5 });
  assert.deepEqual(delays, [5500, 11000, 22000, 44000, 60000]);
  const dateDelays = []; let first = true;
  await verifyApprovedImage(f.image, { fetcher: async url => { if (first) { first = false; return new Response("busy", { status: 429, headers: { "retry-after": "Thu, 29 Oct 2026 12:00:20 GMT" } }); } return f.fetcher(url); },
    now: () => Date.parse("2026-10-29T12:00:00Z"), random: () => 0, wait: async delay => dateDelays.push(delay) });
  assert.deepEqual(dateDelays, [20000]);
  await assert.rejects(verifyApprovedImage(f.image, { fetcher: async () => new Response("busy", { status: 429, headers: { "retry-after": "120" } }),
    wait: async () => assert.fail("must not retry before server permits") }), /retry budget/);
  let denied = 0;
  await assert.rejects(verifyApprovedImage(f.image, { fetcher: async () => { denied++; return new Response("denied", { status: 401 }); },
    wait: async () => assert.fail("must not retry authorization failure") }), /HTTP 401/);
  assert.equal(denied, 1);
});
test("PostgreSQL mirror keeps strict reference and native content identity assertions", () => {
  const reference = images.postgres.reference;
  for (const platform of Object.values(images.postgres.platforms)) assertDisposablePostgresImage({ Config: { Image: reference }, Image: platform.configDigest });
  assertDisposablePostgresImage({ Config: { Image: reference }, Image: images.postgres.digest });
  assertDisposablePostgresImage({ Config: { Image: ciImageReference(images.postgres) }, Image: images.postgres.digest });
  assert.throws(() => assertDisposablePostgresImage({ Config: { Image: "postgres:18.4" }, Image: images.postgres.digest }));
  assert.throws(() => assertDisposablePostgresImage({ Config: { Image: reference }, Image: sha("foreign") }));
});
test("PostgreSQL and Node registry/digest substitution cannot masquerade as approved", () => checkout(root => {
  const file = path.join(root, ".github/workflows/auth-security-tests.yml");
  writeFileSync(file, readFileSync(file, "utf8").replace(ciImageReference(images.postgres), ciImageReference(images.postgres).replace("docker.io", "foreign.example")));
  assert.throws(() => assertPinnedImageInputs(root));
}));

test("a different official image family cannot replace the Node contract", () => checkout(root => {
  const target = path.join(root, "docker/base-image-identities.json");
  const lock = JSON.parse(readFileSync(target)); lock.images.node = lock.images.nginx;
  writeFileSync(target, JSON.stringify(lock)); assert.throws(() => readApprovedImages(root), /family substitution/);
}));

for (const instruction of ['from', '   FROM', '\tFrOm']) {
  for (const file of ['Dockerfile', 'Dockerfile.ecs-frontend', 'backend/Dockerfile']) {
    test(`${file}: complete enumeration rejects additional ${instruction} stage`, () => checkout(root => {
      const target = path.join(root, file);
      writeFileSync(target, readFileSync(target, 'utf8') + `\n${instruction} unapproved/image AS injected\n`);
      assert.throws(() => assertPinnedImageInputs(root), /unapproved|unexpected|stage/i);
    }));
  }
}
for (const instruction of ['FROM', 'from', '   FrOm']) {
  test(`approved full multi-stage Dockerfiles accept ${instruction} syntax`, () => checkout(root => {
    for (const file of ['Dockerfile', 'Dockerfile.ecs-frontend', 'backend/Dockerfile']) {
      const target = path.join(root, file);
      writeFileSync(target, readFileSync(target, 'utf8').replace(/^FROM /gm, `${instruction} `));
    }
    assertPinnedImageInputs(root);
  }));
}
test('platform arguments, continuations, comments and declared internal stages authenticate', () => checkout(root => {
  const target = path.join(root, 'backend/Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8').replace(/^FROM /gm, '  FrOm --platform=$BUILDPLATFORM ').replace(' AS deps', ' \\\n# skipped Docker comment\n aS deps'));
  assertPinnedImageInputs(root);
}));
for (const instruction of [
  'FROM', 'FROM --platform=linux/amd64', 'FROM --unknown=x deps',
  'FROM --platform=linux/amd64 --platform=linux/arm64 deps',
  'FROM deps AS', 'FROM deps AS repeated extra', 'FROM missing-stage AS another',
  'FROM $UNBOUND AS another', 'FROM ${UNBOUND:-unapproved/image} AS another',
  'FROM deps # not an inline comment', 'FROM deps AS runtime',
  'FROM deps AS 123', 'FROM deps AS unapproved/stage',
]) {
  test(`malformed/ambiguous/unbound stage fails: ${instruction}`, () => checkout(root => {
    const target = path.join(root, 'backend/Dockerfile');
    writeFileSync(target, readFileSync(target, 'utf8') + `\n${instruction}\n`);
    assert.throws(() => assertPinnedImageInputs(root));
  }));
}
test('approved extra stages cannot bypass the required complete stage count', () => checkout(root => {
  const target=path.join(root, 'backend/Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8') + '\nfrom deps AS extra\n');
  assert.throws(() => assertPinnedImageInputs(root), /stage/i);
}));
test('undeclared internal names cannot be mistaken for approved prior stages', () => checkout(root => {
  const target=path.join(root, 'backend/Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8').replace(' AS deps', ' AS dependencies'));
  assert.throws(() => assertPinnedImageInputs(root), /unapproved|unexpected/i);
}));

test('non-ASCII trailing whitespace cannot launder a separate unapproved FROM into RUN', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8') + '\nRUN echo inert \\\u00a0\nfrom unapproved/image\n');
  assert.throws(() => assertPinnedImageInputs(root), /unapproved|unexpected/i);
}));
test('alternate Docker escape directive still enumerates every stage', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8').replace('# syntax=docker/dockerfile:1.7', '# syntax=docker/dockerfile:1.7\n# escape=`').replace(/\\\n/g, '`\n') + '\nfrOm `\n unapproved/image\n');
  assert.throws(() => assertPinnedImageInputs(root), /unapproved|unexpected/i);
}));
for (const suffix of [
  '\nfrom \\\n  # ignored comment\n unapproved/image\n',
  '\nFROM deps \\\n AS injected\n',
  '\nRUN <<EOF\nfrom unapproved/image\nEOF\n',
  '\nFROM deps \\',
]) {
  test('continued/unsupported syntax cannot hide an additional stage: '+JSON.stringify(suffix), () => checkout(root => {
    const target=path.join(root, 'backend/Dockerfile');
    writeFileSync(target, readFileSync(target, 'utf8') + suffix);
    assert.throws(() => assertPinnedImageInputs(root));
  }));
}
for (const header of ['# syntax=unapproved/frontend', '# escape=x', '# escape=\\\n# escape=`', 'ARG BUILDPLATFORM=linux/s390x']) {
  test('unapproved/ambiguous parser or platform binding fails: '+header, () => checkout(root => {
    const target=path.join(root, 'Dockerfile');
    writeFileSync(target, readFileSync(target, 'utf8').replace('# syntax=docker/dockerfile:1.7', header));
    assert.throws(() => assertPinnedImageInputs(root));
  }));
}
test('variable image defaults cannot authenticate later build-argument overrides', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8').replace('\n\nFROM', `\n\nARG BASE=${images.node.reference}\nFROM`).replace(`FROM ${images.node.reference}`, 'FROM ${BASE}'));
  assert.throws(() => assertPinnedImageInputs(root), /Unbound/);
}));

test('a late parser directive cannot change the validated instruction interpretation', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8')+'\n# syntax=unapproved/frontend\n');
  assert.throws(() => assertPinnedImageInputs(root), /directive/);
}));

for (const instruction of ['copy --from=unapproved/image /payload /payload', 'RUN --mount=type=bind,from=unapproved/image,target=/source true']) {
  test('implicit external image sources cannot evade the complete stage contract: '+instruction, () => checkout(root => {
    const target=path.join(root, 'Dockerfile');
    writeFileSync(target, readFileSync(target, 'utf8')+'\n'+instruction+'\n');
    assert.throws(() => assertPinnedImageInputs(root), /Unsupported|Unapproved/);
  }));
}
test('COPY stage indexes and RUN mounts may use authenticated prior stages', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8').replace('COPY --from=builder', 'copy --from=0')+'\nRUN --mount=type=bind,from=builder,target=/source true\n');
  assertPinnedImageInputs(root);
}));

for (const instruction of ['COPY --FrOm=unapproved/image /payload /payload', 'RUN --mount=type=bind,FrOm=unapproved/image,target=/source true', 'RUN --mount="type=bind,from=unapproved/image,target=/source" true']) {
  test('implicit image reference syntax cannot launder a foreign source: '+instruction, () => checkout(root => {
    const target=path.join(root, 'Dockerfile');
    writeFileSync(target, readFileSync(target, 'utf8')+'\n'+instruction+'\n');
    assert.throws(() => assertPinnedImageInputs(root), /Unsupported|Unapproved/);
  }));
}

test('empty dangling continuation cannot be silently discarded at EOF', () => checkout(root => {
  const target=path.join(root, 'Dockerfile');
  writeFileSync(target, readFileSync(target, 'utf8')+'\n\\\n# no continuation target\n');
  assert.throws(() => assertPinnedImageInputs(root), /Unterminated/);
}));

for (const file of ['Dockerfile', 'Dockerfile.ecs-frontend']) {
  test(file+': exchanging approved builder/runtime families cannot evade identity alignment', () => checkout(root => {
    const target=path.join(root, file);
    writeFileSync(target, readFileSync(target, 'utf8').replace(images.node.reference, 'temporary-builder-placeholder').replace(images.nginx.reference, images.node.reference).replace('temporary-builder-placeholder', images.nginx.reference));
    assert.throws(() => assertPinnedImageInputs(root), /family/);
  }));
}
