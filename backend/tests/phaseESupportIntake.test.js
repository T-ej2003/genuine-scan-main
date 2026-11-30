const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { P2TestDbSkip, withP2TestApp } = require("./helpers/p2TestDb");
const { ids, issueBearerTokens, seedP2Fixtures } = require("./helpers/p2SeedFactories");

const authHeader = (token) => ({
  authorization: `Bearer ${token.accessToken}`,
  "x-database-session-capability": token.databaseCapability,
});

const readCapturedEmails = (captureDir) => {
  const file = path.join(captureDir, "emails.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line));
};

const assertSafe = (response, label) => {
  assert.doesNotMatch(
    response.text || "",
    /DATABASE_URL|JWT_SECRET|SMTP_PASS|QR_SIGN_HMAC_SECRET|PrismaClientKnownRequestError|passwordHash|Bearer\s+[A-Za-z0-9._-]+|at\s+\S+\s+\(/i,
    `${label}: leaked internals`
  );
};

(async () => {
  const captureDir = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-phase-e-email-"));
  process.env.EMAIL_CAPTURE_DIR = captureDir;
  process.env.EMAIL_USE_JSON_TRANSPORT = "true";
  process.env.EMAIL_DRY_RUN = "true";
  process.env.REQUEST_ACCESS_NOTIFY_EMAIL = "admin-intake@mscqr.test";
  process.env.SUPPORT_NOTIFY_EMAIL = "support-intake@mscqr.test";
  process.env.PUBLIC_REQUEST_ACCESS_IP_MAX = "1000";
  process.env.PUBLIC_REQUEST_ACCESS_ACTOR_MAX = "1000";
  process.env.PUBLIC_SUPPORT_IP_MAX = "1000";
  process.env.PUBLIC_SUPPORT_ACTOR_MAX = "1000";

  await withP2TestApp(async ({ request, prisma, preauthPrisma, runtimePrisma }) => {
    await seedP2Fixtures(prisma);
    const tokens = await issueBearerTokens(preauthPrisma);

    const emptyAdminList = await request("GET", "/api/support/request-access?limit=60", null, {
      headers: authHeader(tokens.superAdmin),
    });
    assert.strictEqual(emptyAdminList.status, 200, emptyAdminList.text);
    assert.deepStrictEqual(emptyAdminList.payload.data.records, []);
    assert.strictEqual(emptyAdminList.payload.data.total, 0);
    assertSafe(emptyAdminList, "empty request access admin list");

    const badAccess = await request("POST", "/api/public/request-access", {
      fullName: "",
      workEmail: "not-an-email",
      companyName: "",
      role: "",
      country: "",
      monthlyGarmentVolume: "",
      message: "short",
      website: "",
    });
    assert.strictEqual(badAccess.status, 400, badAccess.text);
    assertSafe(badAccess, "request-access validation");

    const access = await request("POST", "/api/public/request-access", {
      fullName: "Asha Patel",
      workEmail: "asha@brand.example",
      companyName: "Phase E Brand",
      role: "Operations lead",
      country: "United Kingdom",
      monthlyGarmentVolume: "25,000 garments",
      message: "We need QR-labelled garment authentication for production batches.",
      sourcePage: "/request-access",
      website: "",
    });
    assert.strictEqual(access.status, 201, access.text);
    assert.match(access.payload.data.referenceCode, /^RA-/);
    assertSafe(access, "request-access success");

    const accessRecord = await prisma.requestAccess.findUnique({
      where: { referenceCode: access.payload.data.referenceCode },
    });
    assert(accessRecord, "request access record should persist");
    assert.strictEqual(accessRecord.companyName, "Phase E Brand");
    assert.strictEqual(accessRecord.adminEmailDeliveryStatus, "DRY_RUN");

    const supportInput = {
      name: "Customer Reporter",
      email: "customer@example.test",
      issueType: "verification_result",
      title: "Scan result does not match garment",
      message: "The verification page result looks different from the garment label I scanned.",
      verificationCode: "P2A000001",
      productReference: "ORDER-123",
      sourcePath: "/help/support",
      website: "",
    };
    const unknownTarget = await request("POST", "/api/public/support", { ...supportInput, verificationCode: "MSCQR-PHASE-E" });
    assert.strictEqual(unknownTarget.status, 400, unknownTarget.text);
    assert.match(unknownTarget.payload.error, /check the verification code/i);
    assert.equal(await prisma.supportIssueReport.count({ where: { publicEmail: supportInput.email } }), 0);
    assertSafe(unknownTarget, "unknown support verification code");

    const support = await request("POST", "/api/public/support", supportInput);
    assert.strictEqual(support.status, 201, support.text);
    assert.match(support.payload.data.referenceCode, /^SUP-/);
    assertSafe(support, "public support success");

    const supportRecord = await prisma.supportIssueReport.findUnique({
      where: { referenceCode: support.payload.data.referenceCode },
    });
    assert(supportRecord, "public support issue should persist");
    assert.strictEqual(supportRecord.publicEmail, "customer@example.test");
    assert.strictEqual(supportRecord.issueType, "verification_result");
    assert.strictEqual(supportRecord.licenseeId, ids.licenseeA);
    assert.strictEqual(supportRecord.emailDeliveryStatus, "DRY_RUN");

    const captured = readCapturedEmails(captureDir);
    assert(captured.some((email) => email.template === "request_access_admin"), "request access admin email should be captured");
    assert(captured.some((email) => email.template === "request_access_ack"), "request access acknowledgement should be captured");
    assert(captured.some((email) => email.template === "public_support_admin"), "support admin email should be captured");
    assert(captured.some((email) => email.template === "public_support_ack"), "support acknowledgement should be captured");

    const adminList = await request("GET", "/api/support/request-access", null, {
      headers: authHeader(tokens.superAdmin),
    });
    assert.strictEqual(adminList.status, 200, adminList.text);
    assert.match(adminList.text, /Phase E Brand/);
    assert.strictEqual(adminList.payload.data.records[0].referenceCode, access.payload.data.referenceCode);
    assert.strictEqual(adminList.payload.data.records[0].companyName, "Phase E Brand");
    assert.strictEqual(adminList.payload.data.records[0].adminEmailDeliveryStatus, "DRY_RUN");
    assertSafe(adminList, "request access admin list");

    const manufacturerList = await request("GET", "/api/support/request-access", null, {
      headers: authHeader(tokens.manufacturerA),
    });
    assert([401, 403, 404].includes(manufacturerList.status), manufacturerList.text);
    assert.doesNotMatch(manufacturerList.text, /Phase E Brand/);
    assertSafe(manufacturerList, "request access manufacturer denial");

    assert.strictEqual(adminList.payload.data.records[0].workEmail, "asha@brand.example");
    await assert.rejects(runtimePrisma.requestAccess.findMany(), /permission denied/);
    await assert.rejects(preauthPrisma.$queryRaw`SELECT app_rls.b03_request_access_review(
      NULL,1,0,NULL,NULL,false,NULL,false,'phase-e-not-an-actor'
    )`, /permission denied/);
    await assert.rejects(runtimePrisma.$queryRaw`SELECT app_rls.b03_request_access_review(
      NULL,1,0,NULL,NULL,false,NULL,false,'phase-e-not-an-actor'
    )`, /B03_AUTHENTICATED_BOUNDARY_DENIED/);

    const deniedPatch = await request("PATCH", `/api/support/request-access/${accessRecord.id}`, {
      status: "CLOSED",
    }, { headers: authHeader(tokens.licenseeAdminA) });
    assert.strictEqual(deniedPatch.status, 403, deniedPatch.text);
    const patchedAccess = await request("PATCH", `/api/support/request-access/${accessRecord.id}`, {
      status: "REVIEWING", internalNote: "Check printer onboarding requirements.", assignedToUserId: ids.superAdmin,
    }, { headers: authHeader(tokens.superAdmin) });
    assert.strictEqual(patchedAccess.status, 200, patchedAccess.text);
    assert.strictEqual(patchedAccess.payload.data.status, "REVIEWING");
    assert.strictEqual(patchedAccess.payload.data.internalNote, "Check printer onboarding requirements.");
    assert.strictEqual(patchedAccess.payload.data.reviewedByUserId, ids.superAdmin);
    assert.strictEqual(patchedAccess.payload.data.assignedToUser.id, ids.superAdmin);
    const audit = await prisma.auditLog.findFirst({
      where: { entityType: "RequestAccess", entityId: accessRecord.id, action: "REQUEST_ACCESS_UPDATED" },
    });
    assert.equal(audit?.userId, ids.superAdmin);
    assert.equal(audit?.details?.status, "REVIEWING");
    assert.equal(audit?.details?.internalNoteChanged, true);
    assert.doesNotMatch(JSON.stringify(audit.details), /Check printer onboarding requirements/);
    const limitedReview = await request("GET", "/api/support/request-access?status=REVIEWING&limit=1", null, {
      headers: authHeader(tokens.superAdmin),
    });
    assert.strictEqual(limitedReview.status, 200, limitedReview.text);
    assert.deepStrictEqual(limitedReview.payload.data.records.map((row) => row.id), [accessRecord.id]);
    assert.strictEqual(limitedReview.payload.data.total, 1);

    await prisma.refreshToken.updateMany({
      where: { userId: ids.superAdmin, revokedAt: null },
      data: { mfaVerifiedAt: new Date(Date.now() - 24 * 60 * 60 * 1000) },
    });
    const staleAdminList = await request("GET", "/api/support/request-access", null, {
      headers: authHeader(tokens.superAdmin),
    });
    assert.strictEqual(staleAdminList.status, 403, staleAdminList.text);
    assert.doesNotMatch(staleAdminList.text, /Phase E Brand/);

    process.env.EMAIL_USE_JSON_TRANSPORT = "";
    process.env.EMAIL_DRY_RUN = "";
    [
      "SMTP_HOST",
      "EMAIL_HOST",
      "MAIL_HOST",
      "SMTP_USER",
      "SMTP_USERNAME",
      "EMAIL_USER",
      "MAIL_USER",
      "SMTP_PASS",
      "SMTP_PASSWORD",
      "EMAIL_PASS",
      "MAIL_PASS",
      "MAIL_PASSWORD",
    ].forEach((key) => {
      process.env[key] = "";
    });
    const { __resetMailTransporterForTests } = require("../dist/services/mailTransportService");
    __resetMailTransporterForTests();

    const smtpMissing = await request("POST", "/api/public/support", {
      name: "Fallback Reporter",
      email: "fallback@example.test",
      issueType: "other",
      title: "Email fallback support test",
      message: "This verifies that storage succeeds when SMTP is missing.",
      sourcePath: "/help/support",
      website: "",
    });
    assert.strictEqual(smtpMissing.status, 201, smtpMissing.text);
    const fallbackRecord = await prisma.supportIssueReport.findUnique({
      where: { referenceCode: smtpMissing.payload.data.referenceCode },
    });
    assert(fallbackRecord, "support issue should persist even when SMTP is missing");
    assert.strictEqual(fallbackRecord.verificationCode, null);
    assert.strictEqual(fallbackRecord.licenseeId, null);
    assert.strictEqual(fallbackRecord.diagnostics.verifiedQrBound, false);
    assert.strictEqual(fallbackRecord.emailDeliveryStatus, "SKIPPED");
    assert.strictEqual(fallbackRecord.emailErrorCode, "SMTP_CONFIG_MISSING");
    assertSafe(smtpMissing, "support SMTP fallback");
  });

  fs.rmSync(captureDir, { recursive: true, force: true });
  console.log("phase E support/request-access intake tests passed");
})().catch((error) => {
  if (error instanceof P2TestDbSkip) {
    const message = `phase E support intake tests skipped: ${error.message}`;
    if (String(process.env.P2_TEST_DATABASE_REQUIRED || "").trim().toLowerCase() === "true") {
      console.error(`${message} P2_TEST_DATABASE_REQUIRED=true forbids skipping.`);
      process.exit(1);
    }
    console.log(message);
    process.exit(0);
    return;
  }
  console.error(error);
  process.exit(1);
});
