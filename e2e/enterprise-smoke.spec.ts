import { expect, test, type Locator, type Page, type TestInfo } from "@playwright/test";
import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import path from "node:path";
import printerAgentSigningService from "../backend/dist/services/printerAgentSigningService.js";
import localAgentProtocol from "../backend/dist/services/localAgentProtocol.js";
import prismaPackage from "../backend/node_modules/@prisma/client/index.js";
import { assertSafeTestDatabaseUrl } from "../backend/tests/helpers/testDbSafetyGuard.js";

import { E2E_LOCAL_AGENT_BUILD_VERSION, E2E_LOCAL_AGENT_PROTOCOL_VERSION, E2E_TRANSPORT_DIAGNOSTICS_VERSION,
  E2E_LOCAL_AGENT_CAPABILITIES, e2ePrinterIdentity, installLocalPrintAgentMock,
  refreshE2EPrinterHeartbeat, startE2ESignedConnectorSession } from "./print-connector-fixture";

const { buildPrinterAgentActionPayload, signPrinterAgentPayload } = printerAgentSigningService;

const env = {
  superAdminEmail: String(process.env.E2E_SUPERADMIN_EMAIL || "").trim(),
  superAdminPassword: String(process.env.E2E_SUPERADMIN_PASSWORD || "").trim(),
  licenseeAdminEmail: String(process.env.E2E_LICENSEE_ADMIN_EMAIL || "").trim(),
  licenseeAdminPassword: String(process.env.E2E_LICENSEE_ADMIN_PASSWORD || "").trim(),
  manufacturerEmail: String(process.env.E2E_MANUFACTURER_EMAIL || "").trim(),
  manufacturerPassword: String(process.env.E2E_MANUFACTURER_PASSWORD || "").trim(),
  manufacturerMfaBackupCodes: String(process.env.E2E_MANUFACTURER_MFA_BACKUP_CODES || "")
    .split(",")
    .map((code) => code.trim())
    .filter(Boolean),
  licenseeMfaBackupCodes: String(process.env.E2E_LICENSEE_ADMIN_MFA_BACKUP_CODES || "")
    .split(",").map((code) => code.trim()).filter(Boolean),
  superAdminMfaBackupCodes: String(process.env.E2E_SUPERADMIN_MFA_BACKUP_CODES || "")
    .split(",").map((code) => code.trim()).filter(Boolean),
  licenseeBatchQuery: String(process.env.E2E_LICENSEE_BATCH_QUERY || "").trim(),
  assignManufacturerName: String(process.env.E2E_ASSIGN_MANUFACTURER_NAME || "").trim(),
  assignQuantity: String(process.env.E2E_ASSIGN_QUANTITY || "1").trim(),
  manufacturerBatchQuery: String(process.env.E2E_MANUFACTURER_BATCH_QUERY || "").trim(),
  printerProfileName: String(process.env.E2E_PRINTER_PROFILE_NAME || "").trim(),
  printQuantity: String(process.env.E2E_PRINT_QUANTITY || "1").trim(),
  verifyCode: String(process.env.E2E_VERIFY_CODE || "").trim(),
  reportEmail:
    String(process.env.E2E_REPORT_EMAIL || "").trim() ||
    `qa+${Date.now()}@example.com`,
};

const missingEnv = (...values: Array<[string, string]>) =>
  values.filter(([, value]) => !value).map(([name]) => name);

const enterpriseSmokeRequired =
  Boolean(process.env.CI) ||
  String(process.env.E2E_REQUIRE_ENTERPRISE_SMOKE || "").trim().toLowerCase() === "true";
const explicitLocalSkipAllowed =
  !process.env.CI &&
  String(process.env.E2E_ALLOW_ENTERPRISE_SKIP || "").trim().toLowerCase() === "true";

const requireEnterpriseEnv = (...values: Array<[string, string]>) => {
  const missing = missingEnv(...values);
  if (missing.length === 0) return;

  const message = `Missing enterprise E2E env: ${missing.join(", ")}`;
  if (!enterpriseSmokeRequired && explicitLocalSkipAllowed) {
    test.skip(true, `Explicit local enterprise smoke skip: ${message}`);
    return;
  }

  throw new Error(
    `${message}. Seeded enterprise smoke credentials/data are required in CI; set E2E_ALLOW_ENTERPRISE_SKIP=true only for an intentional local-only skip.`
  );
};

const requireEnterpriseCondition = (condition: boolean, message: string) => {
  if (condition) return;
  if (!enterpriseSmokeRequired && explicitLocalSkipAllowed) {
    test.skip(true, `Explicit local enterprise smoke skip: ${message}`);
    return;
  }
  throw new Error(message);
};

const escapeRegExp = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const goto = async (page: Page, path: string) => {
  await page.goto(path, { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle", { timeout: 2_500 }).catch(() => undefined);
};

const backupCodeForRetry = (codes: string[], testInfo: TestInfo) =>
  codes[Math.min(testInfo.retry, Math.max(codes.length - 1, 0))] || "";

const login = async (page: Page, email: string, password: string, options: { mfaBackupCode?: string } = {}) => {
  await goto(page, "/login");
  await page.locator("#email").fill(email);
  await page.locator("#password").fill(password);
  await page.getByRole("button", { name: /^sign in$/i }).click();

  if (options.mfaBackupCode) {
    await page.waitForFunction(
      () => window.location.pathname !== "/login"
        || Array.from(document.querySelectorAll("button")).some((button) => /^backup code$/i.test(button.textContent?.trim() || "")),
      undefined,
      { timeout: 15_000 }
    );
    if (new URL(page.url()).pathname !== "/login") {
      await expect(page.locator("main")).toBeVisible({ timeout: 20_000 });
      return;
    }
    const backupCodeButton = page.getByRole("button", { name: /^backup code$/i });
    const stepUpDialog = page.getByRole("dialog", { name: /confirm admin verification/i });
    if (await backupCodeButton.isVisible()) {
      if (await stepUpDialog.isVisible()) {
        await stepUpDialog.getByRole("button", { name: /^backup code$/i }).click();
        await page.locator("#step-up-mfa-backup-code").fill(options.mfaBackupCode);
        await stepUpDialog.getByRole("button", { name: /^continue$/i }).click();
        await expect(stepUpDialog).toBeHidden({ timeout: 15_000 });
        await expect(page.locator("main")).toBeVisible({ timeout: 20_000 });
        return;
      }
      await backupCodeButton.click();
      await page.locator("#mfa-backup-code").fill(options.mfaBackupCode);
      await page.getByRole("button", { name: /^open secure session$/i }).click();
      await expect(page).toHaveURL(/\/dashboard$/, { timeout: 20_000 });
      await expect(page.locator("main")).toBeVisible({ timeout: 20_000 });
      return;
    }
    await expect(page.locator("main")).toBeVisible({ timeout: 20_000 });
    return;
  }

  await page.waitForFunction(
    () => !["/login", "/forgot-password", "/reset-password", "/accept-invite"].includes(window.location.pathname),
    undefined,
    { timeout: 60_000 }
  );
  await expect(page.locator("main")).toBeVisible({ timeout: 20_000 });
};

const closeAutoDetectedIssue = async (page: Page) => {
  const dialog = page.getByRole("dialog").filter({ hasText: "Auto-detected issue" }).first();
  if (!(await dialog.isVisible())) return false;
  await dialog.getByRole("button", { name: /^cancel$/i }).click();
  await expect(dialog).toBeHidden();
  return true;
};

const clickWithAutoDetectedIssueRetry = async (page: Page, target: Locator) => {
  let lastError: unknown;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await closeAutoDetectedIssue(page);
    try {
      await target.click({ timeout: 5_000 });
      return;
    } catch (error) {
      lastError = error;
      if (await closeAutoDetectedIssue(page)) continue;
      const stepUpDialog = page.getByRole("dialog", { name: /confirm admin verification/i });
      if (!(await stepUpDialog.isVisible())) throw error;
      await stepUpDialog.getByRole("button", { name: /^cancel$/i }).click();
    }
  }
  throw lastError;
};

const selectRadixOption = async (page: Page, triggerTestId: string, optionLabel: string) => {
  let lastError: unknown;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    await closeAutoDetectedIssue(page);
    try {
      await page.getByTestId(triggerTestId).click({ timeout: 5_000 });
      const option = page
        .locator('[role="option"]')
        .filter({ hasText: new RegExp(escapeRegExp(optionLabel), "i") })
        .first();
      await expect(option).toBeVisible({ timeout: 5_000 });
      await option.click({ timeout: 5_000 });
      return;
    } catch (error) {
      lastError = error;
      if (await closeAutoDetectedIssue(page)) continue;
      const stepUpDialog = page.getByRole("dialog", { name: /confirm admin verification/i });
      if (!(await stepUpDialog.isVisible())) throw error;
      await stepUpDialog.getByRole("button", { name: /^cancel$/i }).click();
    }
  }
  throw lastError;
};

const closeTransientDialogs = async (page: Page) => {
  await page.keyboard.press("Escape").catch(() => undefined);
  await expect(page.locator('[role="dialog"]')).toHaveCount(0, { timeout: 5_000 }).catch(() => undefined);
};

test.describe.serial("Enterprise smoke flows", () => {
  let capturedSupportTicketReference = "";
  let stopSignedConnectorSession: (() => void) | null = null;
  test.afterEach(() => { stopSignedConnectorSession?.(); stopSignedConnectorSession = null; });

  test("super admin login lands on the dashboard shell", async ({ page }, testInfo) => {
    requireEnterpriseEnv(
      ["E2E_SUPERADMIN_EMAIL", env.superAdminEmail],
      ["E2E_SUPERADMIN_PASSWORD", env.superAdminPassword],
      ["E2E_SUPERADMIN_MFA_BACKUP_CODES", env.superAdminMfaBackupCodes.join(",")]
    );

    await login(page, env.superAdminEmail, env.superAdminPassword, {
      mfaBackupCode: backupCodeForRetry(env.superAdminMfaBackupCodes, testInfo),
    });
    await expect(page).toHaveURL(/\/dashboard$/);
    await expect(page.locator("main")).toBeVisible();
  });

  test("licensee admin can allocate quantity from the batch workspace", async ({ page }, testInfo) => {
    requireEnterpriseEnv(
      ["E2E_LICENSEE_ADMIN_EMAIL", env.licenseeAdminEmail],
      ["E2E_LICENSEE_ADMIN_PASSWORD", env.licenseeAdminPassword],
      ["E2E_LICENSEE_ADMIN_MFA_BACKUP_CODES", env.licenseeMfaBackupCodes.join(",")],
      ["E2E_LICENSEE_BATCH_QUERY", env.licenseeBatchQuery],
      ["E2E_ASSIGN_MANUFACTURER_NAME", env.assignManufacturerName],
      ["E2E_ASSIGN_QUANTITY", env.assignQuantity]
    );
    requireEnterpriseCondition(env.licenseeMfaBackupCodes.length >= 2, "Licensee assignment requires two backup codes.");

    await login(page, env.licenseeAdminEmail, env.licenseeAdminPassword, {
      mfaBackupCode: backupCodeForRetry(env.licenseeMfaBackupCodes, testInfo),
    });
    await goto(page, "/batches");

    await expect(page.getByTestId("batches-search-input")).toBeVisible({ timeout: 30_000 });
    await page.getByTestId("batches-search-input").fill(env.licenseeBatchQuery);
    const openButtons = page.getByTestId("batch-workspace-open");
    await expect(openButtons.first()).toBeVisible();
    await openButtons.first().click();

    await expect(page.getByTestId("batch-workspace-dialog")).toBeVisible();
    const operations = page.getByTestId("batch-workspace-tab-operations");
    await operations.press("Enter");
    await expect(operations).toHaveAttribute("aria-selected", "true");
    await selectRadixOption(page, "batch-workspace-manufacturer-select", env.assignManufacturerName);
    const quantityInput = page.getByTestId("batch-workspace-assign-quantity");
    await quantityInput.fill(env.assignQuantity);
    await clickWithAutoDetectedIssueRetry(page, page.getByTestId("batch-workspace-assign-submit"));
    const stepUpDialog = page.getByRole("dialog", { name: /confirm admin verification/i });
    await expect
      .poll(async () => (await stepUpDialog.isVisible()) || (await quantityInput.inputValue()) === "")
      .toBe(true);
    if (await stepUpDialog.isVisible()) {
      await stepUpDialog.getByRole("button", { name: /^backup code$/i }).click();
      await page.locator("#step-up-mfa-backup-code").fill(env.licenseeMfaBackupCodes[1]);
      await stepUpDialog.getByRole("button", { name: /^continue$/i }).click();
      await expect(stepUpDialog).toBeHidden();
      await clickWithAutoDetectedIssueRetry(page, page.getByTestId("batch-workspace-assign-submit"));
    }
    await expect(quantityInput).toHaveValue("");
  });

  test("manufacturer can start a print job from the controlled print dialog", async ({ page }, testInfo) => {
    test.setTimeout(180_000);
    requireEnterpriseEnv(
      ["E2E_MANUFACTURER_EMAIL", env.manufacturerEmail],
      ["E2E_MANUFACTURER_PASSWORD", env.manufacturerPassword],
      ["E2E_MANUFACTURER_MFA_BACKUP_CODES", env.manufacturerMfaBackupCodes.join(",")],
      ["E2E_MANUFACTURER_BATCH_QUERY", env.manufacturerBatchQuery],
      ["E2E_PRINTER_PROFILE_NAME", env.printerProfileName],
      ["E2E_PRINT_QUANTITY", env.printQuantity]
    );

    await installLocalPrintAgentMock(page);
    // Allow the normal UI dismissal to persist for this isolated browser actor.
    await goto(page, "/login");
    await page.getByRole("button", { name: "Manage preferences" }).click();
    const cookiePreferences = page.getByRole("dialog", { name: "Cookie preferences" });
    await cookiePreferences.getByRole("switch", { name: "Functional preferences consent" }).setChecked(true);
    await cookiePreferences.getByRole("button", { name: "Save preferences" }).click();
    await expect(cookiePreferences).toBeHidden();
    await login(page, env.manufacturerEmail, env.manufacturerPassword, {
      mfaBackupCode: backupCodeForRetry(env.manufacturerMfaBackupCodes, testInfo),
    });
    const bootstrapStatus = await refreshE2EPrinterHeartbeat(page);
    const registrationId = String(bootstrapStatus.body?.data?.registrationId || "");
    expect(registrationId).toBeTruthy();
    const connector = await startE2ESignedConnectorSession(registrationId);
    stopSignedConnectorSession = connector.stop;
    await goto(page, "/batches");

    await expect(page.getByTestId("batches-search-input")).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => (await page.request.get("/api/auth/me")).status(), {
      timeout: 20_000, intervals: [500, 1000, 2000],
    }).toBe(200);
    const currentActor = await page.request.get("/api/auth/me");
    expect(currentActor.ok()).toBe(true);
    const actorPayload = await currentActor.json();
    expect(actorPayload.success).toBe(true);
    const actorId = actorPayload.data?.user?.id || actorPayload.data?.id;
    expect(actorId).toBeTruthy();
    const onboardingKey = await page.evaluate((userId) => {
      const deviceCookie = document.cookie.split(";").map(cookie => cookie.trim())
        .find(cookie => cookie.startsWith("aq_vid="));
      if (!deviceCookie) throw new Error("Printer onboarding device identity is missing");
      return `manufacturer-printer-onboarding:v1:${userId}:${decodeURIComponent(deviceCookie.slice("aq_vid=".length))}`;
    }, actorId);
    const printerOnboarding = page.getByRole("dialog", { name: "Set up printing on this computer" });
    // Only a persisted terminal marker proves the initialization hook settled.
    await expect(async () => {
      if (await page.evaluate(key => localStorage.getItem(key) === "shown", onboardingKey)
        && await printerOnboarding.isVisible()) {
        await printerOnboarding.getByRole("button", { name: "Close for now" }).click();
      }
      expect(await page.evaluate(key => localStorage.getItem(key), onboardingKey))
        .toMatch(/^(dismissed|completed)$/);
    }).toPass({ timeout: 20_000 });
    await expect(printerOnboarding).toBeHidden();
    await closeTransientDialogs(page);
    await expect(page.getByTestId("batches-search-input")).toBeVisible({ timeout: 30_000 });
    await page.getByTestId("batches-search-input").fill(env.manufacturerBatchQuery);
    const targetBatchRow = page.locator("tbody tr", { hasText: env.manufacturerBatchQuery }).first();
    await expect(targetBatchRow).toBeVisible({ timeout: 30_000 });
    const createPrintJobButton = targetBatchRow.getByTestId("manufacturer-create-print-job").first();
    await expect(createPrintJobButton).toBeVisible();
    const headerPrinting = page.getByRole("banner").getByRole("button", { name: "Printing Ready", exact: true });
    await expect(headerPrinting).toBeVisible({ timeout: 20_000 });
    await headerPrinting.click();
    const printingStatus = page.getByRole("dialog", { name: "Printing Status" });
    await expect(printingStatus.getByText("Ready", { exact: true }).first()).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(printingStatus).toBeHidden();
    await expect(headerPrinting).toBeFocused();
    await createPrintJobButton.click();

    await expect(page.getByTestId("create-print-job-dialog")).toBeVisible();
    await page.getByTestId("print-job-quantity-input").fill(env.printQuantity);
    await expect.poll(() => page.evaluate(async () => {
      const response = await fetch("/api/manufacturer/printer-agent/status", { credentials: "include", cache: "no-store" });
      const body = await response.json();
      return { productionReady: Boolean(response.ok && body.success && body.data?.eligibleForPrinting) };
    }), { timeout: 30_000 }).toEqual({ productionReady: true });
    const printerProfile = page.getByTestId("print-job-printer-profile");
    if (!(await printerProfile.isVisible().catch(() => false))) {
      await clickWithAutoDetectedIssueRetry(page, page.getByRole("button", { name: /refresh printers/i }));
    }
    await expect(printerProfile).toBeVisible({ timeout: 30_000 });
    await selectRadixOption(page, "print-job-printer-profile", env.printerProfileName);
    const printDialog = page.getByTestId("create-print-job-dialog");
    const startButton = page.getByTestId("print-job-start-button");
      await expect(printDialog).toContainText(/Printer ready/, { timeout: 30_000 });
      await expect(printDialog.getByText("Fresh", { exact: true })).toBeVisible();
      await expect(page.getByRole("button", { name: /relink saved printer/i })).toBeHidden();
      await expect(startButton).toBeEnabled({ timeout: 30_000 });
      const printCreated = page.waitForResponse((response) =>
        new URL(response.url()).pathname === "/api/manufacturer/print-jobs" &&
        response.request().method() === "POST"
      );
      await startButton.click();
      const creation = await printCreated;
      const creationError = creation.ok() ? null : await creation.json().catch(() => null);
      expect(creation.ok(), `Print creation returned HTTP ${creation.status()} (${creationError?.errorCode ?? creationError?.code ?? "no code"})`).toBe(true);

      await expect(printDialog).toBeHidden({ timeout: 30_000 });
      await expect(
        page.getByRole("heading", {
          name: /Printing in progress|Print did not start|Print needs attention|Print completed/,
        })
      ).toBeVisible({ timeout: 30_000 });
      await expect.poll(() => connector.spooledJobs.length, { timeout: 45_000 }).toBe(1);
      expect(connector.getSpoolFailure()).toBeNull();
      await expect.poll(async () => {
        const response = await page.request.get(`/api/manufacturer/print-jobs/${connector.spooledJobs[0]}`);
        if (!response.ok()) return `HTTP_${response.status()}`;
        const body = await response.json() as { data?: { status?: string; job?: { status?: string } } };
        return body.data?.job?.status || body.data?.status || "UNKNOWN";
      }, { timeout: 45_000 }).toBe("CONFIRMED");

      // A separate backend process must observe the same persisted authorization.
      const backendBUrl = "http://127.0.0.1:4011";
      let backendB = spawn("node", ["dist/index.js"], {
        cwd: path.resolve("backend"), env: { ...process.env, PORT: "4011", NODE_ENV: "test" }, stdio: "ignore",
      });
      let secondConnector: Awaited<ReturnType<typeof startE2ESignedConnectorSession>> | null = null;
      try {
        await expect.poll(async () => {
          if (backendB.exitCode !== null) return `EXIT_${backendB.exitCode}`;
          return (await fetch(`${backendBUrl}/health/ready`).catch(() => null))?.status || 0;
        }, { timeout: 30_000 }).toBe(200);
        await expect.poll(async () => {
          const response = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
          if (!response.ok()) return `HTTP_${response.status()}`;
          const body = await response.json() as { data?: { eligibleForPrinting?: boolean } };
          return body.data?.eligibleForPrinting === true;
        }, { timeout: 20_000 }).toBe(true);

        const cookies = await page.context().cookies(backendBUrl);
        const eventAbort = new AbortController();
        const eventResponse = await fetch(`${backendBUrl}/api/manufacturer/printer-agent/events`, {
          headers: { Cookie: cookies.map(({ name, value }) => `${name}=${value}`).join("; ") },
          signal: eventAbort.signal,
        });
        expect(eventResponse.status).toBe(200);
        const eventReader = eventResponse.body?.getReader();
        expect(eventReader).toBeDefined();
        let eventBuffer = "";
        const eventDecoder = new TextDecoder();
        const nextSnapshot = async (reason: string) => {
          const deadline = Date.now() + 30_000;
          while (Date.now() < deadline) {
            const delimiter = eventBuffer.indexOf("\n\n");
            if (delimiter >= 0) {
              const frame = eventBuffer.slice(0, delimiter);
              eventBuffer = eventBuffer.slice(delimiter + 2);
              const data = frame.split("\n").find((line) => line.startsWith("data: "))?.slice(6);
              if (!data) continue;
              const envelope = JSON.parse(data) as { type?: string; payload?: {
                reason?: string; status?: { eligibleForPrinting?: boolean } } };
              if (envelope.type === "snapshot" && envelope.payload?.reason === reason) return envelope.payload.status;
              continue;
            }
            const remaining = deadline - Date.now();
            let timeout: ReturnType<typeof setTimeout> | undefined;
            const read = await Promise.race([
              eventReader!.read(),
              new Promise<never>((_, reject) => { timeout = setTimeout(() => reject(new Error("Printer EventSource convergence timed out")), remaining); }),
            ]).finally(() => clearTimeout(timeout));
            if (read.done) throw new Error("Printer EventSource closed before convergence");
            eventBuffer += eventDecoder.decode(read.value, { stream: true });
          }
          throw new Error("Printer EventSource convergence timed out");
        };
        try {
          await nextSnapshot("initial");
          const convergenceStartedAt = Date.now();
          const changed = await nextSnapshot("changed");
          expect(changed?.eligibleForPrinting).toBe(true);
          const convergenceLatencyMs = Date.now() - convergenceStartedAt;
          console.info("isolated printer event convergence", { convergenceLatencyMs });
          expect(convergenceLatencyMs).toBeLessThan(30_000);
        } finally {
          eventAbort.abort();
          await eventReader?.cancel().catch(() => undefined);
        }

        secondConnector = await startE2ESignedConnectorSession(registrationId, backendBUrl);
        await expect(connector.heartbeat()).rejects.toThrow();
        await expect.poll(async () => {
          const response = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
          if (!response.ok()) return false;
          const body = await response.json() as { data?: { eligibleForPrinting?: boolean } };
          return body.data?.eligibleForPrinting === true;
        }, { timeout: 20_000 }).toBe(true);

        secondConnector.stop();
        secondConnector = null;
        await expect.poll(async () => {
          const response = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
          if (!response.ok()) return `HTTP_${response.status()}`;
          const body = await response.json() as { data?: { eligibleForPrinting?: boolean } };
          return body.data?.eligibleForPrinting === false;
        }, { timeout: 20_000 }).toBe(true);
        backendB.kill();
        await new Promise<void>((resolve) => backendB.once("exit", () => resolve()));
        backendB = spawn("node", ["dist/index.js"], {
          cwd: path.resolve("backend"), env: { ...process.env, PORT: "4011", NODE_ENV: "test" }, stdio: "ignore",
        });
        await expect.poll(async () => (await fetch(`${backendBUrl}/health/ready`).catch(() => null))?.status || 0,
          { timeout: 30_000 }).toBe(200);
        await expect(connector.heartbeat()).rejects.toThrow();
        const restartedStatus = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
        expect(restartedStatus.ok()).toBe(true);
        const restartedBody = await restartedStatus.json() as { data?: { eligibleForPrinting?: boolean } };
        expect(restartedBody.data?.eligibleForPrinting).toBe(false);
        secondConnector = await startE2ESignedConnectorSession(registrationId, backendBUrl);
        await expect.poll(async () => {
          const response = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
          if (!response.ok()) return false;
          const body = await response.json() as { data?: { eligibleForPrinting?: boolean } };
          return body.data?.eligibleForPrinting === true;
        }, { timeout: 20_000 }).toBe(true);
        const disposableDatabaseUrl = String(process.env.E2E_SEED_DATABASE_URL || "");
        assertSafeTestDatabaseUrl(disposableDatabaseUrl);
        const disposableDb = new prismaPackage.PrismaClient({ datasources: { db: { url: disposableDatabaseUrl } } });
        const revokedEventAbort = new AbortController();
        const revokedEventResponse = await fetch(`${backendBUrl}/api/manufacturer/printer-agent/events`, {
          headers: { Cookie: cookies.map(({ name, value }) => `${name}=${value}`).join("; ") },
          signal: revokedEventAbort.signal,
        });
        expect(revokedEventResponse.status).toBe(200);
        const revokedEventReader = revokedEventResponse.body?.getReader();
        expect(revokedEventReader).toBeDefined();
        await revokedEventReader!.read(); // Initial authorized snapshot.
        try {
          const revokedAt = Date.now();
          await disposableDb.printerRegistration.update({ where: { id: registrationId },
            data: { revokedAt: new Date(), trustStatus: "REVOKED" } });
          await expect(secondConnector.heartbeat()).rejects.toThrow();
          let revokedFrame = "";
          let revokedEventLatencyMs: number | null = null;
          const deadline = Date.now() + 30_000;
          while (Date.now() < deadline && revokedEventLatencyMs === null) {
            let timeout: ReturnType<typeof setTimeout> | undefined;
            const next = await Promise.race([
              revokedEventReader!.read(),
              new Promise<never>((_, reject) => { timeout = setTimeout(() => reject(new Error("Revoked printer event timed out")),
                Math.max(1, deadline - Date.now())); }),
            ]).finally(() => clearTimeout(timeout));
            if (next.done) throw new Error("Revoked printer EventSource closed");
            revokedFrame += new TextDecoder().decode(next.value);
            const frames = revokedFrame.split("\n\n");
            revokedFrame = frames.pop() || "";
            for (const frame of frames) {
              const data = frame.split("\n").find((line) => line.startsWith("data: "))?.slice(6);
              if (!data) continue;
              const envelope = JSON.parse(data) as { type?: string; payload?: { status?: { eligibleForPrinting?: boolean } } };
              if (envelope.type === "snapshot" && envelope.payload?.status?.eligibleForPrinting === false) {
                revokedEventLatencyMs = Date.now() - revokedAt;
                break;
              }
            }
          }
          expect(revokedEventLatencyMs).not.toBeNull();
          console.info("isolated revoked printer event convergence", { convergenceLatencyMs: revokedEventLatencyMs });
          await expect.poll(async () => {
            const response = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
            if (!response.ok()) return `HTTP_${response.status()}`;
            const body = await response.json() as { data?: { eligibleForPrinting?: boolean } };
            return body.data?.eligibleForPrinting === false;
          }, { timeout: 20_000 }).toBe(true);
          secondConnector.stop();
          secondConnector = null;
          backendB.kill();
          await new Promise<void>((resolve) => backendB.once("exit", () => resolve()));
          backendB = spawn("node", ["dist/index.js"], {
            cwd: path.resolve("backend"), env: { ...process.env, PORT: "4011", NODE_ENV: "test" }, stdio: "ignore",
          });
          await expect.poll(async () => (await fetch(`${backendBUrl}/health/ready`).catch(() => null))?.status || 0,
            { timeout: 30_000 }).toBe(200);
          const revokedAfterRestart = await page.request.get(`${backendBUrl}/api/manufacturer/printer-agent/status`);
          expect(revokedAfterRestart.ok()).toBe(true);
          const revokedBody = await revokedAfterRestart.json() as { data?: { eligibleForPrinting?: boolean } };
          expect(revokedBody.data?.eligibleForPrinting).toBe(false);
        } finally {
          revokedEventAbort.abort();
          await revokedEventReader?.cancel().catch(() => undefined);
          await disposableDb.$disconnect();
        }
      } finally {
        secondConnector?.stop();
        backendB.kill();
      }
  });

  test("public verify can submit a concern and return a support reference", async ({ page }) => {
    requireEnterpriseEnv(["E2E_VERIFY_CODE", env.verifyCode]);

    await goto(page, `/verify/${env.verifyCode}`);
    await page.locator("#otp-email").fill(env.reportEmail);
    const otpResponsePromise = page.waitForResponse(
      (response) => response.url().includes("/api/verify/auth/email-otp/request") && response.request().method() === "POST"
    );
    await page.getByRole("button", { name: /^send code$/i }).click();
    const otpResponse = await otpResponsePromise;
    const otpPayload = (await otpResponse.json().catch(() => ({}))) as {
      data?: { testOtp?: string | null };
    };
    const testOtp = String(otpPayload.data?.testOtp || "").trim();
    requireEnterpriseCondition(
      /^\d{6}$/.test(testOtp),
      "Customer verify OTP test handoff is missing. Set E2E_EXPOSE_CUSTOMER_OTP=true only in test environments."
    );
    await page.locator("#otp-code").fill(testOtp);
    await page.getByRole("button", { name: /verify and continue/i }).click();

    await expect(
      page.getByRole("heading", {
        name: /this garment matches a registered brand record|this scan needs brand review|mscqr could not match this qr label|we could not complete this verification/i,
      })
    ).toBeVisible({ timeout: 30_000 });
    await page.getByRole("button", { name: /report a concern/i }).click();
    await expect(page.getByRole("heading", { name: /report a concern/i })).toBeVisible();
    await page.getByTestId("verify-report-concern").click();

    const supportTicketReference = page.getByTestId("verify-report-support-ticket-raw");
    await expect(supportTicketReference).toBeVisible({ timeout: 30_000 });
    capturedSupportTicketReference = String(await supportTicketReference.textContent()).trim();
    expect(capturedSupportTicketReference).not.toBe("");
  });

  test("super admin can move the follow-up ticket and add a support note", async ({ page }, testInfo) => {
    requireEnterpriseEnv(
      ["E2E_SUPERADMIN_EMAIL", env.superAdminEmail],
      ["E2E_SUPERADMIN_PASSWORD", env.superAdminPassword],
      ["E2E_SUPERADMIN_MFA_BACKUP_CODES", env.superAdminMfaBackupCodes.join(",")]
    );
    requireEnterpriseCondition(
      Boolean(capturedSupportTicketReference),
      "Public verify flow did not capture a support reference."
    );
    requireEnterpriseCondition(env.superAdminMfaBackupCodes.length >= 2, "Support updates require two backup codes.");

    await login(page, env.superAdminEmail, env.superAdminPassword, {
      mfaBackupCode: backupCodeForRetry(env.superAdminMfaBackupCodes, testInfo),
    });
    await goto(page, "/support");

    await page.getByTestId("support-search-input").fill(capturedSupportTicketReference);
    await page.getByTestId("support-apply-filters").click();

    const ticketRows = page.getByTestId("support-ticket-row");
    await expect(ticketRows.first()).toBeVisible();
    await ticketRows.first().click();

    await selectRadixOption(page, "support-ticket-status", "In Progress");
    const waitForTicketSave = () =>
      page.waitForResponse(
        (response) =>
          response.request().method() === "PATCH" && /\/api\/support\/tickets\/[^/]+$/.test(response.url())
      );
    const initialSaveResponse = waitForTicketSave();
    await page.getByTestId("support-ticket-save").click();
    const saveResponse = await initialSaveResponse;
    if (saveResponse.status() === 428) {
      const stepUpDialog = page.getByRole("dialog", { name: /confirm admin verification/i });
      await expect(stepUpDialog).toBeVisible();
      await stepUpDialog.getByRole("button", { name: /^backup code$/i }).click();
      await page.locator("#step-up-mfa-backup-code").fill(env.superAdminMfaBackupCodes[1]);
      await stepUpDialog.getByRole("button", { name: /^continue$/i }).click();
      await expect(stepUpDialog).toBeHidden();
      const retriedSaveResponse = waitForTicketSave();
      await page.getByTestId("support-ticket-save").click();
      expect((await retriedSaveResponse).ok()).toBe(true);
    } else {
      expect(saveResponse.ok()).toBe(true);
    }

    const note = `Playwright smoke follow-up ${new Date().toISOString()}`;
    await page.getByTestId("support-ticket-message-input").fill(note);
    await page.getByTestId("support-ticket-message-submit").click();
    await expect(page.getByTestId("support-ticket-message-input")).toHaveValue("");
    await expect(page.getByText(note, { exact: true })).toBeVisible();
  });
});

test("QA-P0 signed diagnostic confirmation and lost confirmation preserve accounting and fence", async ({ page, baseURL, browser }, info) => {
  test.setTimeout(195_000);
  expect(baseURL).toBe("http://127.0.0.1:8080");
  const disposableUrl = String(process.env.E2E_SEED_DATABASE_URL || "");
  assertSafeTestDatabaseUrl(disposableUrl);
  const database = new prismaPackage.PrismaClient({ datasources: { db: { url: disposableUrl } } });
  let connector: Awaited<ReturnType<typeof startE2ESignedConnectorSession>> | undefined;
  const trace: Array<Record<string, unknown>> = [];
  const abortBeforeIntent = process.env.QA_P0_RUN_CONTROL === "protocol-abort-unsubmitted";
  const stopUi = ["stop-before-dispatch-ui", "stop-after-ack-ui"].includes(process.env.QA_P0_RUN_CONTROL || "");
  const stopRunThroughUi = async (jobId: string, reason: string) => {
    const active = page.getByRole("dialog", { name: "Printing in progress", exact: true });
    const stop = active.getByRole("button", { name: "Stop print run", exact: true });
    await expect(stop).toBeVisible({ timeout: 12000 });
    await stop.click();
    const dialog = page.getByRole("dialog", { name: "Stop print run", exact: true });
    await dialog.getByPlaceholder("Example: media jam after confirmed labels").fill(reason);
    const [stopped] = await Promise.all([
      page.waitForResponse(response => response.request().method() === "POST" &&
        new URL(response.url()).pathname === "/api/manufacturer/print-jobs/" + jobId + "/stop", { timeout: 20000 }),
      dialog.getByRole("button", { name: "Stop print run", exact: true }).click(),
    ]);
    await expect(dialog).toBeHidden();
    trace.push({ control: "STOP_UI", requestId: stopped.headers()["x-request-id"], status: stopped.status() });
    return { status: stopped.status() };
  };
  const api = async (path: string, method = "GET", data?: object, actorPage = page, requestKey?: string) => {
    const record = await actorPage.evaluate(async ({ path, method, data, requestKey }) => {
      const csrf = document.cookie.split(";").map((v) => v.trim()).find((v) => v.startsWith("aq_csrf="))?.slice(8);
      const response = await fetch(path, { method, credentials: "include", cache: "no-store",
        headers: { "content-type": "application/json", "x-idempotency-key": requestKey || crypto.randomUUID(),
          ...(csrf ? { "x-csrf-token": decodeURIComponent(csrf) } : {}) },
        ...(data ? { body: JSON.stringify(data) } : {}) });
      const payload = await response.json().catch(() => null);
      return { status: response.status, requestId: response.headers.get("x-request-id"), payload };
    }, { path, method, data, requestKey });
    trace.push({ method, path, status: record.status, requestId: record.requestId,
      outcome: record.payload?.data?.outcome, error: record.payload?.error, code: record.payload?.code });
    return record;
  };
  const signInForScope = async (actorPage: Page, email: string, password: string, backupCode?: string) => {
    if (process.env.QA_P0_OBSERVER_LOGIN !== "true") {
      await login(actorPage, email, password, { mfaBackupCode: backupCode });
      return;
    }
    await actorPage.goto("/api/health/live");
    const status = await actorPage.evaluate(async ({ email, password }) => {
      const response = await fetch("/api/auth/login", { method: "POST", credentials: "include",
        headers: { "content-type": "application/json" }, body: JSON.stringify({ email, password }) });
      return response.status;
    }, { email, password });
    expect(status).toBe(200);
    expect((await api("/api/auth/me", "GET", undefined, actorPage)).status).toBe(200);
  };
  try {
    await signInForScope(page, env.manufacturerEmail, env.manufacturerPassword);
    await expect.poll(async () => (await api("/api/auth/me")).status).toBe(200);
    page.on("response", response => {
      if (new URL(response.url()).pathname !== "/api/manufacturer/printer-agent/heartbeat") return;
      trace.push({ method: "POST", path: "/api/manufacturer/printer-agent/heartbeat",
        status: response.status(), requestId: response.headers()["x-request-id"] });
    });
    const status = await refreshE2EPrinterHeartbeat(page);
    const registrationId = String(status.body?.data?.registrationId || "");
    expect(registrationId).not.toBe("");
    const printer = await database.printer.findFirstOrThrow({ where: {
      printerRegistrationId: registrationId, nativePrinterId: "e2e-local-printer", isActive: true,
    }, select: { id: true, licenseeId: true } });
    const qrBefore = await database.qRCode.count({ where: { licenseeId: printer.licenseeId! } });
    const rejectsRetirement = process.env.QA_P0_RUN_CONTROL === "post-ack-retirement-reject-ui";
    const retirementUi = rejectsRetirement || process.env.QA_P0_RUN_CONTROL === "post-ack-retirement-ui";
    const disconnectAfterAck = process.env.QA_P0_RUN_CONTROL === "disconnect-post-ack";
    const afterAcknowledgement = retirementUi || disconnectAfterAck ||
      ["post-ack", "stop-after-ack-ui"].includes(process.env.QA_P0_RUN_CONTROL || "");
    const transport: NonNullable<Parameters<typeof startE2ESignedConnectorSession>[2]> = {
      confirmed: true, productionConfirmed: !process.env.QA_P0_RETIRE_DECISION && !afterAcknowledgement,
      disconnectAfterAck, abortBeforeIntent, onEvidence: evidence => trace.push(evidence),
    };
    connector = await startE2ESignedConnectorSession(registrationId, undefined, transport);
    const path = "/api/manufacturer/printers/" + printer.id + "/test-label";
    const readDiagnostic = async () => {
      const current = await database.printer.findUniqueOrThrow({ where: { id: printer.id }, select: { metadata: true } });
      const item = (current.metadata as Record<string, any> | null)?.pendingLocalAgentTestLabel;
      return item ? { id: item.testJobId, status: item.status, claimed: Boolean(item.claimedAt),
        acked: Boolean(item.ackedAt), confirmed: Boolean(item.confirmedAt) } : null;
    };

    if (process.env.QA_P0_RUN_CONTROL === "readiness-ineligible-surfaces") {
      const assertReadiness = async (state: string, explanation: RegExp, connected: boolean, reason: RegExp, timeout = 10_000) => {
        trace.push({ state, stage: "backend" });
        const getStatus = () => api("/api/manufacturer/printer-agent/status");
        await expect.poll(async () => {
          const status = await getStatus();
          expect(status.status).toBe(200);
          return [status.payload?.data?.connected, status.payload?.data?.eligibleForPrinting, status.payload?.data?.trustReason];
        }, { timeout, intervals: [300, 1_000, 2_000] }).toEqual([connected, false, expect.stringMatching(reason)]);

        trace.push({ state, stage: "header" });
        await page.goto("/batches", { waitUntil: "domcontentloaded", timeout: 12000 });
        const header = page.locator('button[aria-label^="Printing Needs "]');
        const onboarding = page.getByRole("dialog", { name: "Set up printing on this computer" });
        await expect(header.or(onboarding).first()).toBeVisible();
        if (await onboarding.isVisible()) await onboarding.getByRole("button", { name: "Close for now" }).click();
        await header.click({ timeout: 8000 });
        const modal = page.getByRole("dialog", { name: "Printing status" });
        await expect(modal.getByText(explanation).first()).toBeVisible();
        await page.keyboard.press("Escape");

        trace.push({ state, stage: "print dialog" });
        const batch = page.getByRole("row").filter({ hasText: env.manufacturerBatchQuery }).first();
        const open = batch.getByTestId("manufacturer-create-print-job");
        await expect(open).toBeVisible({ timeout: 12000 });
        await expect(open).toBeEnabled();
        await open.click({ timeout: 8000 });
        const start = page.getByTestId("create-print-job-dialog");
        await expect(start.getByText(explanation).first()).toBeVisible();
        await expect(start.getByTestId("print-job-start-button")).toBeDisabled();

        trace.push({ state, stage: "printer setup" });
        await page.goto("/printer-setup", { waitUntil: "domcontentloaded", timeout: 12000 });
        await expect(page.getByText(explanation).first()).toBeVisible();
        trace.push({ state, connected, eligibleForPrinting: false,
          surfaces: ["global header", "Batches", "Start Print Run", "printer setup"] });
      };
      connector.stopAutomaticHeartbeat();
      await installLocalPrintAgentMock(page);
      await connector.heartbeat({ online: false });
      await assertReadiness("OFFLINE", /Printer is not eligible for secure printing/, true, /Selected printer health is unavailable/);
      await connector.heartbeat();
      await assertReadiness("STALE", /Printer verification expired/, false, /heartbeat is stale/i, 48_000);
      connector.stop();
      await assertReadiness("DISCONNECTED", /Persistent session is not connected/, false, /Persistent printer session is disconnected/);
      expect(connector.spooledJobs).toHaveLength(0);
      return;
    }

    expect((await api(path, "POST")).status).toBe(200);
    await connector.heartbeat();
    const assertConfirmed = (status: string | undefined) => expect(status).toBe("CONFIRMED");
    await expect.poll(async () => (await readDiagnostic())?.status, { timeout: 15_000 }).toBe("CONFIRMED");
    const settled = await readDiagnostic();
    assertConfirmed(settled?.status);
    expect(() => assertConfirmed("ACKED")).toThrow();
    trace.push({ settled, negativeControl: "ACKED fixture rejected by the confirmation assertion" });
    const projectedStatus = async () => {
      const response = await page.request.get("/api/manufacturer/printer-agent/status");
      expect(response.status()).toBe(200);
      return (await response.json()).data;
    };
    await expect.poll(projectedStatus).toMatchObject({ eligibleForPrinting: true, diagnosticRecoveryRequired: false });
    expect(await database.qRCode.count({ where: { licenseeId: printer.licenseeId! } })).toBe(qrBefore);

    if (process.env.QA_P0_PRINT_TUPLE_SERIES === "true") {
      connector.stopAutomaticHeartbeat();
      const brandPage = await browser.newPage({ baseURL });
      try {
        await signInForScope(brandPage, env.licenseeAdminEmail, env.licenseeAdminPassword, env.licenseeMfaBackupCodes[0]);
        const root = await database.batch.findFirstOrThrow({ where: { name: env.licenseeBatchQuery, licenseeId: printer.licenseeId! } });
        const maker = await database.user.findUniqueOrThrow({ where: { email: env.manufacturerEmail }, select: { id: true } });
        const cases = process.env.QA_TEMPORAL_CASES?.split(",") || [];
        const execute = async (scenario?: string) => {
          const name = "QA bounded tuple " + randomUUID();
          const assignment = await api("/api/qr/batches/" + root.id + "/assign-manufacturer", "POST",
            { manufacturerId: maker.id, name, quantity: 1 }, brandPage);
          expect(assignment.status).toBe(200);
          const batch = await database.batch.findFirstOrThrow({ where: { name, manufacturerId: maker.id }, select: { id: true } });
          const started = await api("/api/manufacturer/print-jobs", "POST", { printerId: printer.id, batchId: batch.id, quantity: 1 });
          const jobs = await database.printJob.count({ where: { batchId: batch.id } });
          const items = await database.printItem.count({ where: { printSession: { batchId: batch.id } } });
          const allocated = await database.qRCode.count({ where: { batchId: batch.id, status: "ALLOCATED", printJobId: null } });
          const result = { scenario, status: started.status, requestId: started.requestId, jobs, items, allocated };
          trace.push(result);
          if (started.status === 201) {
            expect(jobs).toBe(1);
            expect(items).toBe(1);
            expect(allocated).toBe(0);
          } else {
            expect(jobs).toBe(0);
            expect(items).toBe(0);
            expect(allocated).toBe(1);
          }
          return result;
        };
        const outcomes = [];
        if (cases.length === 0) {
          for (let attempt = 0; attempt < 6; attempt += 1) {
            const result = await execute();
            outcomes.push(result);
            if (result.status === 429 || result.status === 401) break;
          }
        } else {
          for (const scenario of cases.filter((name) => !name.startsWith("concurrent"))) {
            outcomes.push(await execute(scenario));
          }
          const concurrent = cases.filter((name) => name.startsWith("concurrent"));
          outcomes.push(...await Promise.all(concurrent.map(execute)));
        }
        trace.push({ tupleSeries: outcomes, spooled: connector.spooledJobs.length });
        expect(connector.spooledJobs).toEqual([]);
      } finally {
        await brandPage.close();
      }
      return;
    }

    if (process.env.QA_P0_PRINT_POSITIVE === "true") {
      if (Boolean(process.env.QA_P0_RUN_CONTROL)) connector.stopAutomaticHeartbeat();
      const brandPage = await browser.newPage({ baseURL });
      let allocatedBatchId = "";
      const allocationName = "QA-serial-" + randomUUID();
      const continuationRun = process.env.QA_P0_RUN_CONTROL === "continue";
      const allocationCount = continuationRun || rejectsRetirement ? 2 : 1;
      try {
        await signInForScope(brandPage, env.licenseeAdminEmail, env.licenseeAdminPassword, env.licenseeMfaBackupCodes[0]);
        const rootBatch = await database.batch.findFirstOrThrow({
          where: { name: env.licenseeBatchQuery, licenseeId: printer.licenseeId! },
          select: { id: true },
        });
        const maker = await database.user.findUniqueOrThrow({
          where: { email: env.manufacturerEmail }, select: { id: true },
        });
        const assigned = await api("/api/qr/batches/" + rootBatch.id + "/assign-manufacturer", "POST",
          { manufacturerId: maker.id, quantity: allocationCount, name: allocationName }, brandPage);
        expect([200, 201]).toContain(assigned.status);
        const child = await database.batch.findFirstOrThrow({
          where: { name: allocationName, manufacturerId: maker.id, licenseeId: printer.licenseeId! },
          select: { id: true, startCode: true, endCode: true, totalCodes: true },
        });
        allocatedBatchId = child.id;
        const assertQuantity = (quantity: number) => expect(quantity).toBe(allocationCount);
        assertQuantity(child.totalCodes);
        expect(() => assertQuantity(allocationCount + 1)).toThrow();
        if (allocationCount === 1) expect(child.startCode).toBe(child.endCode);
        else expect(child.startCode).not.toBe(child.endCode);
        trace.push({ allocated: child, negativeControl: "one extra identity rejected by the assertion" });
      } finally {
        await brandPage.close();
      }

      if (process.env.QA_P0_RUN_CONTROL === "duplicate-create") {
        const createPath = "/api/manufacturer/print-jobs";
        const request = { printerId: printer.id, batchId: allocatedBatchId, quantity: 1 };
        const requestKey = randomUUID();
        const first = await api(createPath, "POST", request, page, requestKey);
        expect(first.status).toBe(201);
        const originalId = first.payload?.data?.printJobId || first.payload?.data?.job?.id;
        expect(typeof originalId).toBe("string");
        const replay = await api(createPath, "POST", request, page, requestKey);
        expect(replay.status).toBe(201);
        expect(replay.payload?.data?.printJobId || replay.payload?.data?.job?.id).toBe(originalId);
        const jobs = await database.printJob.findMany({
          where: { batchId: allocatedBatchId }, select: { id: true, itemCount: true },
        });
        const identityCount = await database.printItem.count({ where: { printSession: { printJobId: originalId } } });
        const issuedCount = await database.printItem.count({ where: { printSession: { printJobId: originalId }, dispatchedAt: { not: null } } });
        const auditCount = await database.auditLog.count({ where: { entityId: originalId, action: "PRINT_JOB_CREATED" } });
        expect(jobs).toEqual([{ id: originalId, itemCount: 1 }]);
        expect(identityCount).toBe(1);
        expect(issuedCount).toBe(0);
        expect(auditCount).toBe(1);
        expect(connector.spooledJobs.length).toBe(0);
        trace.push({ duplicateCreate: true, jobs: jobs.length, identityCount, auditCount, issuedCount, spoolSubmissions: connector.spooledJobs.length });
        return;
      }

      if (process.env.QA_P0_RUN_CONTROL === "disconnect-queued") {
        const created = await api("/api/manufacturer/print-jobs", "POST", {
          printerId: printer.id, batchId: allocatedBatchId, quantity: 1,
        });
        expect(created.status).toBe(201);
        const job = String(created.payload?.data?.printJobId || created.payload?.data?.job?.id || "");
        expect(job).not.toBe("");
        connector.stop();
        const read = () => api("/api/manufacturer/printer-agent/status", "GET");
        let disconnected = false;
        await expect.poll(async () => {
          const response = await read();
          disconnected = response.status === 200 && response.payload?.data?.eligibleForPrinting === false;
          return disconnected;
        }, { timeout: 10_000 }).toBe(true);
        const persisted = await database.printJob.findUniqueOrThrow({ where: { id: job }, select: { status: true } });
        const dispatches = await database.printItem.count({ where: { printSession: { printJobId: job }, dispatchedAt: { not: null } } });
        expect(persisted.status).toBe("PENDING");
        expect(dispatches).toBe(0);
        expect(connector.spooledJobs.length).toBe(0);
        trace.push({ queuedDisconnect: true, persistedStatus: persisted.status, executionIneligible: disconnected,
          dispatches, spoolSubmissions: connector.spooledJobs.length });
        return;
      }
      const retirementDecision = process.env.QA_P0_RETIRE_DECISION;
      const seedUncertainAttempt = process.env.QA_P0_SEEDED_UNCERTAIN === "true";
      let jobId = "";
      if (seedUncertainAttempt) {
        expect(["APPROVE", "REJECT"]).toContain(retirementDecision);
        jobId = randomUUID();
        await database.$transaction(async (tx) => {
          const qr = await tx.qRCode.findFirstOrThrow({ where: { batchId: allocatedBatchId, status: "ALLOCATED" },
            select: { id: true, code: true } });
          const actor = await tx.user.findUniqueOrThrow({ where: { email: env.manufacturerEmail }, select: { id: true } });
          // Establish the same uncertain-attempt prerequisite as the existing PostgreSQL retirement fixture.
          await tx.printJob.create({ data: { id: jobId, batchId: allocatedBatchId, manufacturerId: actor.id,
            printerId: printer.id, status: "STOPPED", pipelineState: "NEEDS_OPERATOR_ACTION", printMode: "LOCAL_AGENT",
            quantity: 1, itemCount: 1 } });
          const session = await tx.printSession.create({ data: { printJobId: jobId, batchId: allocatedBatchId,
            manufacturerId: actor.id, printerId: printer.id, printerRegistrationId: registrationId, status: "STOPPED",
            totalItems: 1, issuedItems: 1 } });
          await tx.qRCode.update({ where: { id: qr.id }, data: { printJobId: jobId, status: "ACTIVATED" } });
          const now = new Date();
          await tx.printItem.create({ data: { printSessionId: session.id, qrCodeId: qr.id, code: qr.code,
            state: "ISSUED", pipelineState: "NEEDS_OPERATOR_ACTION", issuedAt: now, dispatchedAt: now,
            dispatchMetadata: { attemptId: randomUUID(), payloadHash: createHash("sha256").update(qr.id).digest("hex"),
              dispatchEvidenceVersion: 1 } } });
        });
        trace.push({ jobId, prerequisite: "seeded uncertain attempt only; retirement via HTTP" });
      } else if (stopUi) {
        await installLocalPrintAgentMock(page);
        const preferences = page.getByRole("button", { name: "Manage preferences" });
        if (await preferences.isVisible()) {
          await preferences.click();
          const dialog = page.getByRole("dialog", { name: "Cookie preferences" });
          await dialog.getByRole("switch", { name: "Functional preferences consent" }).setChecked(true);
          await dialog.getByRole("button", { name: "Save preferences" }).click();
        }
        await page.goto("/batches");
        await closeTransientDialogs(page);
        await page.locator("tbody tr", { hasText: allocationName }).getByTestId("manufacturer-create-print-job").click();
        const dialog = page.getByTestId("create-print-job-dialog");
        await dialog.getByTestId("print-job-quantity-input").fill("1");
        const [created] = await Promise.all([
          page.waitForResponse(response => response.request().method() === "POST" &&
            new URL(response.url()).pathname === "/api/manufacturer/print-jobs", { timeout: 20000 }),
          dialog.getByTestId("print-job-start-button").click(),
        ]);
        expect(created.status()).toBe(201);
        const payload = await created.json();
        jobId = String(payload?.data?.printJobId || payload?.data?.job?.id || "");
        trace.push({ control: "START_UI", requestId: created.headers()["x-request-id"], status: created.status() });
      } else {
        const created = await api("/api/manufacturer/print-jobs", "POST", {
          printerId: printer.id, batchId: allocatedBatchId, quantity: 1,
        });
        expect(created.status).toBe(201);
        jobId = String(created.payload?.data?.printJobId || created.payload?.data?.job?.id || "");
      }
      expect(jobId).not.toBe("");
      if (abortBeforeIntent) {
        const work = () => database.printItem.findFirstOrThrow({ where: { printSession: { printJobId: jobId } },
          select: { id: true, state: true, dispatchedAt: true, agentAckedAt: true, printConfirmedAt: true,
            events: { select: { eventType: true, nextState: true } } } });
        const queued = await work();
        const body = { agentId: e2ePrinterIdentity.agentId, deviceFingerprint: e2ePrinterIdentity.deviceFingerprint,
          printerId: "e2e-local-printer", nonce: randomUUID(), issuedAt: new Date().toISOString() };
        const signature = signPrinterAgentPayload(e2ePrinterIdentity.privateKeyPem,
          buildPrinterAgentActionPayload({ ...body, action: "claim" }));
        const claimPath = "/api/printer-agent/local/claim";
        const origin = process.env.VITE_API_PROXY_TARGET;
        expect(origin).toBe("http://127.0.0.1:4000");
        const claim = await fetch(origin + claimPath, { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...body, signature, selectedPrinterId: body.printerId, agentVersion: E2E_LOCAL_AGENT_BUILD_VERSION,
            buildVersion: E2E_LOCAL_AGENT_BUILD_VERSION, protocolVersion: E2E_LOCAL_AGENT_PROTOCOL_VERSION,
            transportDiagnosticsVersion: E2E_TRANSPORT_DIAGNOSTICS_VERSION, capabilities: E2E_LOCAL_AGENT_CAPABILITIES }),
          signal: AbortSignal.timeout(5000) });
        const rejectedClaim = await claim.json();
        trace.push({ method: "POST", path: claimPath, status: claim.status, requestId: claim.headers.get("x-request-id"),
          code: rejectedClaim.code, queuedItem: queued.id });
        expect.soft(claim.status).toBe(409);
        expect.soft(rejectedClaim.code).toBe(localAgentProtocol.PRINTER_SESSION_REQUIRED_CODE);
        expect.soft(await work()).toEqual(queued);
        await connector.heartbeat();
        const abortPath = "/api/printer-agent/local/abort-unsubmitted";
        await expect.poll(() => trace.find(entry => entry.path === abortPath)?.status, { timeout: 15_000 }).toBe(200);
        const aborted = await work();
        expect(aborted.id).toBe(queued.id);
        expect(aborted.agentAckedAt).toBeNull();
        expect(aborted.printConfirmedAt).toBeNull();
        expect(connector.spooledJobs).toHaveLength(0);
        trace.push({ abortedBeforeIntent: true, originalItem: aborted, spoolSubmissions: connector.spooledJobs.length });
        return;
      }
      if (afterAcknowledgement) {
        const readItem = () => database.printItem.findFirstOrThrow({
          where: { printSession: { printJobId: jobId } },
          select: { id: true, qrCodeId: true, state: true, agentAckedAt: true, deviceJobRef: true,
            printConfirmedAt: true, pipelineState: true, qrCode: { select: {
              status: true, printedAt: true, customerVerifiableAt: true,
            } } },
        });
        await connector.heartbeat();
        await expect.poll(async () => Boolean((await readItem()).agentAckedAt), { timeout: 18_000 }).toBe(true);
        await expect.poll(() => connector!.spooledJobs.length, { timeout: 10_000 }).toBe(1);
        const acknowledged = await readItem();
        trace.push({ acknowledged, simulatedSpool: connector.spooledJobs.length });
        expect(acknowledged.printConfirmedAt).toBeNull();
        if (disconnectAfterAck) {
          expect(acknowledged.state).toBe("AGENT_ACKED");
          const attempts = () => database.printItemEvent.findMany({ where: { printItemId: acknowledged.id },
            select: { eventType: true, nextState: true }, orderBy: { createdAt: "asc" } });
          const originalEvents = await attempts();
          const spool = connector.spooledJobs;
          connector.stop();
          await expect.poll(async () => {
            const readiness = await api("/api/manufacturer/printer-agent/status");
            return [readiness.payload?.data?.connected, readiness.payload?.data?.eligibleForPrinting];
          }, { timeout: 15_000 }).toEqual([false, false]);
          const disconnectedItem = await readItem();
          expect(disconnectedItem).toEqual(acknowledged);
          expect(await attempts()).toEqual(originalEvents);
          expect(originalEvents.filter(event => event.eventType === "AGENT_ACKED")).toHaveLength(1);
          expect(acknowledged.qrCode.customerVerifiableAt).toBeNull();
          connector = await startE2ESignedConnectorSession(registrationId, undefined, transport);
          await connector.heartbeat();
          expect(await readItem()).toEqual(acknowledged);
          expect(await attempts()).toEqual(originalEvents);
          expect(spool).toHaveLength(1);
          expect(connector.spooledJobs).toHaveLength(0);
          trace.push({ disconnectedAfterAcknowledgement: true, reconnected: true, persistedItem: disconnectedItem,
            originalEvents, spoolBeforeDisconnect: spool.length, additionalSpool: connector.spooledJobs.length });
          return;
        }
        const target = "/api/manufacturer/print-jobs/" + jobId;
        const stopReason = "Operator stops acknowledged synthetic run with no confirmation";
        if (stopUi) {
          const prior = await api(target);
          expect(prior.status).toBe(200);
          expect(prior.payload?.data?.job?.status).not.toBe("STOPPED");
        }
        const stopped = stopUi ? await stopRunThroughUi(jobId, stopReason)
          : await api(target + "/stop", "POST", { reason: stopReason });
        const dbJob = await database.printJob.findUniqueOrThrow({ where: { id: jobId },
          select: { status: true, pipelineState: true, printSession: { select: { status: true, confirmedItems: true } } } });
        const stoppedItem = await readItem();
        const audit = await database.auditLog.findMany({
          where: { entityId: jobId, action: "PRINT_JOB_STOP" }, select: { action: true, userId: true },
        });
        trace.push({ stoppedJob: dbJob, stoppedItem, audit });
        expect(stopped.status).toBe(200);
        expect(dbJob).toMatchObject({ status: "STOPPED", pipelineState: "NEEDS_OPERATOR_ACTION",
          printSession: { status: "STOPPED", confirmedItems: 0 } });
        expect(stoppedItem.id).toBe(acknowledged.id);
        expect(stoppedItem.agentAckedAt).toEqual(acknowledged.agentAckedAt);
        expect(stoppedItem).toMatchObject({ printConfirmedAt: null, qrCode: {
          status: "ACTIVATED", printedAt: null, customerVerifiableAt: null,
        } });
        expect(audit).toEqual([{ action: "PRINT_JOB_STOP", userId: expect.any(String) }]);
        await page.reload({ waitUntil: "domcontentloaded" });
        const actual = await api(target);
        expect(actual.status).toBe(200);
        expect(actual.payload?.data?.job).toMatchObject({ status: "STOPPED", pipelineState: "NEEDS_OPERATOR_ACTION" });
        const historyPath = "/api/manufacturer/batches/" + allocatedBatchId + "/history?licenseeId=" + printer.licenseeId;
        const history = await api(historyPath);
        trace.push({ batchHistory: { status: history.status, requestId: history.requestId,
          events: history.payload?.data?.events?.map((event: { action: string }) => event.action) } });
        expect.soft(history.status).toBe(200);
        expect.soft(history.payload?.data?.events).toEqual(expect.arrayContaining([
          expect.objectContaining({ action: "PRINT_JOB_STOP" }),
        ]));
        if (stopUi) return;
        const retirementPath = target + "/retirement";
        const eligibility = await api(retirementPath);
        trace.push({ retirementEligibility: eligibility.payload?.data?.map((entry: { status: string; canRequest: boolean }) =>
          ({ status: entry.status, canRequest: entry.canRequest })) });
        expect(eligibility.status).toBe(200);
        expect(eligibility.payload?.data).toEqual([expect.objectContaining({ itemId: stoppedItem.id, canRequest: true })]);
        const requestReason = "No completion after acknowledgement in isolated operator scenario";
        const workspacePath = "/batches?tab=reissue&batchId=" + allocatedBatchId;
        const respondUsingUi = async (actorPage: Page, action: "REQUEST" | "APPROVE" | "REJECT", reason: string) => {
          await actorPage.goto(workspacePath, { waitUntil: "domcontentloaded" });
          const workspace = actorPage.getByTestId("batch-workspace-dialog");
          await expect(workspace).toBeVisible({ timeout: 15_000 });
          const operations = workspace.getByTestId("batch-workspace-tab-operations");
          if (await operations.isVisible()) await operations.click();
          if (action === "REQUEST") {
            await workspace.getByRole("button", { name: /Stopped prints/ }).click();
            await workspace.getByRole("button", { name: "View details" }).click();
          } else {
            await workspace.getByRole("button", { name: "Review retirement requests" }).click();
          }
          const panel = actorPage.locator("details").filter({ hasText: "Retire affected labels" });
          await panel.getByText("Retire affected labels", { exact: true }).click();
          await panel.getByRole("textbox", { name: "Reason" }).fill(reason);
          const pending = actorPage.waitForResponse(result => result.request().method() === "POST" &&
            new URL(result.url()).pathname === retirementPath);
          const button = { REQUEST: "Request retirement", APPROVE: "Approve retirement", REJECT: "Reject" }[action];
          const outcome = { REQUEST: /Awaiting licensee decision/, APPROVE: /· Retired/, REJECT: /· Rejected/ }[action];
          await panel.getByRole("button", { name: button, exact: true }).click();
          const response = await pending;
          await expect(panel.getByText(outcome)).toBeVisible();
          const receipt = { status: response.status(), requestId: response.headers()["x-request-id"], payload: await response.json() };
          trace.push({ retirementUi: action, status: receipt.status, requestId: receipt.requestId });
          return receipt;
        };
        const request = retirementUi
          ? await respondUsingUi(page, "REQUEST", requestReason)
          : await api(retirementPath, "POST", { action: "REQUEST", itemId: stoppedItem.id, reason: requestReason });
        expect(request.status).toBe(200);
        expect(request.payload?.data?.status).toBe("PENDING");
        if (rejectsRetirement) await page.goto("/api/health/live");
        const checker = await browser.newPage({ baseURL });
        try {
          await signInForScope(checker, env.licenseeAdminEmail, env.licenseeAdminPassword, env.licenseeMfaBackupCodes[1]);
          const checkerReason = "Independent Licensee reviews a live interrupted synthetic run";
          const decisionStatus = rejectsRetirement ? "REJECTED" : "EXECUTED";
          const approved = retirementUi
            ? await respondUsingUi(checker, rejectsRetirement ? "REJECT" : "APPROVE", checkerReason)
            : await api(retirementPath, "POST", { action: "APPROVE", itemId: stoppedItem.id, reason: checkerReason }, checker);
          const resolution = await database.sensitiveActionApproval.findUniqueOrThrow({
            where: { id: request.payload?.data?.id }, select: { status: true, requestedByUserId: true, reviewedByUserId: true },
          });
          const retired = await readItem();
          trace.push({ retirement: resolution, retired });
          expect(approved.status).toBe(200);
          expect(resolution.status).toBe(decisionStatus);
          expect(resolution.reviewedByUserId).toEqual(expect.any(String));
          expect(resolution.reviewedByUserId).not.toBe(resolution.requestedByUserId);
          expect(retired.qrCode).toMatchObject({
            status: rejectsRetirement ? "ACTIVATED" : "BLOCKED", printedAt: null, customerVerifiableAt: null,
          });
          if (rejectsRetirement) {
            expect(retired).toMatchObject({ id: stoppedItem.id, state: "FROZEN", printConfirmedAt: null });
            expect(await database.auditLog.count({
              where: { entityId: jobId, action: "PRINT_QR_RETIREMENT_REJECT", userId: resolution.reviewedByUserId,
                licenseeId: printer.licenseeId },
            })).toBe(1);
            expect(await database.qRCode.count({
              where: { batchId: allocatedBatchId, id: { not: retired.qrCodeId }, status: "ALLOCATED", printJobId: null },
            })).toBe(1);
          }
          expect(connector.spooledJobs).toEqual([jobId]);
          if (rejectsRetirement) {
            await checker.goto("/api/health/live");
            await page.goto(workspacePath, { waitUntil: "domcontentloaded" });
          } else {
            await page.reload({ waitUntil: "domcontentloaded" });
          }
          expect((await api(retirementPath)).payload?.data).toEqual([expect.objectContaining({
            itemId: stoppedItem.id, status: decisionStatus,
          })]);
          if (rejectsRetirement) {
            const batchList = await api("/api/qr/batches");
            expect(batchList.status).toBe(200);
            const row = batchList.payload?.data?.find((batch: { id: string }) => batch.id === allocatedBatchId);
            expect(row?.printAccounting).toMatchObject({
              totalAllocated: 2, confirmedPrinted: 0, available: 1, awaitingRecovery: 1,
            });
            expect(connector.spooledJobs).toEqual([jobId]);
          }

        } finally {
          await checker.close();
        }
        return;
      }
      if (retirementDecision === "APPROVE" || retirementDecision === "REJECT") {
        if (!seedUncertainAttempt) await connector.heartbeat();
        await expect.poll(async () => (await database.printJob.findUnique({
          where: { id: jobId }, select: { pipelineState: true },
        }))?.pipelineState, { timeout: 20_000 }).toBe("NEEDS_OPERATOR_ACTION");
        const item = await database.printItem.findFirstOrThrow({ where: { printSession: { printJobId: jobId } },
          select: { id: true, qrCodeId: true, dispatchedAt: true, printConfirmedAt: true } });
        expect(item.dispatchedAt).not.toBeNull();
        expect(item.printConfirmedAt).toBeNull();
        const path = "/api/manufacturer/print-jobs/" + jobId + "/retirement";
        const requestBody = { action: "REQUEST", itemId: item.id, reason: "QA synthetic outcome cannot be confirmed" };
        const eligibility = await api(path);
        expect(eligibility.payload?.data).toEqual([expect.objectContaining({ itemId: item.id, canRequest: true })]);
        const requested = await api(path, "POST", requestBody);
        expect(requested.status).toBe(200);
        expect(requested.payload?.data?.status).toBe("PENDING");
        const retirementRegression = process.env.QA_P0_RETIREMENT_REGRESSION === "true";
        if (retirementRegression) {
          const duplicate = await api(path, "POST", requestBody);
          expect(duplicate.status).toBe(200);
          expect(duplicate.payload?.data).toMatchObject({
            id: requested.payload.data.id, status: "PENDING", idempotent: true,
          });
        }
        expect((await api(path, "POST", { ...requestBody, action: "APPROVE" })).status).toBe(403);
        const checker = await browser.newPage({ baseURL });
        try {
          await signInForScope(checker, env.licenseeAdminEmail, env.licenseeAdminPassword, env.licenseeMfaBackupCodes[1]);
          const review = await api(path, "GET", undefined, checker);
          expect(review.payload?.data).toEqual([expect.objectContaining({
            itemId: item.id, status: "PENDING", canApprove: true, canReject: true,
          })]);
          const decision = { ...requestBody, action: retirementDecision, reason: "QA independent checker disposition" };
          const decisions = () => api(path, "POST", decision, checker);
          const responses = retirementRegression ? await Promise.all([decisions(), decisions()]) : [await decisions()];
          const resolution = responses.find(result => result.payload?.data?.idempotent === false) ?? responses[0];
          if (process.env.QA_P0_RETIREMENT_STALE_REQUEST_ONLY === "true") {
            const staleRequest = await api(path, "POST", requestBody);
            const records = await database.sensitiveActionApproval.findMany({
              where: { entityId: item.id, actionKey: "PRINT_QR_RETIREMENT" },
              select: { id: true, status: true },
            });
            const audits = await database.auditLog.count({ where: { entityId: jobId, action: "PRINT_QR_RETIREMENT_REQUEST" } });
            trace.push({ staleMakerRequest: { status: staleRequest.status, requestId: staleRequest.requestId,
              response: staleRequest.payload?.data, approvalCount: records.length, requestAuditCount: audits } });
            expect(staleRequest.status).toBe(200);
            expect(staleRequest.payload?.data).toMatchObject({
              id: requested.payload.data.id, status: "EXECUTED", idempotent: true,
            });
            expect(records).toEqual([{ id: requested.payload.data.id, status: "EXECUTED" }]);
            expect(audits).toBe(1);
          }
          if (retirementRegression) {
            const stale = await api(path, "POST", { ...requestBody, action: "REJECT",
              reason: "QA reviewer uses stale pending decision" }, checker);
            const events = await database.auditLog.findMany({
              where: { entityId: jobId, action: { in: ["PRINT_QR_RETIREMENT_REQUEST", "PRINT_QR_RETIREMENT_APPROVE", "PRINT_QR_RETIREMENT_REJECT"] } },
              select: { action: true },
            });
            trace.push({ retirementRegression: { requestId: requested.requestId, decisions: responses.map(result => ({
              status: result.status, requestId: result.requestId, idempotent: result.payload?.data?.idempotent,
            })), stale: { status: stale.status, requestId: stale.requestId }, actions: events.map(event => event.action).sort() } });
            expect.soft(responses.map(result => result.status)).toEqual([200, 200]);
            expect.soft(responses.map(result => result.payload?.data?.idempotent).sort()).toEqual([false, true]);
            expect.soft(responses.map(result => result.payload?.data?.id)).toEqual([requested.payload.data.id, requested.payload.data.id]);
            expect.soft(stale.status).toBe(409);
            expect.soft(events.map(event => event.action).sort()).toEqual(["PRINT_QR_RETIREMENT_APPROVE", "PRINT_QR_RETIREMENT_REQUEST"]);
          }
          expect(resolution.status).toBe(200);
          const terminal = retirementDecision === "APPROVE" ? "EXECUTED" : "REJECTED";
          expect(resolution.payload?.data?.status).toBe(terminal);
          const approval = await database.sensitiveActionApproval.findUniqueOrThrow({
            where: { id: requested.payload?.data?.id }, select: {
              status: true, requestedByUserId: true, reviewedByUserId: true, executedByUserId: true,
            },
          });
          expect(approval.status).toBe(terminal);
          expect(approval.reviewedByUserId).toBeTruthy();
          expect(approval.reviewedByUserId).not.toBe(approval.requestedByUserId);
          const qr = await database.qRCode.findUniqueOrThrow({
            where: { id: item.qrCodeId }, select: { status: true, printedAt: true, customerVerifiableAt: true },
          });
          expect(qr.status).toBe(retirementDecision === "APPROVE" ? "BLOCKED" : "ACTIVATED");
          expect(qr.printedAt).toBeNull();
          expect(qr.customerVerifiableAt).toBeNull();
          await page.reload();
          const refreshed = await api(path);
          expect(refreshed.payload?.data).toEqual([expect.objectContaining({ itemId: item.id, status: terminal })]);
          trace.push({ retirementDecision, jobId, itemId: item.id, approval, qr });
        } finally {
          await checker.close();
        }
        return;
      }
      if (Boolean(process.env.QA_P0_RUN_CONTROL)) {
        const target = "/api/manufacturer/print-jobs/" + jobId;
        const readState = async () => database.printJob.findUniqueOrThrow({
          where: { id: jobId }, select: { status: true, pipelineState: true, printSession: { select: {
            status: true, issuedItems: true, confirmedItems: true,
            items: { select: { qrCodeId: true, state: true, printConfirmedAt: true, qrCode: { select: { status: true } } } },
          } } },
        });
        const wrongActor = await browser.newPage({ baseURL });
        try {
          await wrongActor.goto("/login");
          const denial = await api(target + "/stop", "POST", { reason: "Unauthenticated run control fixture" }, wrongActor);
          expect(denial.status).toBe(401);
        } finally {
          await wrongActor.close();
        }
        expect((await readState()).printSession?.issuedItems).toBe(0);
        if (!stopUi) {
          expect((await api(target + "/pause", "POST", { reason: "QA operator pauses queued work" })).status).toBe(200);
          await expect.poll(async () => (await readState()).status).toBe("PAUSED");
        }
        if (["resume", "consumer", "signed-consumer"].includes(process.env.QA_P0_RUN_CONTROL || "")) {
          const cachedPaused = await api(target);
          expect(cachedPaused.payload?.data?.job?.status).toBe("PAUSED");
          const resume = await api(target + "/resume", "POST", {});
          expect(resume.status).toBe(200);
          const resumeState = { status: "SENT", pipelineState: "RESUME_PENDING" };
          expect(resume.payload?.data?.job).toMatchObject(resumeState);
          expect(await readState()).toMatchObject({ ...resumeState, printSession: { status: "RESUME_PENDING" } });
          expect((await api(target)).payload?.data?.job).toMatchObject(resumeState);
          await page.reload({ waitUntil: "domcontentloaded" });
          expect((await api(target)).payload?.data?.job).toMatchObject(resumeState);
          expect(connector.spooledJobs).toEqual([]);
          await page.evaluate(async ({ url, jobId }) => {
            await new Promise<void>((resolve, reject) => {
              const stream = new EventSource(url);
              const deadline = window.setTimeout(() => { stream.close(); reject(new Error("Print job snapshot timed out")); }, 5000);
              stream.addEventListener("realtime", event => {
                const envelope = JSON.parse(event.data);
                if (envelope.payload?.printJobId !== jobId) return;
                if (envelope.type === "snapshot") {
                  window.clearTimeout(deadline);
                  resolve();
                }
                if (envelope.type === "label_confirmed" || envelope.type === "chunk_confirmed") {
                  document.documentElement.dataset.qaConfirmedPrintJob = jobId;
                  stream.close();
                }
              });
            });
          }, { url: target + "/events", jobId });
          await connector.heartbeat();
          await expect(page.locator("html")).toHaveAttribute("data-qa-confirmed-print-job", jobId, { timeout: 20_000 });
          expect((await readState()).status).toBe("CONFIRMED");
          const resumed = await readState();
          expect(resumed.printSession?.confirmedItems).toBe(1);
          expect(connector.spooledJobs).toEqual([jobId]);
          expect((await api(target)).payload?.data?.job?.status).toBe("CONFIRMED");
          await page.reload({ waitUntil: "domcontentloaded" });
          expect((await api(target)).payload?.data?.job?.status).toBe("CONFIRMED");
          trace.push({ resumed, spooled: connector.spooledJobs.length });
          if (process.env.QA_P0_RUN_CONTROL === "signed-consumer") {
            const qrCodeId = resumed.printSession!.items[0].qrCodeId;
            const qr = await database.qRCode.findUniqueOrThrow({ where: { id: qrCodeId },
              select: { customerVerifiableAt: true, displayCode: true } });
            expect(qr.customerVerifiableAt).not.toBeNull();
            const history = await api(target);
            expect(history.status).toBe(200);
            const run = history.payload?.data?.job?.runSummary || history.payload?.data?.runSummary;
            const creation = await database.auditLog.findFirstOrThrow({
              where: { entityId: jobId, action: "PRINT_JOB_CREATED", licenseeId: printer.licenseeId! },
              select: { userId: true },
            });
            expect(run.operator?.id).toBe(creation.userId);
            expect(run.serialRange).toEqual({ kind: "singleton", startCode: qr.displayCode, endCode: qr.displayCode });
            const [labelUrl] = connector.capturedScanLinks;
            expect(Boolean(labelUrl), "the spool emitted a QR scan path").toBe(true);
            const url = new URL(labelUrl);
            expect(url.origin).toBe(baseURL);
            expect(url.pathname).toBe("/scan");
            expect(Boolean(url.searchParams.get("t")), "the label carries signed identity").toBe(true);
            const consumer = await browser.newPage({ baseURL });
            try {
              const check = consumer.waitForResponse(response => new URL(response.url()).pathname === "/api/scan");
              await consumer.goto(url.pathname + url.search).catch(() => { throw new Error("local signed scan navigation failed"); });
              const response = await check;
              const body = await response.json();
              trace.push({ signedConsumer: { qrCodeId, status: response.status(),
                requestId: response.headers()["x-request-id"], outcome: body?.data?.publicStatus ?? null,
                authenticity: body?.data?.isAuthentic ?? null } });
              expect(response.status()).toBe(200);
              expect(body?.success).toBe(true);
              expect(body?.data?.publicStatus).toBe("verified");
              expect(body?.data?.isAuthentic).toBe(true);
              await expect(consumer.getByText(/verification summary/i).first()).toBeVisible();
            } finally {
              await consumer.close();
            }
          }
          if (process.env.QA_P0_RUN_CONTROL === "consumer") {
            const { code: exactCode, ...qr } = await database.qRCode.findUniqueOrThrow({ where: { id: resumed.printSession!.items[0].qrCodeId },
              select: { id: true, code: true, displayCode: true, status: true, customerVerifiableAt: true } });
            expect(Boolean(exactCode)).toBe(true);
            const consumer = await browser.newPage({ baseURL });
            try {
              const code = encodeURIComponent(exactCode);
              const result = consumer.waitForResponse(response => new URL(response.url()).pathname === "/api/verify/" + code);
              await consumer.goto("/verify/" + code);
              const response = await result;
              const readback = await response.json();
              trace.push({ qr, consumer: { http: response.status(), requestId: response.headers()["x-request-id"],
                publicStatus: readback?.data?.publicStatus, authentic: readback?.data?.isAuthentic } });
              expect(response.status()).toBe(200);
              expect(readback?.success).toBe(true);
              const status = qr.customerVerifiableAt ? "verified" : "not_ready";
              expect(readback?.data?.publicStatus).toBe(status);
              expect(readback?.data?.isAuthentic).toBe(Boolean(qr.customerVerifiableAt));
              if (qr.customerVerifiableAt) await expect(consumer.getByText(/verification summary/i).first()).toBeVisible();
              else await expect(consumer.getByText(/not (yet )?ready|activation pending/i).first()).toBeVisible();
            } finally {
              await consumer.close();
            }
          }
          return;
        }
        const stopReason = "QA operator stops before dispatch";
        const response = stopUi ? await stopRunThroughUi(jobId, stopReason)
          : await api(target + "/stop", "POST", { reason: stopReason });
        expect(response.status).toBe(200);
        const stopped = await readState();
        expect(stopped.status).toBe("STOPPED");
        expect(stopped.printSession?.status).toBe("STOPPED");
        expect(stopped.printSession?.issuedItems).toBe(0);
        expect(stopped.printSession?.confirmedItems).toBe(0);
        expect(connector.spooledJobs).toEqual([]);
        const repeated = await api(target + "/stop", "POST", { reason: "QA operator stops before dispatch" });
        expect(repeated.status).toBe(200);
        expect(repeated.payload?.meta?.idempotent).toBe(true);
        await page.reload();
        await expect.poll(async () => (await api(target)).status).toBe(200);
        const events = await database.auditLog.findMany({
          where: { entityId: jobId, action: { in: ["PRINT_JOB_PAUSE", "PRINT_JOB_STOP"] } },
          select: { userId: true, action: true },
        });
        expect(events.map(event => event.action).sort()).toEqual(
          stopUi ? ["PRINT_JOB_STOP"] : ["PRINT_JOB_PAUSE", "PRINT_JOB_STOP"]
        );
        expect(new Set(events.map(event => event.userId)).size).toBe(1);
        trace.push({ jobId, stopped, events, spooled: connector.spooledJobs.length });
        const followThrough = process.env.QA_P0_RUN_CONTROL === "reissue-followthrough";
        if (process.env.QA_P0_RUN_CONTROL === "reissue" || followThrough) {
          const request = await api(target + "/reissue-request", "POST", {
            reason: "QA recovery of safely stopped original identity", quantity: 1,
          });
          expect(request.status).toBe(201);
          const requestId = request.payload?.data?.id;
          expect(requestId).toEqual(expect.any(String));
          const reissue = "/api/manufacturer/print-reissue-requests/" + requestId;
          const note = { decisionNote: "QA independent synthetic evidence review" };
          if (followThrough) {
            const pending = await api("/api/manufacturer/print-reissue-requests?status=PENDING");
            trace.push({ populatedReissue: { requestId: pending.requestId, count: pending.payload?.data?.length } });
            expect(pending.status).toBe(200);
            expect(pending.payload?.data).toEqual([expect.objectContaining({
              id: requestId, status: "PENDING", originalPrintJobId: jobId, replacementPrintJobId: null,
            })]);
          } else {
            expect.soft((await api(reissue + "/approve", "POST", note)).status).toBe(403);
          }
          expect((await database.printReissueRequest.findUniqueOrThrow({
            where: { id: requestId }, select: { status: true },
          })).status).toBe("PENDING");
          const licensee = await browser.newPage({ baseURL });
          const admin = await browser.newPage({ baseURL });
          try {
            await signInForScope(licensee, env.licenseeAdminEmail, env.licenseeAdminPassword, env.licenseeMfaBackupCodes[1]);
            expect((await api(reissue + "/approve", "POST", note, licensee)).status).toBe(200);
            const readRequest = () => database.printReissueRequest.findUniqueOrThrow({ where: { id: requestId },
              select: { status: true, targetApproverRole: true, originalPrintJobId: true,
                replacementPrintJobId: true, requestedByUserId: true, approvedByUserId: true } });
            const forwarded = await readRequest();
            expect(forwarded.status).toBe("PENDING");
            expect(forwarded.targetApproverRole).toBe("SUPER_ADMIN");
            expect((await api("/api/manufacturer/print-reissue-requests?status=PENDING")).payload?.data).toContainEqual(
              expect.objectContaining({ id: requestId, status: "PENDING", targetApproverRole: "SUPER_ADMIN" })
            );
            await login(admin, env.superAdminEmail, env.superAdminPassword, {
              mfaBackupCode: env.superAdminMfaBackupCodes[0],
            });
            expect((await api(reissue + "/approve", "POST", note, admin)).status).toBe(200);
            expect((await readRequest()).status).toBe("APPROVED");
            expect((await api("/api/manufacturer/print-reissue-requests?status=APPROVED")).payload?.data).toContainEqual(
              expect.objectContaining({ id: requestId, status: "APPROVED", replacementPrintJobId: null })
            );
            if (followThrough) {
              expect((await api("/api/auth/step-up/password", "POST", { currentPassword: env.manufacturerPassword })).status).toBe(200);
            }
            const queued = await api(reissue + "/print", "POST", {});
            expect(queued.status).toBe(201);
            const result = await readRequest();
            expect(result.status).toBe("EXECUTED");
            expect(result.originalPrintJobId).toBe(jobId);
            expect(result.replacementPrintJobId).toEqual(expect.any(String));
            expect(result.approvedByUserId).not.toBe(result.requestedByUserId);
            expect((await api("/api/manufacturer/print-reissue-requests?status=EXECUTED")).payload?.data).toContainEqual(
              expect.objectContaining({
                id: requestId, status: "EXECUTED", originalPrintJobId: jobId, replacementPrintJobId: result.replacementPrintJobId,
              })
            );
            await connector.heartbeat();
            await expect.poll(async () => (await database.printJob.findUnique({
              where: { id: result.replacementPrintJobId! }, select: { status: true },
            }))?.status, { timeout: 20_000 }).toBe("CONFIRMED");
            const replacement = await database.printItem.findFirstOrThrow({
              where: { printSession: { printJobId: result.replacementPrintJobId! } },
              select: { qrCodeId: true, state: true },
            });
            expect(replacement.qrCodeId).toBe(stopped.printSession?.items[0]?.qrCodeId);
            expect(replacement.state).toBe("PRINT_CONFIRMED");
            expect(connector.spooledJobs).toEqual([result.replacementPrintJobId]);
            expect(await database.qRCode.count({ where: { batchId: allocatedBatchId } })).toBe(1);
            trace.push({ reissue: result, replacement, inventoryCount: 1 });
            if (followThrough) {
              await page.reload({ waitUntil: "domcontentloaded" });
              const executed = await api("/api/manufacturer/print-reissue-requests?status=EXECUTED");
              expect(executed.status).toBe(200);
              expect(executed.payload?.data).toEqual([expect.objectContaining({
                id: requestId, status: "EXECUTED", originalPrintJobId: jobId,
                replacementPrintJobId: result.replacementPrintJobId,
              })]);
            }
          } finally {
            await licensee.close();
            await admin.close();
          }
        }
        if (continuationRun) {
          const second = await api("/api/manufacturer/print-jobs", "POST", {
            printerId: printer.id, batchId: allocatedBatchId, quantity: 1,
          });
          expect(second.status).toBe(201);
          const secondId = second.payload?.data?.printJobId;
          expect(secondId).not.toBe(jobId);
          await connector.heartbeat();
          await expect.poll(async () => (await database.printJob.findUnique({
            where: { id: secondId }, select: { status: true },
          }))?.status, { timeout: 20_000 }).toBe("CONFIRMED");
          const item = await database.printItem.findFirstOrThrow({ where: { printSession: { printJobId: secondId } },
            select: { qrCodeId: true, state: true, printConfirmedAt: true } });
          expect(item.qrCodeId).not.toBe(stopped.printSession?.items[0]?.qrCodeId);
          expect(item.state).toBe("PRINT_CONFIRMED");
          expect(connector.spooledJobs).toEqual([secondId]);
          trace.push({ secondId, secondItem: item, spooled: connector.spooledJobs.length });
        }
        return;
      }
      await connector.heartbeat();
      await expect.poll(async () => (await database.printJob.findUnique({
        where: { id: jobId }, select: { status: true },
      }))?.status, { timeout: 30_000 }).toBe("CONFIRMED");
      const item = await database.printItem.findFirstOrThrow({
        where: { printSession: { printJobId: jobId } },
        select: { qrCodeId: true, state: true, printConfirmedAt: true, qrCode: { select: { displayCode: true, status: true } } },
      });
      expect(item.printConfirmedAt).not.toBeNull();
      expect(item.qrCode.status).toBe("PRINTED");
      expect(connector.spooledJobs).toEqual([jobId]);
      const audit = await database.auditLog.findFirst({
        where: { entityId: jobId, action: "PRINT_JOB_CREATED", licenseeId: printer.licenseeId! },
        select: { id: true, userId: true },
      });
      expect(audit?.userId).toBeTruthy();
      const projection = await api("/api/manufacturer/print-jobs/" + jobId);
      expect(projection.status).toBe(200);
      const summary = projection.payload?.data?.job?.runSummary || projection.payload?.data?.runSummary;
      trace.push({ jobId, item, creationAudit: audit, summary: { operator: summary?.operator ?? null,
        serialRange: summary?.serialRange ?? null, confirmedCount: summary?.confirmedCount ?? null } });
      await page.goto("/batches");
      await expect(page.getByTestId("batches-search-input")).toBeVisible();
      expect(item.qrCode.displayCode).toBeTruthy();
      const { code: exactCode } = await database.qRCode.findUniqueOrThrow({
        where: { id: item.qrCodeId }, select: { code: true },
      });
      const consumer = await browser.newPage({ baseURL });
      try {
        const code = encodeURIComponent(exactCode);
        const verifyPath = "/api/verify/" + code;
        const lookup = consumer.waitForResponse((response) => new URL(response.url()).pathname === verifyPath);
        await consumer.goto("/verify/" + code);
        const verification = await lookup;
        const payload = await verification.json();
        trace.push({ consumerRoute: "/verify/:displayCode", labelId: item.qrCodeId, status: verification.status(),
          requestId: verification.headers()["x-request-id"], success: payload?.success ?? null,
          outcome: payload?.data?.publicOutcome ?? null, authenticity: payload?.data?.isAuthentic ?? null });
        expect.soft(verification.status()).toBe(200);
        expect.soft(payload?.success).toBe(true);
        await expect.soft(consumer.getByText(/Verification summary/i).first()).toBeVisible({ timeout: 8000 });
        await expect.soft(consumer.locator("body")).not.toContainText(/could not match|not found|invalid qr/i);
      } finally {
        await consumer.close();
      }
      expect.soft(summary?.operator, "the authenticated original actor must be attributed").not.toBeNull();
      expect.soft(summary?.serialRange?.startCode, "the only printed identity is also the range start").toBe(item.qrCode.displayCode);
      expect.soft(summary?.serialRange?.endCode, "the only printed identity is also the range end").toBe(item.qrCode.displayCode);
      return;
    }
    let settleOriginalDiagnostic!: (confirmed: boolean) => void;
    const delayedCompletion = new Promise<boolean>(resolve => { settleOriginalDiagnostic = resolve; });
    transport.waitForDiagnosticCompletion = () => delayedCompletion;
    expect((await api(path, "POST")).status).toBe(200);
    await connector.heartbeat();
    await expect.poll(async () => (await readDiagnostic())?.status, { timeout: 15_000 }).toBe("ACKED");
    const uncertain = await readDiagnostic();
    expect(uncertain?.id).not.toBe(settled?.id);
    expect(uncertain?.confirmed).toBe(false);
    await connector.heartbeat();
    expect(connector.getSpoolFailure()).toBeNull();
    const another = await api(path, "POST");
    expect(another.status).toBe(409);
    expect(another.payload?.code).toBe("DIAGNOSTIC_RECONCILIATION_REQUIRED");
    expect(await readDiagnostic()).toEqual(uncertain);
    await expect.poll(projectedStatus).toMatchObject({ eligibleForPrinting: false, diagnosticRecoveryRequired: true });
    expect(trace.filter(row => "diagnosticSubmission" in row)).toEqual([
      { diagnosticSubmission: settled?.id }, { diagnosticSubmission: uncertain?.id },
    ]);
    expect(await database.qRCode.count({ where: { licenseeId: printer.licenseeId! } })).toBe(qrBefore);
    trace.push({ uncertain, qrBefore, qrAfter: qrBefore });
    await installLocalPrintAgentMock(page);
    await page.goto("/batches");
    const headerStatus = page.getByRole("button", { name: "Printing Needs help", exact: true });
    const onboarding = page.getByRole("dialog", { name: "Set up printing on this computer" });
    await expect(headerStatus.or(onboarding).first()).toBeVisible({ timeout: 15000 });
    if (await onboarding.isVisible()) await onboarding.getByRole("button", { name: "Close for now" }).click();
    await expect(headerStatus).toBeVisible({ timeout: 15000 });
    await headerStatus.click();
    const printerStatusDialog = page.getByRole("dialog", { name: "Printing status" });
    await expect(printerStatusDialog.getByText("Printer diagnostic recovery required.").first()).toBeVisible();
    await page.keyboard.press("Escape");

    const batch = page.getByRole("row").filter({ hasText: env.manufacturerBatchQuery }).first();
    await batch.getByTestId("manufacturer-create-print-job").click();
    const startDialog = page.getByTestId("create-print-job-dialog");
    await expect(startDialog.getByText("Printer diagnostic recovery required.").first()).toBeVisible();
    await expect(startDialog.getByTestId("print-job-start-button")).toBeDisabled();

    await page.goto("/printer-setup");
    await expect(page.getByText("Printer diagnostic recovery required.").first()).toBeVisible();
    trace.push({ diagnosticFenceSurfaces: ["header", "batches", "start-print-run", "printer-setup"] });
    settleOriginalDiagnostic(true);
    await expect.poll(readDiagnostic).toEqual({ ...uncertain, status: "CONFIRMED", confirmed: true });
    await expect.poll(projectedStatus).toMatchObject({ eligibleForPrinting: true, diagnosticRecoveryRequired: false });
    expect(trace.filter(row => "diagnosticSubmission" in row)).toHaveLength(2);
    trace.push({ settledOriginalDiagnostic: await readDiagnostic() });
  } finally {
    connector?.stop();
    await info.attach("business-boundary.json", { contentType: "application/json", body: JSON.stringify(trace) });
    await database.$disconnect();
  }
});
