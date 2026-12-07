import { describe, expect, it } from "vitest";

import { buildSecurePrintReadiness } from "@/lib/secure-printer-readiness";

describe("secure printer readiness", () => {
  it("returns a fail-closed projection during initial loading and when the printer projection is absent", () => {
    expect(buildSecurePrintReadiness({ trustReason: "Checking current printer verification." })).toMatchObject({
      ready: false, reasonCode: "VERIFICATION_PENDING",
    });
    expect(buildSecurePrintReadiness(null)).toMatchObject({ ready: false, reasonCode: "HELPER_OFFLINE" });
    expect(buildSecurePrintReadiness(undefined)).toMatchObject({ ready: false, reasonCode: "HELPER_OFFLINE" });
  });

  it("blocks a healthy local connector while the previous diagnostic outcome is unresolved", () => {
    const healthy = { connected: true, trusted: true, eligibleForPrinting: true, connectionClass: "TRUSTED" };
    expect(buildSecurePrintReadiness({ ...healthy, diagnosticRecoveryRequired: true })).toMatchObject({
      ready: false, reasonCode: "DIAGNOSTIC_RECOVERY_REQUIRED", canRetry: false,
    });
    expect(buildSecurePrintReadiness({ ...healthy, diagnosticRecoveryRequired: false }).ready).toBe(true);
  });

  it.each([
    [{ connected: false }, "HELPER_OFFLINE"],
    [{ connected: false, persistentSessionRequired: true, persistentSessionCapable: true,
      persistentSessionDisconnected: true }, "SECURE_SESSION_MISSING"],
    [{ stale: true }, "VERIFICATION_EXPIRED"],
    [{ eligibleForPrinting: false }, "PRINTER_NOT_ELIGIBLE"],
  ] as const)("blocks an ineligible printer when transport state is %j", (state, reasonCode) => {
    expect(buildSecurePrintReadiness({
      connected: true, trusted: true, eligibleForPrinting: true, stale: false, ...state,
    })).toMatchObject({ ready: false, reasonCode });
  });

  it.each(["connectorUpdateRequired", "persistentSessionUpdateRequired"] as const)("does not show ready when backend reports %s", (flag) => {
    const readiness = buildSecurePrintReadiness({ connected: true, trusted: true, eligibleForPrinting: true,
      securePrinterSession: true, freshHelperHeartbeat: true, helperConnection: true, eligiblePrinter: true,
      stale: false, connectionClass: "TRUSTED", [flag]: true });
    expect(readiness).toMatchObject({ ready: false, reasonCode: "CONNECTOR_UPDATE_REQUIRED" });
  });

  it("shows an actionable persistent-session connector update state", () => {
    const readiness = buildSecurePrintReadiness({
      connected: true,
      trusted: false,
      eligibleForPrinting: false,
      stale: false,
      compatibilityMode: false,
      connectionClass: "BLOCKED",
      buildVersion: "2026.6.16",
      persistentSessionRequired: true,
      persistentSessionCapable: false,
      persistentSessionMinimumBuildVersion: "2026.6.26",
      persistentSessionUpdateRequired: true,
    });

    expect(readiness.ready).toBe(false);
    expect(readiness.reasonCode).toBe("CONNECTOR_UPDATE_REQUIRED");
    expect(readiness.summary).toBe("MSCQR Connector update required.");
    expect(readiness.detail).toContain("Update MSCQR Connector to use persistent print session mode.");
    expect(readiness.detail).toContain("Required 2026.6.26");
    expect(readiness.detail).toContain("detected 2026.6.16");
    expect(readiness.detail).not.toContain("Refresh printer helper before starting this print run");
  });

  it("blocks production readiness when the persistent session is disconnected", () => {
    const readiness = buildSecurePrintReadiness({
      connected: false,
      trusted: false,
      eligibleForPrinting: false,
      stale: false,
      compatibilityMode: false,
      connectionClass: "BLOCKED",
      buildVersion: "2026.6.26",
      persistentSessionRequired: true,
      persistentSessionCapable: true,
      persistentSessionDisconnected: true,
      selectedPrinterName: "ZDesigner ZT410-300dpi ZPL",
    });

    expect(readiness.ready).toBe(false);
    expect(readiness.reasonCode).toBe("SECURE_SESSION_MISSING");
    expect(readiness.summary).toBe("Persistent session is not connected.");
    expect(readiness.detail).toContain("Helper installed and printer detected are not enough");
  });

  it("shows ready only for a trusted backend persistent session", () => {
    const readiness = buildSecurePrintReadiness({
      connected: true,
      trusted: true,
      eligibleForPrinting: true,
      securePrinterSession: true,
      freshHelperHeartbeat: true,
      helperConnection: true,
      eligiblePrinter: true,
      stale: false,
      compatibilityMode: false,
      connectionClass: "TRUSTED",
      persistentSessionRequired: true,
      persistentSessionCapable: true,
      persistentSessionDisconnected: false,
      selectedPrinterName: "ZDesigner ZT410-300dpi ZPL",
    });

    expect(readiness.ready).toBe(true);
    expect(readiness.reasonCode).toBe("READY");
    expect(readiness.summary).toContain("ready to print");
  });

  it.each(["refreshPaused", "rateLimited", "degraded"] as const)(
    "does not present cached verification as current when %s is set",
    (flag) => {
      const readiness = buildSecurePrintReadiness({
        connected: true, trusted: true, eligibleForPrinting: true,
        securePrinterSession: true, freshHelperHeartbeat: true,
        helperConnection: true, eligiblePrinter: true, stale: false,
        connectionClass: "TRUSTED", [flag]: true,
      });
      expect(readiness.ready).toBe(false);
      expect(readiness.badgeLabel).toBe("Needs check");
    }
  );

  it("distinguishes a connected signed session from expired print attestation", () => {
    const readiness = buildSecurePrintReadiness({ connected: true, trusted: true,
      eligibleForPrinting: false, securePrinterSession: true, freshHelperHeartbeat: true,
      helperConnection: true, stale: false, connectionClass: "TRUSTED",
      trustReason: "Printer attestation expired" });
    expect(readiness.ready).toBe(false);
    expect(readiness.reasonCode).toBe("VERIFICATION_EXPIRED");
    expect(readiness.detail).toContain("connector is connected");
  });
});
