import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import PrinterSetupPage from "@/pages/PrinterSetup";
import { PrinterDiagnosticVerificationForm } from "@/components/printing/PrinterDiagnosticVerificationForm";
import { PrinterDiagnosticRecovery } from "@/components/printing/PrinterDiagnosticRecovery";
import apiClient from "@/lib/api-client";
import { renderWithQueryClient } from "@/test/render-with-query-client";
import { useManufacturerPrinterRuntime } from "@/features/printing/manufacturer-printer-runtime";

const toastMock = vi.hoisted(() => vi.fn());

vi.mock("@/components/layout/DashboardLayout", () => ({
  DashboardLayout: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({
    toast: toastMock,
  }),
}));

vi.mock("@/features/printing/manufacturer-printer-runtime", () => ({
  useManufacturerPrinterRuntime: vi.fn(),
}));

vi.mock("@/lib/api-client", () => ({
  default: {
    getLocalPrintAgentStatus: vi.fn(),
    getLatestConnectorRelease: vi.fn(),
    createNetworkPrinter: vi.fn(),
    discoverRegisteredPrinter: vi.fn(),
    testPrinterLabel: vi.fn(),
    closeDiagnosticAsUnknown: vi.fn(),
    verifyPrinterDiagnostic: vi.fn(),
    selectLocalPrinter: vi.fn(),
  },
}));

const setRuntime = ({ data, refetch }: { data: Record<string, unknown>; refetch: () => Promise<unknown> }) => {
  vi.mocked(useManufacturerPrinterRuntime).mockImplementation(() => ({
    snapshot: { ...data, localInventory: testInventory },
    refresh: refetch,
    changePrinter: apiClient.selectLocalPrinter,
  }) as ReturnType<typeof useManufacturerPrinterRuntime>);
};

let testInventory: unknown[];
const setLocalInventory = (response: { success: boolean; data: { printers: unknown[] } }) => {
  testInventory = response.data.printers;
};

describe("PrinterSetupPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();

    setRuntime({
      data: {
        registeredPrinters: [],
        remoteStatus: {
          connected: true,
          eligibleForPrinting: true,
          agentVersion: "2026.3.12",
        },
      },
      refetch: vi.fn().mockResolvedValue(undefined),
    } as any);

    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({
      success: true,
      data: {
        latestVersion: "2026.3.12",
        release: {
          platforms: {
            windows: { version: "2026.3.12" },
          },
        },
      },
    } as any);

    setLocalInventory({
      success: true,
      data: {
        printers: [
          {
            printerId: "printer-1",
            printerName: "Canon TS4100i series 2",
            model: "TS4100i",
            connection: "ipps",
            online: true,
            isDefault: true,
            protocols: ["IPP"],
            languages: ["PDF"],
            mediaSizes: ["A4"],
          },
        ],
      },
    } as any);
    vi.mocked(apiClient.selectLocalPrinter).mockResolvedValue({ success: true, data: {} } as any);
  });

  it("lets the user finish the missing printer address without the form resetting", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <PrinterSetupPage />
      </MemoryRouter>
    );

    const hostInput = await screen.findByRole("textbox", { name: /^printer address$/i });
    fireEvent.change(hostInput, { target: { value: "192.168.1.44" } });

    await waitFor(() => {
      expect(screen.getByRole("textbox", { name: /^printer address$/i })).toHaveValue("192.168.1.44");
    });

    expect(screen.getByRole("button", { name: /save printer and print test label/i })).toBeEnabled();
  });

  it("shows inline help for manual printer fields", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <PrinterSetupPage />
      </MemoryRouter>
    );

    const helpButton = await screen.findByRole("button", { name: /how to find host/i });
    fireEvent.click(helpButton);

    expect(
      await screen.findByText(/this is the printer's real network address/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/replace it with the real printer ip or host name/i),
    ).toBeInTheDocument();
  });

  it("shows connector update and USB Zebra alternative for a stale WiFi queue", async () => {
    setRuntime({
      data: {
        registeredPrinters: [],
        remoteStatus: {
          connected: false,
          eligibleForPrinting: false,
          connectorUpdateRequired: true,
          agentVersion: "2026.5.23",
          buildVersion: "2026.5.23",
        },
      },
      refetch: vi.fn().mockResolvedValue(undefined),
    } as any);
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({
      success: true,
      data: {
        latestVersion: "2026.6.13",
        release: { platforms: { windows: { version: "2026.6.13" } } },
      },
    } as any);
    setLocalInventory({
      success: true,
      data: {
        printers: [
          {
            printerId: "MSCQR Zebra ZT410 WiFi",
            printerName: "MSCQR Zebra ZT410 WiFi",
            model: "ZDesigner ZT410-300dpi ZPL",
            connection: "network",
            online: false,
            isDefault: true,
            languages: ["ZPL"],
            windowsPortName: "MSCQR-ZT410-WIFI-9100",
            windowsPortHost: "10.45.144.9",
            windowsPortNumber: 9100,
            queueStatus: "Error",
            queueHasErrors: true,
            stuckJobCount: 1,
          },
          {
            printerId: "ZDesigner ZT410-300dpi ZPL",
            printerName: "ZDesigner ZT410-300dpi ZPL",
            model: "ZDesigner ZT410-300dpi ZPL",
            connection: "usb",
            online: true,
            portName: "USB001",
            languages: ["ZPL"],
            usbAvailable: true,
          },
        ],
      },
    } as any);

    renderWithQueryClient(
      <MemoryRouter>
        <PrinterSetupPage />
      </MemoryRouter>
    );

    expect(await screen.findByText("Connector update required")).toBeInTheDocument();
    expect(screen.getByText(/Detected: 2026.5.23/i)).toBeInTheDocument();
    expect(await screen.findByText("Network label printer queue is broken")).toBeInTheDocument();
    expect(screen.getByText(/10.45.144.9:9100/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Use USB printer" }));
    await waitFor(() => {
      expect(apiClient.selectLocalPrinter).toHaveBeenCalledWith("ZDesigner ZT410-300dpi ZPL");
    });
  });

  it("does not demand a fresh-install-only release from an existing connector", async () => {
    vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Windows NT 10.0");
    vi.spyOn(window.navigator, "platform", "get").mockReturnValue("Win32");
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({
      success: true,
      data: { latestVersion: "2026.11.6.2", release: { platforms: { windows: { installationScope: "fresh-install-only" } } } },
    } as any);
    renderWithQueryClient(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    await screen.findByText(/Latest 2026.11.6.2/);
    expect(screen.queryByText("Connector update required")).not.toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("keeps backend-required update visible without offering a fresh-only installer", async () => {
    vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Windows NT 10.0");
    vi.spyOn(window.navigator, "platform", "get").mockReturnValue("Win32");
    setRuntime({
      data: { registeredPrinters: [], remoteStatus: { connected: false, connectorUpdateRequired: true, agentVersion: "2026.6.26" } },
      refetch: vi.fn().mockResolvedValue(undefined),
    } as any);
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({
      success: true,
      data: { latestVersion: "2026.11.6.2", release: { platforms: { windows: { installationScope: "fresh-install-only" } } } },
    } as any);
    renderWithQueryClient(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(await screen.findByText("Connector update required")).toBeInTheDocument();
    expect(await screen.findByText(/Existing connector upgrades require the authorized maintenance workflow/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download signed connector" })).not.toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("shows the backend minimum-build failure for a fresh-only release", async () => {
    vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Windows NT 10.0");
    vi.spyOn(window.navigator, "platform", "get").mockReturnValue("Win32");
    setRuntime({ data: { registeredPrinters: [], remoteStatus: {
      connected: true, agentVersion: "2026.10.29.1", buildVersion: "2026.10.29.1", protocolVersion: "local-agent-direct-v2",
      persistentSessionMinimumBuildVersion: "2026.11.6.1", eligibleForPrinting: false,
    } }, refetch: vi.fn().mockResolvedValue(undefined) } as any);
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({ success: true, data: {
      latestVersion: "2026.11.6.2", minimumBuildVersion: "2026.11.6.1",
      release: { platforms: { windows: { installationScope: "fresh-install-only" } } },
    } } as any);
    renderWithQueryClient(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(await screen.findByText("Connector update required")).toBeInTheDocument();
    expect(screen.getByText(/backend requires build 2026.11.6.1/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download signed connector" })).not.toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("offers a certified newer release without blocking an eligible printer", async () => {
    vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Windows NT 10.0");
    vi.spyOn(window.navigator, "platform", "get").mockReturnValue("Win32");
    setRuntime({ data: { registeredPrinters: [], remoteStatus: {
      connected: true, trusted: true, eligibleForPrinting: true, agentVersion: "2026.11.6.1", buildVersion: "2026.11.6.1",
      protocolVersion: "local-agent-direct-v2", persistentSessionMinimumBuildVersion: "2026.11.6.1",
    } }, refetch: vi.fn().mockResolvedValue(undefined) } as any);
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({ success: true, data: {
      latestVersion: "2026.11.6.2", minimumBuildVersion: "2026.11.6.1",
      release: { platforms: { windows: { installationScope: null } } },
    } } as any);
    renderWithQueryClient(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(await screen.findByText("Newer connector available")).toBeInTheDocument();
    expect(screen.getByText(/Printing remains subject to live backend readiness/)).toBeInTheDocument();
    expect(screen.queryByText("Connector update required")).not.toBeInTheDocument();
    vi.restoreAllMocks();
  });

  it("keeps the backend persistent-session rejection visible without a published installer", async () => {
    setRuntime({ data: { registeredPrinters: [], remoteStatus: {
      connected: false, buildVersion: "2026.10.29.1", persistentSessionUpdateRequired: true,
      persistentSessionMinimumBuildVersion: "2026.11.6.1", eligibleForPrinting: false,
    } }, refetch: vi.fn().mockResolvedValue(undefined) } as any);
    vi.mocked(apiClient.getLatestConnectorRelease).mockResolvedValue({ success: true, data: {
      latestVersion: "2026.11.6.2", minimumBuildVersion: "2026.11.6.1",
      release: { productionSignedAvailable: false, platforms: { windows: null } },
    } } as any);
    renderWithQueryClient(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(await screen.findByText("Connector update required")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download signed connector" })).not.toBeInTheDocument();
  });

  it("requests an unknown outcome only for the original diagnostic and current printer registration", async () => {
    const diagnosticId = "8df4cce3-098c-4a66-a5c6-b5b70be69ce7";
    const registered = { name: "Same queue", nativePrinterId: "printer-1", connectionType: "LOCAL_AGENT", isActive: true };
    const refresh = vi.fn().mockResolvedValue(undefined);
    const registeredPrinters = [
      { ...registered, id: "old-profile", printerRegistrationId: "prior-registration" },
      { ...registered, id: "virtual-profile", printerRegistrationId: "current-registration", virtualQueue: true },
      { ...registered, id: "current-profile", printerRegistrationId: "current-registration",
        diagnosticRecovery: { diagnosticId, expiresAt: "2020-01-01T00:00:00.000Z" } },
    ];
    const remoteStatus = { connected: true, trusted: true, registrationId: "current-registration", printerId: "current-profile",
      selectedPrinterId: "current-profile", diagnosticRecoveryRequired: true, diagnosticRecoveryId: diagnosticId };
    setRuntime({ data: { registeredPrinters, remoteStatus }, refetch: refresh });
    vi.mocked(apiClient.closeDiagnosticAsUnknown).mockResolvedValue({
      success: true, data: { status: "WAITING_FOR_CONNECTOR" },
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const view = <MemoryRouter><PrinterSetupPage /></MemoryRouter>;
    const { rerender } = render(view, { wrapper: ({ children }) => <QueryClientProvider client={client}>{children}</QueryClientProvider> });
    expect(await screen.findByRole("button", { name: /print live test label/i })).toBeDisabled();
    expect(screen.getByText("The connector is connected to MSCQR.")).toBeInTheDocument();
    expect(screen.getByText("Printer diagnostic recovery required.")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: /close previous test as unknown/i }));
    await waitFor(() => expect(apiClient.closeDiagnosticAsUnknown).toHaveBeenCalledWith("current-profile", diagnosticId));
    expect(apiClient.testPrinterLabel).not.toHaveBeenCalled();
    await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({ title: "Waiting for the connector" })));
    expect(refresh).toHaveBeenCalledOnce();

    setRuntime({ data: { registeredPrinters, remoteStatus: { ...remoteStatus, stale: true, diagnosticRecoveryRequested: true } }, refetch: refresh });
    rerender(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(screen.getByText(/open the connector on the original workstation/i)).toBeInTheDocument();
    expect(screen.getByText(/waiting for the selected connector/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /close previous test as unknown/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /print live test label/i })).toBeDisabled();

    setRuntime({ data: { registeredPrinters, remoteStatus: { ...remoteStatus, diagnosticRecoveryRequired: false } }, refetch: refresh });
    rerender(<MemoryRouter><PrinterSetupPage /></MemoryRouter>);
    expect(screen.queryByText("Previous printer test needs review")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /print live test label/i })).toBeEnabled();
  });

  it("waits for the original diagnostic's deadline and rejects a stale printer-list record", () => {
    vi.useFakeTimers();
    try {
      const now = new Date("2026-12-07T11:43:32.297Z");
      vi.setSystemTime(now);
      const diagnosticId = "8df4cce3-098c-4a66-a5c6-b5b70be69ce7";
      const status = {
        connected: true, trusted: true, compatibilityMode: false, eligibleForPrinting: false,
        stale: false, requiredForPrinting: true, lastHeartbeatAt: null, ageSeconds: null,
        registrationId: "registration", selectedPrinterId: "queue",
        diagnosticRecoveryRequired: true, diagnosticRecoveryId: diagnosticId,
      };
      const printer = {
        id: "printer", name: "Zebra", nativePrinterId: "queue", printerRegistrationId: "registration",
        isActive: true, connectionType: "LOCAL_AGENT" as const,
      };
      const refresh = vi.fn();
      const expiresAt = new Date(now.getTime() + 1000).toISOString();
      const view = (id: string) => <PrinterDiagnosticRecovery status={status} refresh={refresh}
        currentPrinters={[{ ...printer, diagnosticRecovery: { diagnosticId: id, expiresAt } }]} />;
      const { rerender } = render(view("b7d43394-6abf-4f85-a8cd-62252030cc70"));
      expect(screen.getByText(/recovery deadline is unavailable/i)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /close previous test/i })).not.toBeInTheDocument();
      rerender(view(diagnosticId));
      const action = screen.getByRole("button", { name: /close previous test/i });
      expect(screen.getByText(/you can close it as unknown after/i)).toBeInTheDocument();
      expect(action).toBeDisabled();
      fireEvent.click(action);
      expect(apiClient.closeDiagnosticAsUnknown).not.toHaveBeenCalled();
      act(() => vi.advanceTimersByTime(1000));
      expect(action).toBeEnabled();
      expect(refresh).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("submits leading-zero verification only after the operator attests readability", async () => {
    const diagnosticId = "8df4cce3-098c-4a66-a5c6-b5b70be69ce7";
    const deadline = new Date(Date.now() + 60_000).toISOString();
    const refresh = vi.fn();
    const verification = {
      diagnosticId, printerId: "selected", dispatchExpiresAt: deadline, verificationExpiresAt: deadline,
      recoveryEligibleAt: deadline, verifiedAt: null, status: "AWAITING_OPERATOR" as const, attemptsRemaining: 5,
    };
    vi.mocked(apiClient.verifyPrinterDiagnostic).mockResolvedValueOnce({
      success: false, status: 422, error: "The code did not match.", data: { attemptsRemaining: 4 },
    }).mockResolvedValueOnce({ success: true, data: { status: "OPERATOR_VERIFIED" } });

    const { container } = render(<PrinterDiagnosticVerificationForm verification={verification} refresh={refresh} />);
    const code = screen.getByLabelText(/enter the verification code/i);
    const checkbox = screen.getByRole("checkbox");
    const form = container.querySelector("form")!;
    fireEvent.change(code, { target: { value: "012345" } });
    fireEvent.submit(form);
    expect(apiClient.verifyPrinterDiagnostic).not.toHaveBeenCalled();
    fireEvent.click(checkbox);
    fireEvent.submit(form);
    expect(code).toHaveValue("");
    expect(await screen.findByRole("alert")).toHaveTextContent("The code did not match.");
    expect(screen.getByText(/4 attempts remaining/)).toBeInTheDocument();
    fireEvent.change(code, { target: { value: "001234" } });
    fireEvent.click(checkbox);
    fireEvent.submit(form);
    expect(await screen.findByText("Printer verified by operator.")).toBeInTheDocument();
    expect(apiClient.verifyPrinterDiagnostic).toHaveBeenNthCalledWith(1, "selected", diagnosticId, "012345", expect.any(String));
    expect(apiClient.verifyPrinterDiagnostic).toHaveBeenNthCalledWith(2, "selected", diagnosticId, "001234", expect.any(String));
    expect(refresh).toHaveBeenCalledTimes(2);
  });

  it("queues the Windows operator challenge without treating it as verification", async () => {
    const settledIntentId = crypto.randomUUID();
    vi.spyOn(window.navigator, "userAgent", "get").mockReturnValue("Windows NT 10.0");
    vi.spyOn(window.navigator, "platform", "get").mockReturnValue("Win32");
    setRuntime({
      data: {
        registeredPrinters: [
          {
            id: "printer-profile-zebra",
            name: "ZDesigner ZT410-300dpi ZPL",
            connectionType: "LOCAL_AGENT",
            printerRegistrationId: "current-registration",
            nativePrinterId: "printer-1",
            isActive: true,
            deliveryMode: "DIRECT",
            commandLanguage: "ZPL",
            isDefault: true,
            registryStatus: { state: "READY", summary: "Ready", detail: "Printer route saved." },
          },
        ],
        remoteStatus: {
          registrationId: "current-registration",
          connected: true,
          eligibleForPrinting: true,
          agentVersion: "2026.6.26",
          diagnosticVerification: { printerId: "printer-profile-zebra", status: "UNKNOWN", settledIntentId },
        },
      },
      refetch: vi.fn().mockResolvedValue(undefined),
    } as any);
    vi.mocked(apiClient.testPrinterLabel).mockResolvedValue({
      success: true,
      data: {
        outcome: "queued",
        message: "Live setup test label queued. Keep MSCQR Connector 2026.6.26 running until it prints and confirms.",
      },
    } as any);

    renderWithQueryClient(
      <MemoryRouter>
        <PrinterSetupPage />
      </MemoryRouter>
    );

    fireEvent.click(await screen.findByRole("button", { name: /print live test label/i }));

    await waitFor(() => {
      expect(apiClient.testPrinterLabel).toHaveBeenCalledWith("printer-profile-zebra", true, settledIntentId);
      expect(toastMock).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Live test label queued",
          description: expect.stringMatching(/prints and confirms/i),
          variant: "default",
        })
      );
    });
  });
});
