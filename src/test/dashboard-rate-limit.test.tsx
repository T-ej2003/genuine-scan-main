import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import Dashboard from "@/pages/Dashboard";
import apiClient from "@/lib/api-client";
import { renderWithQueryClient } from "@/test/render-with-query-client";

vi.mock("@/contexts/AuthContext", () => ({
  useAuth: () => ({
    user: {
      id: "licensee-admin-1",
      role: "licensee_admin",
      rawRole: "LICENSEE_ADMIN",
      licenseeId: "lic-1",
      name: "Brand Admin",
      email: "admin@example.com",
    },
  }),
}));

vi.mock("@/components/layout/DashboardLayout", () => ({
  DashboardLayout: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

vi.mock("@/components/dashboard/RecentActivityCard", () => ({
  RecentActivityCard: ({ logs, emptyMessage }: { logs: Array<{ id: string }>; emptyMessage?: string }) =>
    <div data-testid="recent-log-ids">{logs.length ? logs.map(log => log.id).join(",") : emptyMessage}</div>,
}));

vi.mock("@/lib/mutation-events", () => ({
  onMutationEvent: () => () => undefined,
}));

vi.mock("@/lib/api-client", () => ({
  default: {
    getDashboardStats: vi.fn(),
    getQRStats: vi.fn(),
    getAuditLogs: vi.fn(),
    streamDashboardEvents: vi.fn(() => () => undefined),
  },
}));

describe("Dashboard rate-limit partial state", () => {
  afterEach(() => vi.useRealTimers());
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation(callback => {
      callback({ type: "ready" });
      return () => undefined;
    });
    vi.mocked(apiClient.getDashboardStats).mockResolvedValue({
      success: true,
      data: {
        totalQRCodes: 100, scansToday: 0,
        activeLicensees: 1,
        manufacturers: 2,
        totalBatches: 3,
      },
    } as Awaited<ReturnType<typeof apiClient.getDashboardStats>>);
    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true,
      data: {
        total: 100, assignedToManufacturers: 80, availableToAllocate: 20, dormant: 20,
        allocated: 30,
        printed: 40,
        scanned: 10,
      },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    vi.mocked(apiClient.getAuditLogs).mockResolvedValue({
      success: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSec: 60,
      error: "Activity is refreshing too often. Please try again in a moment.",
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>);
  });

  it("uses actual assignments and eligibility independently of lifecycle status", async () => {
    const byStatus = { DORMANT: 30000, ALLOCATED: 20000, ACTIVATED: 2000, PRINTED: 30000, SCANNED: 12000, REDEEMED: 4000, BLOCKED: 2000 };
    vi.mocked(apiClient.getQRStats).mockResolvedValue({ success: true, data: {
      total: 100000, assignedToManufacturers: 70000, availableToAllocate: 30000, byStatus,
    }} as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await screen.findByText("Total QR identities");
    expect(apiClient.getQRStats).toHaveBeenCalledWith("lic-1", "overview");
    expect(apiClient.getDashboardStats).toHaveBeenCalledWith("lic-1", "daily");
    for (const [i, count] of [100000, 70000, 30000, 0].entries()) {
      expect(screen.getAllByTestId("dashboard-kpi-card")[i]).toHaveTextContent(count.toLocaleString());
    }
    expect(screen.getByText("Currently in printed status").parentElement).toHaveTextContent("30%");
  });

  it("keeps status shares at 100 percent for three equal statuses", async () => {
    vi.mocked(apiClient.getQRStats).mockResolvedValue({ success: true, data: {
      total: 3, byStatus: { ACTIVE: 1, PRINTED: 1, BLOCKED: 1 },
    }} as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await screen.findByText("Total QR identities");
    expect(screen.getByRole("button", { name: "Dormant or active 1 (34%)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Printed 1 (33%)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Blocked 1 (33%)" })).toBeInTheDocument();
  });

  it("discards the slower initial read when a committed event arrives during it", async () => {
    let signal!: Parameters<typeof apiClient.streamDashboardEvents>[0];
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation(callback => {
      signal = callback;
      return () => undefined;
    });
    let complete!: (response: Awaited<ReturnType<typeof apiClient.getQRStats>>) => void;
    vi.mocked(apiClient.getQRStats).mockImplementationOnce(() => new Promise(resolve => { complete = resolve; }));
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(apiClient.getQRStats).not.toHaveBeenCalled();
    act(() => signal({ type: "ready" }));
    await waitFor(() => expect(apiClient.getQRStats).toHaveBeenCalledOnce());
    act(() => signal({ type: "summary.refresh", payload: { entityType: "Batch" } }));
    await screen.findByText("Total QR identities");
    await act(async () => complete({ success: true, data: { total: 999 } } as Awaited<ReturnType<typeof apiClient.getQRStats>>));
    expect(screen.queryByText("999")).not.toBeInTheDocument();
    act(() => signal({ type: "ready" }));
    await waitFor(() => expect(apiClient.getQRStats).toHaveBeenCalledTimes(3));
  });

  it("reports the current printed share including blocked labels in the denominator", async () => {
    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true,
      data: { total: 250, dormant: 170, allocated: 73, printed: 6, scanned: 0, byStatus: { BLOCKED: 1 }, scansToday: 0 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const label = await screen.findByText("Currently in printed status");
    expect(label.parentElement).toHaveTextContent("2%");
    expect(label.parentElement?.parentElement?.querySelector('[role="progressbar"]')).toHaveAttribute("aria-valuenow", "2");
    const scansCard = screen.getByText("Scans today").closest('[data-testid="dashboard-kpi-card"]');
    expect(scansCard).not.toBeNull();
    expect(within(scansCard as HTMLElement).getByText("0")).toBeInTheDocument();
    expect(within(scansCard as HTMLElement).getByText("Scan events recorded today")).toBeInTheDocument();
  });

  it("shows zero percent when there are no nonblocked labels", async () => {
    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true, data: { total: 1, byStatus: { BLOCKED: 1 }, scansToday: 0 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const label = await screen.findByText("Currently in printed status");
    expect(label.parentElement).toHaveTextContent("0%");
    expect(label.parentElement?.parentElement?.querySelector('[role="progressbar"]')).toHaveAttribute("aria-valuenow", "0");
  });

  it("separates printed status from subsequent scans", async () => {
    vi.mocked(apiClient.getDashboardStats).mockResolvedValue({success:true, data:{scansToday:3}} as Awaited<ReturnType<typeof apiClient.getDashboardStats>>);
    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true,
      data: { dormant: 1, allocated: 1, printed: 1, scanned: 1, byStatus: { REDEEMED: 1 }, scansToday: 3 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const label = await screen.findByText("Currently in printed status");
    expect(label.parentElement).toHaveTextContent("25%");
    const scansCard = screen.getByText("Scans today").closest('[data-testid="dashboard-kpi-card"]');
    expect(within(scansCard as HTMLElement).getByText("3")).toBeInTheDocument();
  });

  it("keeps the daily count when a stream snapshot has only status totals", async () => {
    vi.mocked(apiClient.getDashboardStats).mockResolvedValue({success:true, data:{scansToday:2}} as Awaited<ReturnType<typeof apiClient.getDashboardStats>>);
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      return () => undefined;
    });
    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true, data: { dormant: 4, allocated: 3, printed: 2, scanned: 1, scansToday: 2 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const scansCard = (await screen.findByText("Scans today")).closest('[data-testid="dashboard-kpi-card"]');
    await waitFor(() => expect(within(scansCard as HTMLElement).getByText("2")).toBeInTheDocument());
    act(() => onEvent?.({ type: "snapshot", payload: {
      summary: { totalQRCodes: 10 }, qrStats: { dormant: 3, allocated: 4, printed: 2, scanned: 1 },
    } }));
    expect(within(scansCard as HTMLElement).getByText("2")).toBeInTheDocument();
  });

  it("shows the QR statistics error when its API request fails", async () => {
    vi.mocked(apiClient.getQRStats).mockResolvedValue({ success: false, status: 503, error: "unavailable" });
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("QR statistics are temporarily unavailable.")).toBeInTheDocument();
    expect(screen.queryByText("Scans today")).not.toBeInTheDocument();
  });

  it("does not present historical scans as today's count when the field is missing", async () => {
    vi.mocked(apiClient.getDashboardStats).mockResolvedValue({success:true, data:{}} as Awaited<ReturnType<typeof apiClient.getDashboardStats>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const scansCard = (await screen.findByText("Scans today")).closest('[data-testid="dashboard-kpi-card"]');
    expect(scansCard).toHaveTextContent("Unavailable");
    expect(scansCard).toHaveTextContent("Today's count is temporarily unavailable");
    expect(scansCard).not.toHaveTextContent("10");
  });

  it("keeps KPI data visible and shows friendly recent activity copy when audit reads are rate-limited", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    expect(await screen.findByText("Total QR identities")).toBeInTheDocument();
    expect(screen.queryByText("30 assigned to manufacturers")).not.toBeInTheDocument();
    const kpiCards = screen.getAllByTestId("dashboard-kpi-card");

    expect(kpiCards).toHaveLength(4);
    for (const card of kpiCards) {
      expect(card).toHaveClass("h-full");
      expect(card).toHaveClass("w-full");
      expect(card).toHaveClass("min-h-[15.5rem]");
    }
    expect(screen.queryByText("Updated just now")).not.toBeInTheDocument();
    expect(screen.queryByText("Refreshes automatically")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /refresh/i })).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/Recent activity is temporarily unavailable/i)).toBeInTheDocument();
    });

    expect(screen.queryByText(/429/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Too many audit read requests/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Operations overview unavailable/i)).not.toBeInTheDocument();
  });

  it("preserves total identities when labels move from DORMANT to ALLOCATED", async () => {
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const card = (await screen.findByText("Total QR identities")).closest('[data-testid="dashboard-kpi-card"]');
    expect(card).not.toBeNull();
    expect(within(card as HTMLElement).getByText("100")).toBeInTheDocument();

    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true,
      data: { total: 100, assignedToManufacturers: 90, availableToAllocate: 10, dormant: 10, allocated: 40, printed: 40, scanned: 10 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    fireEvent.click(screen.getByRole("button", { name: /refresh/i }));

    await waitFor(() => expect(screen.getByText("90")).toBeInTheDocument());
    expect(within(card as HTMLElement).getByText("100")).toBeInTheDocument();
    expect(screen.queryByText("40 assigned to manufacturers")).not.toBeInTheDocument();
  });

  it("preserves loaded same-scope audit history on the first stream delta", async () => {
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      return () => undefined;
    });
    vi.mocked(apiClient.getAuditLogs).mockResolvedValue({
      success: true,
      data: { logs: [{ id: "loaded-row", createdAt: "2026-11-06T00:00:00.000Z" }] },
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await waitFor(() => expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("loaded-row"));
    expect(onEvent).toBeDefined();
    act(() => onEvent?.({ type: "audit.delta", payload: { log: { id: "new-row" } } }));
    expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("new-row,loaded-row");
  });

  it("coalesces relevant committed events without refreshing for unrelated audit activity", async () => {
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      return () => undefined;
    });
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await screen.findByText("Total QR identities");
    expect(apiClient.getDashboardStats).toHaveBeenCalledTimes(1);
    expect(apiClient.getQRStats).toHaveBeenCalledTimes(1);

    act(() => {
      onEvent?.({ type: "summary.refresh", payload: { reason: "audit", entityType: "SupportIssueReport" } });
      onEvent?.({ type: "summary.refresh", payload: { reason: "audit", entityType: "QRCode" } });
      onEvent?.({ type: "summary.refresh", payload: { reason: "audit", entityType: "QRRange" } });
      onEvent?.({ type: "summary.refresh", payload: { reason: "audit", entityType: "QRCode", action: "EXPORT_QR_CODES" } });
    });
    await waitFor(() => expect(apiClient.getDashboardStats).toHaveBeenCalledTimes(2));
    expect(apiClient.getQRStats).toHaveBeenCalledTimes(2);
  });

  it("shows refreshed QR counts after a committed event replaces an earlier stream snapshot", async () => {
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      return () => undefined;
    });
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    const card = (await screen.findByText("Total QR identities")).closest('[data-testid="dashboard-kpi-card"]');
    act(() => onEvent?.({ type: "snapshot", payload: { summary: { totalQRCodes: 100 }, qrStats: { total: 100, assignedToManufacturers: 80, availableToAllocate: 20, dormant: 20, allocated: 30 } } }));
    expect(within(card as HTMLElement).getByText("100")).toBeInTheDocument();

    vi.mocked(apiClient.getQRStats).mockResolvedValue({
      success: true, data: { total: 100, assignedToManufacturers: 90, availableToAllocate: 10, dormant: 10, allocated: 40, printed: 40, scanned: 10 },
    } as Awaited<ReturnType<typeof apiClient.getQRStats>>);
    act(() => onEvent?.({ type: "summary.refresh", payload: { reason: "audit", entityType: "QRCode" } }));
    await waitFor(() => expect(screen.getByText("90")).toBeInTheDocument());
    expect(within(card as HTMLElement).getByText("100")).toBeInTheDocument();
  });

  it("restores missed audit rows after reconnecting while retaining new live deltas", async () => {
    let onEvent: ((envelope: unknown) => void) | undefined;
    let onOpen: (() => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback, _onError, opened) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      onOpen = opened;
      return () => undefined;
    });
    vi.mocked(apiClient.getAuditLogs).mockResolvedValue({
      success: true, data: { logs: [{ id: "old-row", createdAt: "2026-11-18T10:00:00.000Z" }] },
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await waitFor(() => expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("old-row"));
    act(() => {
      onOpen?.();
      onEvent?.({ type: "audit.delta", payload: { log: { id: "live-row", createdAt: "2026-11-18T11:00:00.000Z" } } });
    });
    expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("live-row,old-row");

    vi.mocked(apiClient.getAuditLogs).mockResolvedValue({
      success: true, data: { logs: [{ id: "missed-row", createdAt: "2026-11-18T12:00:00.000Z" }] },
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>);
    act(() => onOpen?.());
    await waitFor(() => expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("missed-row"));
    expect(screen.getByTestId("recent-log-ids")).not.toHaveTextContent("old-row");
  });

  it("recovers an audit row committed during the initial dashboard snapshot", async () => {
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((callback) => {
      callback({ type: "ready" });
      onEvent = callback as (envelope: unknown) => void;
      return () => undefined;
    });
    vi.mocked(apiClient.getAuditLogs).mockResolvedValueOnce({
      success: true, data: { logs: [{ id: "before-snapshot", createdAt: "2026-11-18T10:00:00.000Z" }] },
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>).mockResolvedValue({
      success: true, data: { logs: [{ id: "during-snapshot", createdAt: "2026-11-18T11:00:00.000Z" }] },
    } as Awaited<ReturnType<typeof apiClient.getAuditLogs>>);
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await waitFor(() => expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("before-snapshot"));
    act(() => onEvent?.({ type: "summary.refresh", payload: { reason: "initial_race" } }));
    await waitFor(() => expect(screen.getByTestId("recent-log-ids")).toHaveTextContent("during-snapshot"));
  });

  it("does not resubscribe the dashboard stream on an ordinary rerender", async () => {
    function Parent() {
      const [, rerender] = React.useState(0);
      return <><button onClick={() => rerender((value) => value + 1)}>Rerender</button><Dashboard /></>;
    }
    renderWithQueryClient(<MemoryRouter><Parent /></MemoryRouter>);
    await screen.findByText("Total QR identities");
    expect(apiClient.streamDashboardEvents).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Rerender" }));
    expect(apiClient.streamDashboardEvents).toHaveBeenCalledTimes(1);
  });

  it("uses a sparse authoritative read if a connected stream silently misses updates", async () => {
    vi.useFakeTimers();
    let onOpen: (() => void) | undefined;
    let onEvent: ((envelope: unknown) => void) | undefined;
    vi.mocked(apiClient.streamDashboardEvents).mockImplementation((message, _error, open) => {
      message({ type: "ready" });
      onEvent = message as (envelope: unknown) => void;
      onOpen = open;
      return () => undefined;
    });
    renderWithQueryClient(<MemoryRouter><Dashboard /></MemoryRouter>);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(apiClient.getDashboardStats).toHaveBeenCalledOnce();
    act(() => {
      onOpen?.();
      onEvent?.({ type: "snapshot", payload: { summary: { totalQRCodes: 100 }, qrStats: { dormant: 20 } } });
    });
    await act(async () => { await vi.advanceTimersByTimeAsync(8 * 60_000); });
    expect(apiClient.getDashboardStats).toHaveBeenCalledOnce();
    await act(async () => { await vi.advanceTimersByTimeAsync(2 * 60_000); });
    expect(apiClient.getDashboardStats).toHaveBeenCalledTimes(2);
  });
});
