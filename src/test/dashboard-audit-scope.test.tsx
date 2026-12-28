import React from "react";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider, useIsFetching } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import apiClient from "@/lib/api-client";
import { useDashboardAuditLogs } from "@/features/dashboard/hooks";

vi.mock("@/lib/api-client", () => ({ default: { getAuditLogs: vi.fn() } }));
vi.mock("@/lib/active-print-session", () => ({ useActivePrintSessionSuppression: () => false }));
afterEach(() => { cleanup(); vi.clearAllMocks(); });

const wrapper = () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return ({ children }: { children: React.ReactNode }) =>
    <QueryClientProvider client={client}>{children}</QueryClientProvider>;
};

describe("dashboard audit tenant contract", () => {
  it("does not issue an unscoped request, even on explicit refetch", async () => {
    const { result } = renderHook(() => useDashboardAuditLogs(true), { wrapper: wrapper() });
    const response = await result.current.refetch();
    expect(response.error?.message).toContain("Select a brand");
    expect(apiClient.getAuditLogs).not.toHaveBeenCalled();
  });

  it("keeps a delayed Manufacturer activity response in its original brand", async () => {
    const activity = (id: string) => ({ success: true as const, data: [{ id, createdAt: "2026-01-01T00:00:00Z" }] });
    let finish!: (value: ReturnType<typeof activity>) => void;
    vi.mocked(apiClient.getAuditLogs)
      .mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }))
      .mockResolvedValueOnce(activity("second"));
    const { result, rerender } = renderHook(({ brand }) => ({
      activity: useDashboardAuditLogs(true, 5, brand, true),
      pending: useIsFetching(),
    }), {
      wrapper: wrapper(), initialProps: { brand: "first" },
    });
    await waitFor(() => expect(apiClient.getAuditLogs).toHaveBeenCalledTimes(1));
    rerender({ brand: "second" });
    await waitFor(() => expect(result.current.activity.data?.logs[0]?.id).toBe("second"));
    expect(apiClient.getAuditLogs).toHaveBeenLastCalledWith({
      view: "recent", limit: 5, licenseeId: "second", purpose: "dashboard-personal-activity",
    });
    finish(activity("first"));
    await waitFor(() => expect(result.current.pending).toBe(0));
    expect(result.current.activity.data?.logs[0]?.id).toBe("second");
    rerender({ brand: "first" });
    await waitFor(() => expect(result.current.activity.data?.logs[0]?.id).toBe("first"));
    expect(apiClient.getAuditLogs).toHaveBeenCalledTimes(2);
  });

  it("binds purpose and tenant and isolates cache entries when scope changes", async () => {
    vi.mocked(apiClient.getAuditLogs).mockResolvedValue({ success: true, data: [] });
    const { result, rerender } = renderHook(({ tenant }) => useDashboardAuditLogs(true, 5, tenant), {
      wrapper: wrapper(), initialProps: { tenant: "tenant-one" },
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(apiClient.getAuditLogs).toHaveBeenLastCalledWith({ view: "recent", limit: 5, licenseeId: "tenant-one", purpose: "dashboard-activity-review" });
    rerender({ tenant: "tenant-two" });
    await waitFor(() => expect(apiClient.getAuditLogs).toHaveBeenLastCalledWith({ view: "recent", limit: 5, licenseeId: "tenant-two", purpose: "dashboard-activity-review" }));
  });
});
