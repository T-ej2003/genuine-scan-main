import React from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, useNavigate } from "react-router";

import { AuthProvider, useAuth } from "@/contexts/AuthContext";
import apiClient from "@/lib/api-client";

let scope = "initial";
let ready = true;
let refreshListener: ((payload: { user: unknown }) => void) | undefined;
vi.mock("@/lib/api/request-coordinator", () => ({
  clearRequestCoordinator: vi.fn(),
  getRequestCoordinatorScope: () => `${scope}:${ready}`,
  isRequestCoordinatorScopeReady: () => ready,
  isRequestCoordinatorUserCurrent: (user: { id: string }) => ready && scope === user.id,
  setRequestCoordinatorScope: (user: { id: string } | null) => { scope = user?.id || "null"; ready = true; },
}));
vi.mock("@/lib/api-client", () => ({ default: {
  getToken: vi.fn(() => null), setToken: vi.fn(), logout: vi.fn(),
  refreshSession: vi.fn(), getCurrentUser: vi.fn(),
  onSessionRefresh: (callback: typeof refreshListener) => {
    refreshListener = callback;
    return () => { refreshListener = undefined; };
  },
} }));

const user = { id: "actor", email: "actor@example.com", role: "MANUFACTURER_ADMIN", auth: { sessionStage: "ACTIVE" } };
function Probe() {
  const auth = useAuth();
  return <div>{auth.user?.id || "signed-out"}<button onClick={() => void auth.refresh()}>Refresh session</button></div>;
}
function NavigationProbe() {
  const auth = useAuth();
  const navigate = useNavigate();
  return <div><span data-testid="auth-loading">{auth.isLoading ? "loading" : "ready"}</span>
    <span data-testid="navigation-pending">{String(auth.navigationValidationPending)}</span>
    <span>{auth.user?.id || "signed-out"}</span>
    <button onClick={() => navigate("/batches")}>Open batches</button>
    <button onClick={() => navigate("/dashboard")}>Open dashboard</button></div>;
}
const mount = () => render(<MemoryRouter initialEntries={["/dashboard"]}><AuthProvider><Probe /></AuthProvider></MemoryRouter>);

async function mountAuthenticatedNavigation() {
  // Flush the initial route effect before advancing the clock or changing tab scope.
  await act(async () => {
    render(<MemoryRouter initialEntries={["/dashboard"]}><AuthProvider><NavigationProbe /></AuthProvider></MemoryRouter>);
  });
  expect(screen.getByText("actor")).toBeInTheDocument();
  expect(screen.getByTestId("auth-loading")).toHaveTextContent("ready");
  expect(screen.getByTestId("navigation-pending")).toHaveTextContent("false");
  expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(1);
  expect(apiClient.refreshSession).toHaveBeenCalledTimes(1);
}

describe("auth scope refresh", () => {
  beforeEach(() => {
    vi.mocked(apiClient.getCurrentUser).mockReset().mockResolvedValue({ success: false, status: 401 });
    vi.mocked(apiClient.refreshSession).mockReset().mockResolvedValue({ success: false, status: 401 });
  });
  afterEach(() => { cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); vi.clearAllMocks(); scope = "initial"; ready = true; });

  it("hydrates a successful current-user response after the client updates coordinator scope", async () => {
    vi.mocked(apiClient.refreshSession).mockResolvedValue({ success: true, data: { user } } as any);
    vi.mocked(apiClient.getCurrentUser).mockResolvedValueOnce({ success: false, status: 401 })
      .mockImplementation(async () => {
      scope = "actor"; ready = true;
      return { success: true, data: { user } } as any;
    });
    mount();
    await screen.findByText("actor");
    scope = "peer"; ready = false;
    await act(async () => { window.dispatchEvent(new Event("auth:scope-refresh")); });
    await waitFor(() => expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(2));
    expect(screen.getByText("actor")).toBeInTheDocument();
    expect(ready).toBe(true);
  });

  it("keeps an authenticated route visible while a background session check is pending", async () => {
    let now = 100_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    let resolveRefresh: (value: any) => void = () => {};
    vi.mocked(apiClient.refreshSession)
      .mockResolvedValueOnce({ success: true, data: { user } } as any)
      .mockImplementationOnce(() => new Promise(resolve => { resolveRefresh = resolve; }));
    await mountAuthenticatedNavigation();
    now += 61_000;
    fireEvent.click(screen.getByRole("button", { name: "Open batches" }));
    expect(screen.getByTestId("auth-loading")).toHaveTextContent("ready");
    await waitFor(() => expect(apiClient.refreshSession).toHaveBeenCalledTimes(2));
    await act(async () => { resolveRefresh({ success: true, data: { user } }); });
  });

  it("gates navigation while a cross-tab scope validation is pending", async () => {
    let now = 100_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    let resolveMe: (value: any) => void = () => {};
    vi.mocked(apiClient.refreshSession).mockResolvedValue({ success: true, data: { user } } as any);
    vi.mocked(apiClient.getCurrentUser).mockResolvedValueOnce({ success: false, status: 401 })
      .mockImplementation(() => new Promise(resolve => { resolveMe = resolve; }));
    await mountAuthenticatedNavigation();
    scope = "peer"; ready = false;
    await act(async () => { window.dispatchEvent(new Event("auth:scope-refresh")); });
    await waitFor(() => expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(2));
    now += 1_000;
    fireEvent.click(screen.getByRole("button", { name: "Open batches" }));
    expect(screen.getByTestId("navigation-pending")).toHaveTextContent("true");
    await act(async () => { scope = "actor"; ready = true; resolveMe({ success: true, data: { user } }); });
    expect(screen.getByTestId("navigation-pending")).toHaveTextContent("false");
  });

  it("still clears the authenticated view after a terminal background refresh rejection", async () => {
    let now = 100_000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    vi.mocked(apiClient.refreshSession)
      .mockResolvedValueOnce({ success: true, data: { user } } as any)
      .mockResolvedValueOnce({ success: false, status: 401 } as any);
    await mountAuthenticatedNavigation();
    now += 61_000;
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Open batches" })); });
    await screen.findByText("signed-out");
    expect(screen.getByTestId("auth-loading")).toHaveTextContent("ready");
    expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(2);
    expect(apiClient.refreshSession).toHaveBeenCalledTimes(2);

    vi.mocked(apiClient.getCurrentUser).mockResolvedValue({ success: true, data: { user } });
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Open dashboard" })); });
    expect(screen.getByText("actor")).toBeInTheDocument();
    expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(3);
    expect(apiClient.refreshSession).toHaveBeenCalledTimes(2);
  });

  it("adopts a completed implicit refresh without starting another session request", async () => {
    vi.mocked(apiClient.getCurrentUser).mockResolvedValue({ success: true, data: { user } });
    mount();
    await screen.findByText("actor");
    await act(async () => {
      scope = "fresh-actor";
      refreshListener?.({ user: { ...user, id: "fresh-actor" } });
    });
    expect(screen.getByText("fresh-actor")).toBeInTheDocument();
    expect(apiClient.getCurrentUser).toHaveBeenCalledOnce();
    expect(apiClient.refreshSession).not.toHaveBeenCalled();
  });

  it("retries a transient scope refresh after Retry-After", async () => {
    vi.mocked(apiClient.refreshSession).mockResolvedValue({ success: true, data: { user } } as any);
    vi.mocked(apiClient.getCurrentUser)
      .mockResolvedValueOnce({ success: false, status: 401 })
      .mockResolvedValueOnce({ success: false, status: 429, retryAfterSec: 267 } as any)
      .mockImplementationOnce(async () => { scope = "actor"; ready = true; return { success: true, data: { user } } as any; });
    mount();
    await screen.findByText("actor");
    scope = "peer"; ready = false;
    vi.useFakeTimers();
    await act(async () => { window.dispatchEvent(new Event("auth:scope-refresh")); await Promise.resolve(); });
    expect(ready).toBe(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(207_000); });
    expect(apiClient.getCurrentUser).toHaveBeenCalledTimes(3);
    expect(ready).toBe(true);
    expect(screen.getByText("actor")).toBeInTheDocument();
  });
});
