import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import Manufacturers from "@/pages/Manufacturers";
import apiClient from "@/lib/api-client";
import { renderWithQueryClient } from "@/test/render-with-query-client";

const toast = vi.fn();
const mockNavigate = vi.fn();

vi.mock("react-router", async () => {
  const actual = await vi.importActual<typeof import("react-router")>("react-router");
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock("@/contexts/AuthContext", () => ({
  useAuth: () => ({
    user: {
      id: "licensee-admin-1",
      role: "licensee_admin",
      licenseeId: "lic-1",
      name: "Licensee Ops",
      email: "ops@example.com",
    },
  }),
}));

vi.mock("@/components/layout/DashboardLayout", () => ({
  DashboardLayout: ({ children }: any) => <div>{children}</div>,
}));

vi.mock("@/hooks/use-toast", () => ({
  useToast: () => ({
    toast,
  }),
}));

vi.mock("@/lib/mutation-events", () => ({
  emitMutationEvent: vi.fn(),
  onMutationEvent: () => () => undefined,
}));

vi.mock("@/lib/api-client", () => ({
  default: {
    getManufacturers: vi.fn(),
    getBatches: vi.fn(),
    getUsers: vi.fn(),
    inviteUser: vi.fn(),
    deactivateManufacturer: vi.fn(),
    restoreManufacturer: vi.fn(),
    hardDeleteManufacturer: vi.fn(),
  },
}));

describe("Manufacturers licensee linking flow", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockNavigate.mockReset();
    toast.mockReset();

    vi.mocked(apiClient.getManufacturers).mockResolvedValue({ success: true, data: [] } as any);
    vi.mocked(apiClient.getBatches).mockResolvedValue({ success: true, data: [] } as any);
    vi.mocked(apiClient.getUsers).mockResolvedValue({ success: true, data: [] } as any);
    vi.mocked(apiClient.inviteUser).mockResolvedValue({
      success: true,
      data: { linkAction: "LINKED_EXISTING" },
    } as any);
  });

  it("offers a bounded second directory page without dropping tenant scope or count", async () => {
    vi.mocked(apiClient.getManufacturers).mockImplementation(async (options) => {
      const offset = typeof options === "object" ? options.offset || 0 : 0;
      return { success: true, data: [{ id: `maker-${offset}`, name: `Factory ${offset}`, email: `factory${offset}@example.test`, isActive: true }],
        meta: { total: 101, limit: 100, offset } };
    });
    renderWithQueryClient(<MemoryRouter><Manufacturers /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("button", { name: "Next manufacturer page" })).not.toBeDisabled());
    fireEvent.click(screen.getByRole("button", { name: "Next manufacturer page" }));
    await waitFor(() => expect(apiClient.getManufacturers).toHaveBeenLastCalledWith({
      licenseeId: "lic-1", includeInactive: true, limit: 100, offset: 100,
    }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Next manufacturer page" })).toBeDisabled());
    expect(screen.getByText(/summaries apply to the selected pages/)).toBeInTheDocument();
  });

  it("links an existing manufacturer into the current licensee scope", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <Manufacturers />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(vi.mocked(apiClient.getManufacturers)).toHaveBeenCalledWith(
        expect.objectContaining({
          licenseeId: "lic-1",
          includeInactive: true,
        })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Invite manufacturer" }));
    fireEvent.change(screen.getByPlaceholderText("Factory A"), { target: { value: "Factory A" } });
    fireEvent.change(screen.getByPlaceholderText("factory@example.com"), { target: { value: "factory@example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Send invite" }));

    await waitFor(() => {
      expect(vi.mocked(apiClient.inviteUser)).toHaveBeenCalledWith(
        expect.objectContaining({
          email: "factory@example.com",
          name: "Factory A",
          role: "MANUFACTURER_ADMIN",
          licenseeId: "lic-1",
          allowExistingInvitedUser: true,
        })
      );
    });

    expect(toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Manufacturer linked",
      })
    );
  });
});
