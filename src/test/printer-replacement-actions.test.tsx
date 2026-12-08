import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PrinterReplacementActions } from "@/components/printing/PrinterReplacementActions";
import apiClient from "@/lib/api-client";

vi.mock("@/lib/api-client", () => ({ default: { connectorMaintenance: vi.fn() } }));

describe("Connector retirement in the Recovery Centre", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetAllMocks();
  });

  it("requires the existing server dispatch fence before requesting permanent retirement", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    vi.mocked(apiClient.connectorMaintenance)
      .mockResolvedValueOnce({ success: true, data: { dispatchFenced: false } })
      .mockResolvedValueOnce({ success: true, data: { dispatchFenced: true } })
      .mockResolvedValueOnce({ success: true, data: { dispatchFenced: true, retired: true } });
    const refreshed = vi.fn();
    render(<PrinterReplacementActions printer={{ id: "printer", name: "Original printer" }} onRetired={refreshed} />);
    const fence = screen.getByRole("button", { name: "Fence dispatch before retirement" });
    fireEvent.click(fence);
    expect(await screen.findByText(/server could not verify/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retire connector registration" })).not.toBeInTheDocument();
    fireEvent.click(fence);
    fireEvent.click(await screen.findByRole("button", { name: "Retire connector registration" }));
    expect(await screen.findByText(/registration retired/i)).toBeInTheDocument();
    expect(apiClient.connectorMaintenance).toHaveBeenLastCalledWith("printer", { action: "retire" });
    expect(refreshed).toHaveBeenCalledOnce();
  });
});
