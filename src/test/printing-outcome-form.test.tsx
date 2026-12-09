import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PrintOutcomeForm } from "@/components/batches/PrintOutcomeForm";
import apiClient from "@/lib/api-client";

vi.mock("@/lib/api-client", () => ({ default: { recordPrintObservation: vi.fn() } }));

describe("Print outcome inspection", () => {
  beforeEach(() => vi.resetAllMocks());

  it("requires the original scan for a readable label and retains the submission ID on retry", async () => {
    vi.mocked(apiClient.recordPrintObservation).mockRejectedValueOnce(new Error("connection lost"))
      .mockResolvedValueOnce({ success: true });
    const recorded = vi.fn();
    render(<PrintOutcomeForm jobId="job" itemId="item" attemptId="attempt" canVerifyQr onRecorded={recorded} />);
    fireEvent.change(screen.getByLabelText("Physical outcome"), { target: { value: "PRINTED_READABLE" } });
    fireEvent.change(screen.getByLabelText("Inspection notes"), { target: { value: "Finished label inspected" } });
    const save = screen.getByRole("button", { name: "Save inspection" });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Original QR scan link"), { target: { value: "https://example.test/scan?t=synthetic-token" } });
    fireEvent.click(save);
    expect(await screen.findByRole("status")).toHaveTextContent("Retry with the same details");
    fireEvent.click(save);
    expect(await screen.findByText(/inspection recorded/i)).toBeInTheDocument();
    const [first, second] = vi.mocked(apiClient.recordPrintObservation).mock.calls;
    expect(second).toEqual(first);
    expect(first[1]).toMatchObject({ itemId: "item", attemptId: "attempt", outcome: "PRINTED_READABLE" });
    expect(recorded).toHaveBeenCalledOnce();
  });

  it("records uncertainty without a scan when original QR verification is unavailable", async () => {
    vi.mocked(apiClient.recordPrintObservation).mockResolvedValueOnce({ success: true });
    render(<PrintOutcomeForm jobId="job" itemId="item" attemptId="attempt" canVerifyQr={false} onRecorded={vi.fn()} />);
    expect(screen.getByRole("option", { name: "Printed completely and readable" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Physical outcome"), { target: { value: "UNKNOWN" } });
    fireEvent.change(screen.getByLabelText("Inspection notes"), { target: { value: "No conclusive physical output" } });
    fireEvent.click(screen.getByRole("button", { name: "Save inspection" }));
    expect(await screen.findByText(/inspection recorded/i)).toBeInTheDocument();
    const [[, input]] = vi.mocked(apiClient.recordPrintObservation).mock.calls;
    expect(input.outcome).toBe("UNKNOWN");
    expect(input).not.toHaveProperty("qrScan");
  });
});
