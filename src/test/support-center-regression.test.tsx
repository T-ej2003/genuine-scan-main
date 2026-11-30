import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import SupportCenter from "@/pages/SupportCenter";
import apiClient from "@/lib/api-client";
import { renderWithQueryClient } from "@/test/render-with-query-client";

const toastMock = vi.hoisted(() => vi.fn());
vi.mock("@/hooks/use-toast", () => ({ useToast: () => ({ toast: toastMock }) }));

vi.mock("@/contexts/AuthContext", () => ({
  useAuth: () => ({
    user: { id: "admin-1", role: "super_admin", name: "Root", email: "root@example.com" },
  }),
}));

vi.mock("@/components/layout/DashboardLayout", () => ({
  DashboardLayout: ({ children }: any) => <div>{children}</div>,
}));

vi.mock("@/lib/api-client", () => ({
  default: {
    getSupportTickets: vi.fn(),
    getSupportIssueReports: vi.fn(),
    respondToSupportIssueReport: vi.fn(),
    getSupportIssueScreenshotUrl: vi.fn(),
    getSupportTicket: vi.fn(),
    getUsers: vi.fn(),
    patchSupportTicket: vi.fn(),
    addSupportTicketMessage: vi.fn(),
    getRequestAccessRecords: vi.fn(),
    patchRequestAccessRecord: vi.fn(),
  },
}));

describe("SupportCenter regression", () => {
  const ticket = {
    id: "ticket-1",
    referenceCode: "SUP-2026-0001",
    status: "OPEN",
    priority: "P2",
    subject: "Customer cannot verify",
    createdAt: "2026-03-01T12:00:00.000Z",
    updatedAt: "2026-03-01T12:00:00.000Z",
    incidentId: "incident-1",
    incident: { id: "incident-1", status: "NEW", severity: "HIGH", qrCodeValue: "TT0000000001" },
    sla: { hasSla: true, dueAt: "2026-03-02T12:00:00.000Z", remainingMinutes: 1440, isBreached: false },
  };

  const detail = {
    ...ticket,
    messages: [],
  };

  const issueReport = {
    id: "report-1",
    title: "Printer failed during pairing",
    description: "Local agent unavailable while opening dashboard.",
    status: "OPEN",
    createdAt: "2026-03-05T14:00:00.000Z",
    autoDetected: true,
    reporterUser: { id: "manufacturer-1", name: "Factory User", email: "factory@example.com", role: "manufacturer" },
    licensee: { id: "lic-1", name: "Acme Brands", prefix: "ACM" },
  };

  const requestAccessRecord = {
    id: "request-access-1",
    referenceCode: "RA-260604-ABC123",
    fullName: "Asha Patel",
    workEmail: "asha@brand.example",
    companyName: "Phase E Brand",
    roleTitle: "Operations lead",
    country: "United Kingdom",
    monthlyGarmentVolume: "25,000 garments",
    message: "We need garment QR authentication for production batches.",
    status: "NEW",
    adminEmailDeliveryStatus: "DRY_RUN",
    acknowledgementEmailDeliveryStatus: "DRY_RUN",
    createdAt: "2026-06-04T18:00:00.000Z",
    updatedAt: "2026-06-04T18:00:00.000Z",
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(apiClient.getSupportTickets).mockResolvedValue({ success: true, data: { tickets: [ticket], total: 1 } } as any);
    vi.mocked(apiClient.getSupportIssueReports).mockResolvedValue({ success: true, data: { reports: [issueReport], total: 1 } } as any);
    vi.mocked(apiClient.respondToSupportIssueReport).mockResolvedValue({ success: true, data: { ...issueReport, status: "RESPONDED" } } as any);
    vi.mocked(apiClient.getSupportIssueScreenshotUrl).mockImplementation((name: string) => `/api/support/reports/files/${name}`);
    vi.mocked(apiClient.getSupportTicket).mockResolvedValue({ success: true, data: detail } as any);
    vi.mocked(apiClient.getUsers).mockResolvedValue({
      success: true,
      data: [{ id: "u1", role: "SUPER_ADMIN", name: "Security Lead", email: "sec@example.com" }],
    } as any);
    vi.mocked(apiClient.patchSupportTicket).mockResolvedValue({ success: true, data: detail } as any);
    vi.mocked(apiClient.addSupportTicketMessage).mockResolvedValue({ success: true, data: { id: "msg-1" } } as any);
    vi.mocked(apiClient.getRequestAccessRecords).mockResolvedValue({
      success: true,
      data: { records: [requestAccessRecord], total: 1 },
    } as any);
    vi.mocked(apiClient.patchRequestAccessRecord).mockResolvedValue({
      success: true,
      data: { ...requestAccessRecord, status: "REVIEWING" },
    } as any);
  });

  it("preserves an operator's case selection after opening a deep link and refreshing", async () => {
    const other = { ...ticket, id: "ticket-2", referenceCode: "SUP-2026-0002", subject: "Printer pairing question" };
    vi.mocked(apiClient.getSupportTickets)
      .mockResolvedValueOnce({ success: true, data: { tickets: [ticket, other], total: 2 } })
      .mockResolvedValue({ success: true, data: { tickets: [{ ...ticket, priority: "P1" }, other], total: 2 } });
    vi.mocked(apiClient.getSupportTicket).mockImplementation(async (id) => ({
      success: true, data: { ...(id === other.id ? other : ticket), messages: [] },
    }));
    renderWithQueryClient(<MemoryRouter initialEntries={["/support?ticketId=ticket-1"]}><SupportCenter /></MemoryRouter>);
    await waitFor(() => expect(apiClient.getSupportTicket).toHaveBeenCalledWith(ticket.id));
    fireEvent.click(screen.getByText(other.subject));
    await waitFor(() => expect(apiClient.getSupportTicket).toHaveBeenLastCalledWith(other.id));
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(apiClient.getSupportTickets).toHaveBeenCalledTimes(2));
    await screen.findByText("P1", { selector: "[data-testid='support-ticket-row'] *" });
    expect(apiClient.getSupportTicket).toHaveBeenLastCalledWith(other.id);
    expect(screen.getAllByTestId("support-ticket-row")[1]).toHaveClass("bg-cyan-50/70");
  });

  it("shows a report read failure separately from a successful empty queue", async () => {
    vi.mocked(apiClient.getSupportIssueReports).mockResolvedValue({ success: false, status: 503, error: "Support is temporarily unavailable." });
    renderWithQueryClient(<MemoryRouter><SupportCenter /></MemoryRouter>);
    expect(await screen.findByText("Could not load help requests")).toBeInTheDocument();
    expect(screen.queryByText("No new help requests")).not.toBeInTheDocument();
    vi.mocked(apiClient.getSupportIssueReports).mockResolvedValue({ success: true, data: { reports: [], total: 0 } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("No new help requests")).toBeInTheDocument();
  });

  it("refreshes the empty case queue without requesting a case with no identity", async () => {
    vi.mocked(apiClient.getSupportTickets).mockResolvedValue({ success: true, data: { tickets: [], total: 0 } });
    renderWithQueryClient(<MemoryRouter><SupportCenter /></MemoryRouter>);
    await screen.findByRole("button", { name: "Refresh" });
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(apiClient.getSupportTickets).toHaveBeenCalledTimes(2));
    expect(apiClient.getSupportTicket).not.toHaveBeenCalled();
  });

  it("loads detail and allows workflow save + message append", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <SupportCenter />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(vi.mocked(apiClient.getSupportTickets)).toHaveBeenCalled();
      expect(vi.mocked(apiClient.getSupportTicket)).toHaveBeenCalledWith(ticket.id);
    });

    fireEvent.change(await screen.findByPlaceholderText("Add a note for the team or a customer-ready message..."), {
      target: { value: "Escalated to L2 for root-cause trace." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add note" }));

    await waitFor(() => {
      expect(vi.mocked(apiClient.addSupportTicketMessage)).toHaveBeenCalledWith(
        ticket.id,
        expect.objectContaining({
          message: "Escalated to L2 for root-cause trace.",
          isInternal: true,
        })
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      expect(vi.mocked(apiClient.patchSupportTicket)).toHaveBeenCalledWith(
        ticket.id,
        expect.objectContaining({
          status: "OPEN",
          assignedToUserId: null,
        })
      );
    });
  });

  it("responds to incoming issue reports and calls the response API", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <SupportCenter />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Printer failed during pairing")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText("Tell the user what happens next."), {
      target: { value: "We reviewed the issue. Reopen the dashboard after the print agent is running." },
    });

    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));

    await waitFor(() => {
      expect(vi.mocked(apiClient.respondToSupportIssueReport)).toHaveBeenCalledWith(
        issueReport.id,
        expect.objectContaining({
          message: "We reviewed the issue. Reopen the dashboard after the print agent is running.",
          status: "RESPONDED",
        })
      );
    });
  });

  it.each([
    ["PENDING", "Email delivery is pending."],
    ["SENT", "email was sent."],
    ["FAILED", "email delivery failed."],
    ["UNKNOWN", "email delivery could not be confirmed."],
    ["DRY_RUN", "email delivery was simulated."],
    ["NOT_SENT", "without an email recipient."],
  ])("describes %s support email status accurately", async (status, expected) => {
    vi.mocked(apiClient.respondToSupportIssueReport).mockResolvedValue({
      success: true, data: { ...issueReport, status: "RESPONDED", emailDeliveryStatus: status },
    } as any);
    renderWithQueryClient(<MemoryRouter><SupportCenter /></MemoryRouter>);
    await screen.findByText("Printer failed during pairing");
    fireEvent.change(screen.getByPlaceholderText("Tell the user what happens next."), {
      target: { value: "We reviewed the printer issue." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));
    await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({
      description: expect.stringContaining(expected),
    })));
  });

  it.each(["UNKNOWN", "FAILED"])("does not claim a new email was queued when %s response is replayed", async (status) => {
    vi.mocked(apiClient.respondToSupportIssueReport).mockResolvedValue({
      success: true, data: { ...issueReport, status: "RESPONDED", emailDeliveryStatus: status, replayed: true },
    } as any);
    renderWithQueryClient(<MemoryRouter><SupportCenter /></MemoryRouter>);
    await screen.findByText("Printer failed during pairing");
    fireEvent.change(screen.getByPlaceholderText("Tell the user what happens next."), {
      target: { value: "We reviewed the printer issue." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));
    await waitFor(() => expect(toastMock).toHaveBeenCalledWith(expect.objectContaining({
      title: "Response already saved",
      description: expect.stringContaining(`No new email was queued. Current delivery status: ${status === "UNKNOWN" ? "Unknown" : "Failed"}.`),
    })));
  });

  it("shows request access intake and updates status", async () => {
    renderWithQueryClient(
      <MemoryRouter>
        <SupportCenter />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Phase E Brand")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByPlaceholderText("Next step, owner, or qualification note."), {
      target: { value: "Ask for garment volume proof before invite." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Reviewing" }));

    await waitFor(() => {
      expect(vi.mocked(apiClient.patchRequestAccessRecord)).toHaveBeenCalledWith(
        requestAccessRecord.id,
        expect.objectContaining({
          status: "REVIEWING",
          internalNote: "Ask for garment volume proof before invite.",
        })
      );
    });
  });

  it("shows an empty request access queue without an error banner", async () => {
    vi.mocked(apiClient.getRequestAccessRecords).mockResolvedValue({
      success: true,
      data: { records: [], total: 0 },
    } as any);

    renderWithQueryClient(
      <MemoryRouter>
        <SupportCenter />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("No access requests")).toBeInTheDocument();
    });

    expect(screen.queryByText("Could not load access requests")).not.toBeInTheDocument();
    expect(screen.queryByText("Failed to load request access records")).not.toBeInTheDocument();
  });
});
