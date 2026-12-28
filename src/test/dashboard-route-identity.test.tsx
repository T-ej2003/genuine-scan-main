import { Suspense, useEffect, useState, type ReactNode } from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { User } from "@/types";

afterEach(() => {
  vi.doUnmock("@/pages/Dashboard");
  vi.doUnmock("@/features/printing/manufacturer-printer-runtime");
});

it.each(["direct", "pending preload", "completed preload"] as const)(
  "retains workspace state and subscriptions after %s",
  async (navigation) => {
    vi.resetModules();
    let resolveModules!: () => void;
    const moduleGate = new Promise<void>((resolve) => { resolveModules = resolve; });
    const stop = vi.fn();
    const subscribe = vi.fn((_id: string) => stop);
    vi.doMock("@/features/printing/manufacturer-printer-runtime", async () => {
      await moduleGate;
      return {
        ManufacturerPrinterRuntimeProvider({ user, children }: { user: User; children: ReactNode }) {
          useEffect(() => subscribe(user.id), [user.id]);
          return <>{children}</>;
        },
      };
    });
    vi.doMock("@/pages/Dashboard", async () => {
      await moduleGate;
      return {
        default: function Dashboard() {
          const [open, setOpen] = useState(false);
          return open ? (
            <div role="dialog"><input aria-label="Unsaved label" /></div>
          ) : <button onClick={() => setOpen(true)}>Open setup</button>;
        },
      };
    });
    const { overview, printerRuntime } = await import("@/app/dashboard-route");
    const Workspace = ({ user, revision }: { user: User; revision: number }) => {
      const Dashboard = overview.component;
      const Runtime = printerRuntime.component;
      return (
        <Suspense fallback="Loading workspace">
          <Runtime user={user}><Dashboard /><span>{revision}</span></Runtime>
        </Suspense>
      );
    };
    if (navigation !== "direct") {
      overview.prepare();
      printerRuntime.prepare();
    }
    if (navigation === "completed preload") {
      resolveModules();
      await Promise.all([import("@/pages/Dashboard"), import("@/features/printing/manufacturer-printer-runtime")]);
    }
    const user = { id: "manufacturer-a", role: "manufacturer" } as User;
    const view = render(<Workspace user={user} revision={0} />);
    if (navigation !== "completed preload") {
      expect(screen.getByText("Loading workspace")).toBeInTheDocument();
      await act(async () => { resolveModules(); });
    } else {
      expect(screen.queryByText("Loading workspace")).toBeNull();
    }
    fireEvent.click(await screen.findByRole("button", { name: "Open setup" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Unsaved label" }), { target: { value: "Draft label" } });
    view.rerender(<Workspace user={user} revision={1} />);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "Unsaved label" })).toHaveValue("Draft label");
    expect(subscribe.mock.calls).toEqual([[user.id]]);
    expect(stop).toHaveBeenCalledTimes(0);

    view.rerender(<Workspace user={{ ...user, id: "manufacturer-b" }} revision={2} />);
    expect(subscribe.mock.calls).toEqual([[user.id], ["manufacturer-b"]]);
    expect(stop).toHaveBeenCalledTimes(1);
    view.unmount();
    expect(stop).toHaveBeenCalledTimes(2);
  },
);
