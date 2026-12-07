import { ActionButton } from "@/components/ui/action-button";
import { Button } from "@/components/ui/button";
import type { PrinterInventoryRow } from "@/lib/printer-diagnostics";
import { createUiActionState } from "@/lib/ui-actions";

export function PrinterQueueRemediation({ selectedPrinter, recommendedUsbPrinter, saving, onUseUsb, onUpdateConnector }: {
  selectedPrinter: PrinterInventoryRow;
  recommendedUsbPrinter: PrinterInventoryRow;
  saving: boolean;
  onUseUsb: () => void;
  onUpdateConnector: () => void;
}) {
  return (
    <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-950">
      <div className="font-medium">Network label printer queue is broken</div>
      <div className="mt-1 text-xs leading-5">
        Saved WiFi queue points to{" "}
        {selectedPrinter.windowsPortHost
          ? `${selectedPrinter.windowsPortHost}:${selectedPrinter.windowsPortNumber || 9100}`
          : selectedPrinter.windowsPortName || selectedPrinter.portName || "its saved Windows TCP/IP port"}
        , which is unreachable from this workstation. A ZPL-compatible USB printer is available on{" "}
        {recommendedUsbPrinter.portName || recommendedUsbPrinter.windowsPortName || "USB"}.
        {Number(selectedPrinter.stuckJobCount || 0) > 0
          ? ` Windows queue has ${selectedPrinter.stuckJobCount} stuck MSCQR job${Number(selectedPrinter.stuckJobCount) === 1 ? "" : "s"}.`
          : ""}
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        <ActionButton
          size="sm"
          onClick={onUseUsb}
          state={saving ? createUiActionState("pending", "Switching this workstation to the USB label printer.") : createUiActionState("enabled")}
          idleLabel="Use USB printer"
          pendingLabel="Switching..."
        />
        <Button size="sm" variant="outline" onClick={onUpdateConnector}>
          Update connector
        </Button>
      </div>
    </div>
  );
}
