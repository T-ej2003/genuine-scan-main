import { Badge } from "@/components/ui/badge";
import type { RegisteredPrinterDTO } from "../../../shared/contracts/runtime/printing";

export function OtherSavedPrinters({ printers }: { printers: RegisteredPrinterDTO[] }) {
  if (printers.length === 0) return null;

  return (
    <details className="rounded-lg border p-4 text-sm">
      <summary className="cursor-pointer font-medium">Other saved printer profiles</summary>
      <ul className="mt-3 space-y-2">
        {printers.map((printer) => (
          <li key={printer.id} className="flex flex-wrap items-center justify-between gap-2">
            <span>{printer.name}</span>
            <Badge variant="secondary">{printer.virtualQueue ? "Document queue" :
              !printer.isActive ? "Inactive" : "Other or unverified connector"}</Badge>
          </li>
        ))}
      </ul>
    </details>
  );
}
