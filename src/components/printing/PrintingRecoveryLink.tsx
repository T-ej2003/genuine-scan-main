import { APP_PATHS } from "@/app/route-metadata";
import { Button } from "@/components/ui/button";

export function printingRecoveryPath(context: { printerId?: string | null; jobId?: string | null } = {}) {
  const params = new URLSearchParams({ recovery: "1" });
  if (context.printerId) params.set("printerId", context.printerId);
  if (context.jobId) params.set("jobId", context.jobId);
  return `${APP_PATHS.printerSetup}?${params}`;
}

export function PrintingRecoveryLink({ printerId, jobId, onOpen, primary = false }: {
  printerId?: string | null;
  jobId?: string | null;
  onOpen?: () => void;
  primary?: boolean;
}) {
  return <Button asChild variant={primary ? "default" : "outline"}>
    <a href={printingRecoveryPath({ printerId, jobId })} onClick={onOpen}>Printing Recovery Centre</a>
  </Button>;
}
