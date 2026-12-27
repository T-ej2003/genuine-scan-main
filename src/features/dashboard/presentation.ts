export type DashboardGraphView = "scans" | "confidence" | "printed" | "batches";

export const DASHBOARD_GRAPH_OPTIONS: Array<{ id: DashboardGraphView; label: string; description: string }> = [
  { id: "scans", label: "Scans over time", description: "Shows customer scan activity when the data is available." },
  { id: "confidence", label: "Genuine vs suspicious", description: "Compares verified scans with scans that need review." },
  { id: "printed", label: "Labels printed", description: "Tracks labels that have been confirmed as printed." },
  { id: "batches", label: "Top scanned batches", description: "Highlights the batches customers scan most often." },
];
