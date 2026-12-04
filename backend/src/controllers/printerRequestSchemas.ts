import { PrinterCommandLanguage, PrinterConnectionType, PrinterDeliveryMode } from "@prisma/client";
import { z } from "zod";

const NETWORK_DIRECT_LANGUAGE_OPTIONS = [
  PrinterCommandLanguage.ZPL,
  PrinterCommandLanguage.TSPL,
  PrinterCommandLanguage.SBPL,
  PrinterCommandLanguage.EPL,
  PrinterCommandLanguage.DPL,
  PrinterCommandLanguage.HONEYWELL_DP,
  PrinterCommandLanguage.HONEYWELL_FINGERPRINT,
  PrinterCommandLanguage.IPL,
  PrinterCommandLanguage.ZSIM,
  PrinterCommandLanguage.CPCL,
] as const;

const networkDirectPrinterSchema = z.object({
  name: z.string().trim().min(2).max(180),
  vendor: z.string().trim().max(180).optional(),
  model: z.string().trim().max(180).optional(),
  connectionType: z.literal(PrinterConnectionType.NETWORK_DIRECT).default(PrinterConnectionType.NETWORK_DIRECT),
  commandLanguage: z.enum(NETWORK_DIRECT_LANGUAGE_OPTIONS).default(PrinterCommandLanguage.ZPL),
  ipAddress: z.string().trim().min(3).max(120),
  port: z.number().int().min(1).max(65535).default(9100),
  deliveryMode: z.enum([PrinterDeliveryMode.DIRECT, PrinterDeliveryMode.SITE_GATEWAY]).default(PrinterDeliveryMode.DIRECT),
  rotateGatewaySecret: z.boolean().optional(),
  capabilitySummary: z.record(z.string(), z.any()).optional(),
  calibrationProfile: z.record(z.string(), z.any()).optional(),
  isActive: z.boolean().optional(),
  isDefault: z.boolean().optional(),
}).strict();

const networkIppPrinterSchema = z.object({
  name: z.string().trim().min(2).max(180),
  vendor: z.string().trim().max(180).optional(),
  model: z.string().trim().max(180).optional(),
  connectionType: z.literal(PrinterConnectionType.NETWORK_IPP).default(PrinterConnectionType.NETWORK_IPP),
  host: z.string().trim().min(2).max(180).optional(),
  port: z.number().int().min(1).max(65535).default(631),
  resourcePath: z.string().trim().min(1).max(240).default("/ipp/print"),
  tlsEnabled: z.boolean().default(true),
  printerUri: z.string().trim().min(8).max(512).optional(),
  deliveryMode: z.enum([PrinterDeliveryMode.DIRECT, PrinterDeliveryMode.SITE_GATEWAY]).default(PrinterDeliveryMode.DIRECT),
  rotateGatewaySecret: z.boolean().optional(),
  capabilitySummary: z.record(z.string(), z.any()).optional(),
  calibrationProfile: z.record(z.string(), z.any()).optional(),
  isActive: z.boolean().optional(),
  isDefault: z.boolean().optional(),
}).strict();

export const networkPrinterSchema = z.discriminatedUnion("connectionType", [networkDirectPrinterSchema, networkIppPrinterSchema]);
export const networkPrinterUpdateSchema = z.union([
  networkDirectPrinterSchema.partial().extend({ connectionType: z.literal(PrinterConnectionType.NETWORK_DIRECT).optional() }),
  networkIppPrinterSchema.partial().extend({ connectionType: z.literal(PrinterConnectionType.NETWORK_IPP).optional() }),
]);

export const printerIdParamSchema = z.object({
  id: z.string().uuid("Invalid printer id"),
}).strict();
