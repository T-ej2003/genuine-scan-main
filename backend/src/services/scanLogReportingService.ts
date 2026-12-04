import { Prisma } from "@prisma/client";

import prisma from "../config/database";
import { getQrScanLogReportingViewName } from "./hotEventPartitionService";

type ScanLogHistoryEdgeRow = {
  scannedAt: Date;
  locationName: string | null;
  locationCity: string | null;
  locationRegion: string | null;
  locationCountry: string | null;
  latitude: number | null;
  longitude: number | null;
  device: string | null;
  customerUserId: string | null;
  ownershipId: string | null;
  isTrustedOwnerContext: boolean | null;
};

const LIVE_SCAN_LOG_TABLE = "QrScanLog";
const REPORTING_VIEW = getQrScanLogReportingViewName();
const RELATION_CACHE_TTL_MS = 60_000;

let cachedRelationName = LIVE_SCAN_LOG_TABLE;
let cachedRelationCheckedAt = 0;

const q = (identifier: string) => `"${String(identifier).replace(/"/g, "\"\"")}"`;
const relationSql = (relationName: string) => Prisma.raw(q(relationName));

const relationExists = async (relationName: string) => {
  const rows = await prisma.$queryRaw<Array<{ oid: string | null }>>`
    SELECT to_regclass(${q(relationName)})::text AS "oid"
  `;
  return Boolean(rows[0]?.oid);
};

export const getScanLogReportingRelationName = async () => {
  const now = Date.now();
  if (now - cachedRelationCheckedAt < RELATION_CACHE_TTL_MS) {
    return cachedRelationName;
  }

  cachedRelationCheckedAt = now;
  cachedRelationName = (await relationExists(REPORTING_VIEW)) ? REPORTING_VIEW : LIVE_SCAN_LOG_TABLE;
  return cachedRelationName;
};

export const getQrScanHistoryEdges = async (qrCodeId: string) => {
  const sourceRelation = await getScanLogReportingRelationName();
  const [firstRows, latestRows] = await Promise.all([
    prisma.$queryRaw<ScanLogHistoryEdgeRow[]>(Prisma.sql`
      SELECT
        s."scannedAt" AS "scannedAt",
        s."locationName" AS "locationName",
        s."locationCity" AS "locationCity",
        s."locationRegion" AS "locationRegion",
        s."locationCountry" AS "locationCountry",
        s."latitude" AS "latitude",
        s."longitude" AS "longitude",
        s."device" AS "device",
        s."customerUserId" AS "customerUserId",
        s."ownershipId" AS "ownershipId",
        s."isTrustedOwnerContext" AS "isTrustedOwnerContext"
      FROM ${relationSql(sourceRelation)} s
      WHERE s."qrCodeId" = ${qrCodeId}
      ORDER BY s."scannedAt" ASC, s."id" ASC
      LIMIT 1
    `),
    prisma.$queryRaw<ScanLogHistoryEdgeRow[]>(Prisma.sql`
      SELECT
        s."scannedAt" AS "scannedAt",
        s."locationName" AS "locationName",
        s."locationCity" AS "locationCity",
        s."locationRegion" AS "locationRegion",
        s."locationCountry" AS "locationCountry",
        s."latitude" AS "latitude",
        s."longitude" AS "longitude",
        s."device" AS "device",
        s."customerUserId" AS "customerUserId",
        s."ownershipId" AS "ownershipId",
        s."isTrustedOwnerContext" AS "isTrustedOwnerContext"
      FROM ${relationSql(sourceRelation)} s
      WHERE s."qrCodeId" = ${qrCodeId}
      ORDER BY s."scannedAt" DESC, s."id" DESC
      LIMIT 2
    `),
  ]);

  return {
    first: firstRows[0] || null,
    latestTwo: latestRows,
    sourceRelation,
  };
};
