-- Run the fixed file with psql -X -v ON_ERROR_STOP=1 and the approved inventory identity.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '30s';
SET LOCAL lock_timeout = '2s';
SET LOCAL row_security = off;

SELECT migration_name AS name, checksum AS sha256,
       finished_at IS NOT NULL AND rolled_back_at IS NULL AS complete
FROM public."_prisma_migrations" ORDER BY migration_name;

WITH manufacturers AS (
  SELECT u.id, u.role, u.status, u."isActive", u."deletedAt",
         count(DISTINCT l."licenseeId") AS brands,
         count(DISTINCT b."orgId") AS organizations
  FROM public."User" u
  LEFT JOIN public."ManufacturerLicenseeLink" l ON l."manufacturerId" = u.id
  LEFT JOIN public."Licensee" b ON b.id = l."licenseeId"
  WHERE u.role IN ('MANUFACTURER_ADMIN','MANUFACTURER','MANUFACTURER_USER')
  GROUP BY u.id
)
SELECT role, status, "isActive", "deletedAt" IS NOT NULL AS deleted,
       count(*) AS accounts,
       count(*) FILTER (WHERE brands > 1) AS multi_brand_accounts,
       count(*) FILTER (WHERE organizations > 1) AS cross_organization_accounts,
       sum((SELECT count(*) FROM public."RefreshToken" r
            WHERE r."userId" = m.id AND r."revokedAt" IS NULL AND r."expiresAt" > now())) AS live_refresh_credentials
FROM manufacturers m GROUP BY role, status, "isActive", "deletedAt" IS NOT NULL
ORDER BY role, status, "isActive", deleted;

SELECT i.role, count(*) AS pending_invitations,
       count(*) FILTER (WHERE EXISTS (
         SELECT FROM public."User" u WHERE lower(u.email) = lower(i.email)
         AND u.role IN ('MANUFACTURER','MANUFACTURER_USER'))) AS tied_to_legacy_account
FROM public."Invite" i
WHERE i."usedAt" IS NULL AND i."expiresAt" > now() AND
  (i.role IN ('MANUFACTURER_ADMIN','MANUFACTURER','MANUFACTURER_USER') OR EXISTS (
    SELECT FROM public."User" u WHERE lower(u.email) = lower(i.email)
    AND u.role IN ('MANUFACTURER','MANUFACTURER_USER')))
GROUP BY i.role ORDER BY i.role;

SELECT "trustStatus", "revokedAt" IS NOT NULL AS revoked, count(*) AS registrations
FROM public."PrinterRegistration"
GROUP BY "trustStatus", "revokedAt" IS NOT NULL ORDER BY "trustStatus", revoked;

SELECT CASE WHEN s."connectorVersion" ~ '^[0-9]{4}\.[0-9]+\.[0-9]+(\.[0-9]+)?$'
       THEN s."connectorVersion" ELSE '[unknown]' END AS last_observed_version,
       count(*) AS registrations
FROM public."PrinterRegistration" r
LEFT JOIN LATERAL (
  SELECT "connectorVersion" FROM public."PrinterAgentSession" s
  WHERE s."registrationId" = r.id AND s."lastSignedHeartbeatAt" IS NOT NULL
  ORDER BY s."lastSignedHeartbeatAt" DESC, s.id DESC LIMIT 1
) s ON true
WHERE r."revokedAt" IS NULL
GROUP BY last_observed_version ORDER BY last_observed_version;

SELECT status, "pipelineState", count(*) AS jobs
FROM public."PrintJob"
WHERE status IN ('PENDING','SENT','PAUSED','PARTIALLY_COMPLETED')
   OR "pipelineState" = 'NEEDS_OPERATOR_ACTION'
GROUP BY status, "pipelineState" ORDER BY status, "pipelineState";

SELECT s.status, count(*) AS sessions
FROM public."PrintSession" s
WHERE s.status IN ('ACTIVE','PAUSED','RESUME_PENDING','RETRY_WAITING','STOPPING')
   OR EXISTS (SELECT FROM public."PrintItem" i WHERE i."printSessionId" = s.id
     AND (i.state IN ('RESERVED','ISSUED','AGENT_ACKED','FROZEN') OR i."pipelineState" = 'NEEDS_OPERATOR_ACTION'))
GROUP BY s.status ORDER BY s.status;

SELECT state, "pipelineState", count(*) AS items
FROM public."PrintItem"
WHERE state IN ('RESERVED','ISSUED','AGENT_ACKED','FROZEN') OR "pipelineState" = 'NEEDS_OPERATOR_ACTION'
GROUP BY state, "pipelineState" ORDER BY state, "pipelineState";
COMMIT;
