-- Metadata only. Run under an independently approved, complete inventory identity.
BEGIN READ ONLY;
SET LOCAL row_security = off; -- error rather than silently reporting a filtered inventory
SELECT u.id,u.role,u.status,u."isActive",u."orgId",u."licenseeId",u."updatedAt",
       u."emailVerifiedAt" IS NOT NULL AS verified,
       (SELECT array_agg(m."licenseeId" ORDER BY m."licenseeId") FROM public."ManufacturerLicenseeLink" m WHERE m."manufacturerId"=u.id) AS links,
       (SELECT count(*) FROM public."RefreshToken" r WHERE r."userId"=u.id AND r."revokedAt" IS NULL AND r."expiresAt">now()) AS live_sessions
FROM public."User" u WHERE u.role IN ('MANUFACTURER','MANUFACTURER_USER') ORDER BY u.id;
SELECT i.id,i.role,i."orgId",i."licenseeId",i."expiresAt",u.id AS account,u.role AS account_role
FROM public."Invite" i LEFT JOIN public."User" u ON lower(i.email)=lower(u.email)
WHERE i."usedAt" IS NULL AND i."expiresAt">now() AND
 (i.role IN ('MANUFACTURER','MANUFACTURER_USER') OR u.role IN ('MANUFACTURER','MANUFACTURER_USER'));
COMMIT;
