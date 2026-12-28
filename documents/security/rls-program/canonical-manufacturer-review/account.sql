-- psql -X with explicit reviewed variables. Stop writers and drain existing sessions first.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL row_security = off;
SELECT set_config('migration.subject', :'subject', true),set_config('migration.brand', :'brand', true),
       set_config('migration.organization', :'organization', true),set_config('migration.original', :'original', true),
       set_config('migration.direction', :'direction', true),set_config('migration.review', :'review', true),
       set_config('migration.version', :'version', true);
DO $transition$
DECLARE
  u public."User"%ROWTYPE;
  legacy text:=current_setting('migration.original');
  direction text:=current_setting('migration.direction');
  review text:=current_setting('migration.review');
  destination public."UserRole";
BEGIN
  SELECT * INTO STRICT u FROM public."User" WHERE id=current_setting('migration.subject') FOR UPDATE;
  IF legacy NOT IN ('MANUFACTURER','MANUFACTURER_USER') OR direction NOT IN ('forward','inverse')
     OR review !~ '^[A-Za-z0-9_-]{6,80}$'
     OR u.role::text IS DISTINCT FROM (CASE WHEN direction='forward' THEN legacy ELSE 'MANUFACTURER_ADMIN' END)
     OR u."updatedAt" IS DISTINCT FROM current_setting('migration.version')::timestamp
     OR u."licenseeId" IS DISTINCT FROM current_setting('migration.brand')
     OR u."orgId" IS DISTINCT FROM current_setting('migration.organization')
     OR NOT u."isActive" OR u.status<>'ACTIVE' OR u."emailVerifiedAt" IS NULL OR u."passwordHash" IS NULL
     OR u."disabledAt" IS NOT NULL OR u."deletedAt" IS NOT NULL OR u."pendingEmail" IS NOT NULL
     OR (SELECT count(*) FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"=u.id)<>1
     OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" m JOIN public."Licensee" l ON l.id=m."licenseeId"
       JOIN public."Organization" o ON o.id=l."orgId"
       WHERE m."manufacturerId"=u.id AND m."isPrimary" AND l.id=u."licenseeId" AND o.id=u."orgId"
         AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
     OR EXISTS (SELECT 1 FROM public."Invite" i WHERE lower(i.email)=lower(u.email) AND i."usedAt" IS NULL AND i."expiresAt">now())
     -- Require separate review in either direction while station ownership or outcome is unresolved.
     OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."manufacturerId"=u.id
       AND (j.status IN ('PENDING','SENT','PAUSED','PARTIALLY_COMPLETED') OR j."pipelineState"='NEEDS_OPERATOR_ACTION'))
     OR EXISTS (SELECT 1 FROM public."PrintSession" s WHERE s."manufacturerId"=u.id
       AND (s.status IN ('ACTIVE','PAUSED','RESUME_PENDING','RETRY_WAITING','STOPPING')
         OR EXISTS (SELECT 1 FROM public."PrintItem" i WHERE i."printSessionId"=s.id
           AND (i.state IN ('RESERVED','ISSUED','AGENT_ACKED','FROZEN') OR i."pipelineState"='NEEDS_OPERATOR_ACTION'))))
     OR EXISTS (SELECT 1 FROM public."AuditLog" WHERE "entityId"=u.id AND action='MANUFACTURER_ROLE_TRANSITION'
       AND details->>'review'=review AND details->>'direction'=direction)
     OR (direction='inverse' AND NOT EXISTS (SELECT 1 FROM public."AuditLog" WHERE "entityId"=u.id
       AND action='MANUFACTURER_ROLE_TRANSITION' AND details->>'review'=review AND details->>'from'=legacy
       AND details->>'direction'='forward' AND (details->>'version')::timestamp=u."updatedAt"))
  THEN RAISE EXCEPTION 'Account requires separate review'; END IF;
  destination:=(CASE WHEN direction='forward' THEN 'MANUFACTURER_ADMIN' ELSE legacy END)::public."UserRole";
  UPDATE public."RefreshToken" SET "revokedAt"=coalesce("revokedAt",now()),
    "revokedReason"=coalesce("revokedReason",'ROLE_TRANSITION'),
    "sessionCapabilityRevokedAt"=coalesce("sessionCapabilityRevokedAt",now())
    WHERE "userId"=u.id AND ("revokedAt" IS NULL OR "sessionCapabilityRevokedAt" IS NULL);
  UPDATE public."PasswordReset" SET "usedAt"=now() WHERE "userId"=u.id AND "usedAt" IS NULL;
  UPDATE public."InviteActivationChallenge" SET "supersededAt"=now()
    WHERE "userId"=u.id AND "consumedAt" IS NULL AND "supersededAt" IS NULL;
  UPDATE public."User" SET role=destination,"updatedAt"=clock_timestamp() WHERE id=u.id RETURNING "updatedAt" INTO STRICT u."updatedAt";
  INSERT INTO public."AuditLog"(id,"orgId","licenseeId",action,"entityType","entityId",details)
    VALUES(gen_random_uuid()::text,u."orgId",u."licenseeId",'MANUFACTURER_ROLE_TRANSITION','User',u.id,
      jsonb_build_object('review',review,'direction',direction,'from',u.role,'to',destination,'operator',session_user,'version',u."updatedAt"));
END
$transition$;
COMMIT;
