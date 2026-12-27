CREATE OR REPLACE FUNCTION app_auth.claim_refresh_token_rotation(
  p_hashes text[], p_checked_at timestamp without time zone, p_request_id text
) RETURNS TABLE("disposition" text,"tokenId" text,"userId" text,"role" text,"organizationId" text,
  "licenseeId" text,"manufacturerId" text,"authAssurance" text,"expiresAt" timestamp without time zone,
  "authenticatedAt" timestamp without time zone,"mfaVerifiedAt" timestamp without time zone)
LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,public AS $fn$
DECLARE t record; u record; selected_licensee text; selected_manufacturer text; candidate_count integer;
BEGIN
  PERFORM app_auth.b01_bind_bearer(p_hashes,p_request_id);
  IF p_checked_at IS NULL OR abs(extract(epoch FROM p_checked_at-clock_timestamp())) > 300 THEN
    RAISE EXCEPTION 'B01_REFRESH_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  SELECT count(*) INTO candidate_count FROM public."RefreshToken" rt WHERE rt."tokenHash"=ANY(p_hashes);
  IF candidate_count=0 THEN RETURN; END IF;
  IF candidate_count<>1 THEN RAISE EXCEPTION 'B01_REFRESH_CLAIM_AMBIGUOUS' USING ERRCODE='42501'; END IF;
  SELECT rt.id,rt."userId",rt."orgId",rt."revokedAt",rt."replacedByTokenHash",rt."expiresAt",
    rt."authenticatedAt",rt."mfaVerifiedAt",rt."rotationRequestId"
    INTO t FROM public."RefreshToken" rt WHERE rt."tokenHash"=ANY(p_hashes) FOR UPDATE;
  PERFORM app_auth.b01_bind_predecessor(t.id,t."userId",t."orgId",'claim');
  SELECT usr.id,usr.email,usr.name,usr.role,usr."orgId",usr."licenseeId",usr.status,usr."isActive",usr."disabledAt",usr."deletedAt",usr."emailVerifiedAt" INTO u FROM public."User" usr WHERE usr.id=t."userId";
  IF NOT FOUND OR u.role::text IN ('MANUFACTURER','MANUFACTURER_USER') OR NOT u."isActive"  OR u."status"::text<>'ACTIVE' OR u."disabledAt" IS NOT NULL OR u."deletedAt" IS NOT NULL THEN
    PERFORM set_config('app.b01_operation','account-unavailable',true);
    UPDATE public."RefreshToken" rt SET "revokedAt"=p_checked_at,"revokedReason"='ACCOUNT_UNAVAILABLE',"lastUsedAt"=p_checked_at
      WHERE rt."userId"=t."userId" AND rt."revokedAt" IS NULL;
    PERFORM app_auth.b01_audit('AUTH_REFRESH_DISABLED_DENIED',t.id,p_checked_at);
    RETURN QUERY SELECT 'REVOKED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt"; RETURN;
  END IF;
  IF t."revokedAt" IS NOT NULL THEN
    IF t."replacedByTokenHash" IS NOT NULL THEN
      PERFORM set_config('app.b01_operation','reuse-revoke',true);
      UPDATE public."RefreshToken" rt SET "revokedAt"=p_checked_at,"revokedReason"='REUSE_DETECTED',"lastUsedAt"=p_checked_at
        WHERE rt."userId"=t."userId" AND rt."revokedAt" IS NULL;
      PERFORM app_auth.b01_audit('AUTH_REFRESH_REUSE_DETECTED',t.id,p_checked_at);
      RETURN QUERY SELECT 'REUSE_DETECTED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt";
    ELSE RETURN QUERY SELECT 'REVOKED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt"; END IF;
    RETURN;
  END IF;
  IF t."expiresAt"<=p_checked_at THEN
    UPDATE public."RefreshToken" rt SET "revokedAt"=p_checked_at,"revokedReason"='EXPIRED',"lastUsedAt"=p_checked_at WHERE rt.id=t.id;
    PERFORM app_auth.b01_audit('AUTH_REFRESH_EXPIRED',t.id,p_checked_at);
    RETURN QUERY SELECT 'EXPIRED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt"; RETURN;
  END IF;
  IF t."rotationRequestId" IS NOT NULL AND t."rotationRequestId" IS DISTINCT FROM p_request_id THEN
    RETURN QUERY SELECT 'REVOKED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt"; RETURN;
  END IF;
  IF u.role::text='MANUFACTURER_ADMIN' THEN
    SELECT l.id INTO selected_licensee FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=u.id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive" ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId" LIMIT 1;
    IF selected_licensee IS NULL THEN
      PERFORM set_config('app.b01_operation','stale-membership',true);
      UPDATE public."RefreshToken" rt SET "revokedAt"=p_checked_at,"revokedReason"='STALE_MEMBERSHIP',"lastUsedAt"=p_checked_at WHERE rt."userId"=u.id AND rt."revokedAt" IS NULL;
      PERFORM app_auth.b01_audit('AUTH_REFRESH_STALE_MEMBERSHIP_DENIED',t.id,p_checked_at);
      RETURN QUERY SELECT 'REVOKED',t.id,t."userId",NULL,NULL,NULL,NULL,NULL,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt"; RETURN;
    END IF;
    selected_manufacturer:=u.id;
  ELSIF u.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
    SELECT l.id INTO selected_licensee FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=u."licenseeId" AND l."orgId" IS NOT DISTINCT FROM t."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF selected_licensee IS NULL THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501'; END IF;
  ELSIF u."orgId" IS DISTINCT FROM t."orgId" THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501';
  ELSE selected_licensee:=u."licenseeId"; selected_manufacturer:=NULL; END IF;
  UPDATE public."RefreshToken" rt SET "rotationRequestId"=p_request_id,"rotationClaimedAt"=coalesce(rt."rotationClaimedAt",p_checked_at) WHERE rt.id=t.id;
  RETURN QUERY SELECT 'ACTIVE',t.id,u.id,u.role::text,t."orgId",selected_licensee,selected_manufacturer,
    CASE WHEN t."mfaVerifiedAt" IS NULL THEN 'password-verified' ELSE 'mfa-verified' END,t."expiresAt",t."authenticatedAt",t."mfaVerifiedAt";
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.load_refresh_session_state(
  p_token_id text,p_hashes text[],p_requested_licensee_id text,p_requested_scope_version text,p_checked_at timestamp without time zone,p_request_id text
) RETURNS TABLE("userId" text,"email" text,"name" text,"role" text,"legacyLicenseeId" text,"legacyOrganizationId" text,"emailVerifiedAt" timestamp without time zone,"sessionLicenseeId" text,"sessionOrganizationId" text,"scopeVersion" text,"selectedLicenseeId" text,"selectedLicenseeName" text,"selectedLicenseePrefix" text,"selectedLicenseeBrandName" text,"selectedLicenseeOrganizationId" text,"linkedLicensees" jsonb,"mfaRequired" boolean,"mfaEnabled" boolean,"mfaEnrolled" boolean,"mfaLastUsedAt" timestamp without time zone,"mfaMethods" text[],"mfaPreferredMethod" text)
LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,public AS $fn$
DECLARE t record; u record; selected record; links jsonb; mfa_enabled boolean; mfa_last timestamp without time zone; methods text[];
BEGIN
  PERFORM app_auth.b01_bind_bearer(p_hashes,p_request_id);
  SELECT rt.id,rt."userId",rt."orgId",rt."revokedAt",rt."expiresAt",rt."rotationRequestId"
    INTO t FROM public."RefreshToken" rt WHERE rt.id=p_token_id AND rt."tokenHash"=ANY(p_hashes) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM app_auth.b01_bind_predecessor(t.id,t."userId",t."orgId",'load-state');
  IF t."revokedAt" IS NOT NULL OR t."expiresAt"<=p_checked_at OR t."rotationRequestId" IS DISTINCT FROM p_request_id THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501'; END IF;
  SELECT usr.id,usr.email,usr.name,usr.role,usr."orgId",usr."licenseeId",usr.status,usr."isActive",usr."disabledAt",usr."deletedAt",usr."emailVerifiedAt" INTO u FROM public."User" usr WHERE usr.id=t."userId" AND usr.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND usr."isActive" AND usr."status"::text='ACTIVE' AND usr."disabledAt" IS NULL AND usr."deletedAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501'; END IF;
  SELECT coalesce(bool_or(x.enabled),false),max(x."lastUsedAt"),coalesce(array_agg(DISTINCT x.method) FILTER (WHERE x.enabled),'{}'::text[]) INTO mfa_enabled,mfa_last,methods FROM (
    SELECT amc."isEnabled" AS enabled,amc."lastUsedAt",'TOTP'::text AS method FROM public."AdminMfaCredential" amc WHERE amc."userId"=u.id
    UNION ALL SELECT TRUE,awc."lastUsedAt",'WEBAUTHN' FROM public."AdminWebAuthnCredential" awc WHERE awc."userId"=u.id
    UNION ALL SELECT TRUE,umf."lastUsedAt",umf.type FROM public."UserMfaFactor" umf WHERE umf."userId"=u.id AND umf."disabledAt" IS NULL AND umf.type IN ('TOTP','WEBAUTHN')
  ) x;
  IF EXISTS (SELECT 1 FROM public."UserBackupCode" ubc WHERE ubc."userId"=u.id AND ubc."usedAt" IS NULL) AND 'TOTP'=ANY(methods) THEN methods:=array_append(methods,'BACKUP_CODE'); END IF;
  IF u.role::text='MANUFACTURER_ADMIN' THEN
    SELECT l.id,l.name,l.prefix,l."brandName",l."orgId",ml."isPrimary",ml."updatedAt" INTO selected FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=u.id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive" AND (p_requested_licensee_id IS NULL OR l.id=p_requested_licensee_id) ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId" LIMIT 1;
    IF NOT FOUND THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_requested_licensee_id IS NOT NULL AND (p_requested_scope_version IS NULL OR to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')<>p_requested_scope_version) THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_STALE' USING ERRCODE='42501'; END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'brandName',l."brandName",'orgId',l."orgId",'isPrimary',ml."isPrimary",'scopeVersion',to_char(ml."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId"),'[]'::jsonb) INTO links FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId" WHERE ml."manufacturerId"=u.id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF p_requested_licensee_id IS NOT NULL THEN PERFORM app_auth.b01_audit('MANUFACTURER_SCOPE_SWITCH',t.id,p_checked_at); END IF;
    RETURN QUERY SELECT u.id,u.email,u.name,u.role::text,u."licenseeId",u."orgId",u."emailVerifiedAt",selected.id,selected."orgId",to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),selected.id,selected.name,selected.prefix,selected."brandName",selected."orgId",links,FALSE,mfa_enabled,mfa_enabled,mfa_last,methods,CASE WHEN 'WEBAUTHN'=ANY(methods) THEN 'WEBAUTHN' WHEN 'TOTP'=ANY(methods) THEN 'TOTP' ELSE NULL END;
  ELSE
    IF p_requested_licensee_id IS NOT NULL OR p_requested_scope_version IS NOT NULL THEN RAISE EXCEPTION 'B01_SCOPE_SWITCH_ROLE_DENIED' USING ERRCODE='42501'; END IF;
    IF u.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
      SELECT l.id,l.name,l.prefix,l."brandName",l."orgId" INTO selected
      FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=u."licenseeId" AND l."orgId" IS NOT DISTINCT FROM u."orgId"
        AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
      IF NOT FOUND THEN RAISE EXCEPTION 'B01_REFRESH_BEARER_DENIED' USING ERRCODE='42501'; END IF;
      RETURN QUERY SELECT u.id,u.email,u.name,u.role::text,u."licenseeId",u."orgId",u."emailVerifiedAt",selected.id,selected."orgId",NULL,selected.id,selected.name,selected.prefix,selected."brandName",selected."orgId",'[]'::jsonb,(u.role::text='ORG_ADMIN'),mfa_enabled,mfa_enabled,mfa_last,methods,CASE WHEN 'WEBAUTHN'=ANY(methods) THEN 'WEBAUTHN' WHEN 'TOTP'=ANY(methods) THEN 'TOTP' ELSE NULL END;
    ELSE
      RETURN QUERY SELECT u.id,u.email,u.name,u.role::text,u."licenseeId",u."orgId",u."emailVerifiedAt",u."licenseeId",u."orgId",NULL,NULL,NULL,NULL,NULL,NULL,'[]'::jsonb,(u.role::text IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')),mfa_enabled,mfa_enabled,mfa_last,methods,CASE WHEN 'WEBAUTHN'=ANY(methods) THEN 'WEBAUTHN' WHEN 'TOTP'=ANY(methods) THEN 'TOTP' ELSE NULL END;
    END IF;
  END IF;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.finalize_refresh_token_rotation(p_token_id text,p_hashes text[],p_user_id text,p_finalized_at timestamp without time zone,p_request_id text)
RETURNS TABLE("finalized" boolean) LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,public AS $fn$
DECLARE t record; actor_role text; changed integer;
BEGIN
  PERFORM app_auth.b01_bind_bearer(p_hashes,p_request_id);
  IF p_finalized_at IS NULL OR abs(extract(epoch FROM p_finalized_at-clock_timestamp())) > 300 THEN
    RAISE EXCEPTION 'B01_REFRESH_FINALIZATION_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT rt.id,rt."userId",rt."orgId",rt."revokedAt",rt."expiresAt",rt."rotationRequestId",
    rt."rotationCompletedAt",rt."mfaVerifiedAt",rt."sessionCapabilityHash",rt."sessionCapabilityAssurance",
    rt."sessionCapabilityExpiresAt",rt."sessionCapabilityRevokedAt"
    INTO t FROM public."RefreshToken" rt
    WHERE rt.id=p_token_id AND rt."tokenHash"=ANY(p_hashes) FOR UPDATE OF rt;
  IF NOT FOUND THEN RAISE EXCEPTION 'B01_REFRESH_FINALIZATION_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM app_auth.b01_bind_predecessor(t.id,t."userId",t."orgId",'finalize-successor');
  SELECT usr.role::text INTO actor_role FROM public."User" usr WHERE usr.id=t."userId" AND usr.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER');
  IF NOT FOUND THEN RAISE EXCEPTION 'B01_REFRESH_FINALIZATION_DENIED' USING ERRCODE='42501'; END IF;
  IF t."userId" IS DISTINCT FROM p_user_id OR t."revokedAt" IS NOT NULL OR t."expiresAt"<=p_finalized_at
     OR t."rotationRequestId" IS DISTINCT FROM p_request_id OR t."rotationCompletedAt" IS NOT NULL
     OR t."sessionCapabilityHash" IS NULL OR t."sessionCapabilityRevokedAt" IS NOT NULL
     OR t."sessionCapabilityExpiresAt"<=p_finalized_at
     OR t."sessionCapabilityAssurance" IS DISTINCT FROM (CASE WHEN t."mfaVerifiedAt" IS NULL THEN 'PASSWORD' ELSE 'ADMIN_MFA' END)
     OR (actor_role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN')
       AND t."mfaVerifiedAt" IS NULL AND NOT EXISTS (
         SELECT 1 FROM public."AuditLogOutbox" outbox
         WHERE outbox.payload->>'action'='AUTH_REFRESH_MFA_CHALLENGE_REQUIRED'
           AND outbox.payload->>'entityType'='RefreshToken'
           AND outbox.payload->>'entityId'=t.id
           AND outbox.payload->'details'->>'requestId'=p_request_id
       ))
  THEN RAISE EXCEPTION 'B01_REFRESH_FINALIZATION_DENIED' USING ERRCODE='42501'; END IF;
  UPDATE public."RefreshToken" rt SET "rotationRequestId"=NULL
    WHERE rt.id=t.id AND rt."rotationRequestId"=p_request_id;
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 THEN RAISE EXCEPTION 'B01_REFRESH_FINALIZATION_DENIED' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT TRUE;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.lookup_invitation_token(p_token_hash_candidates text[],p_checked_at timestamp without time zone)
RETURNS TABLE("email" text,"role" text,"expiresAt" timestamp without time zone,"licenseeName" text,"requiresConnector" boolean,"inviteId" text,"userId" text,"challengeId" text,"challengeCreatedAt" timestamp without time zone)
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE invite_row record; actor_row record; candidate_ids text[]; candidate_user_ids text[]; licensee_name text; challenge_id text; challenge_created_at timestamp; challenge_expires_at timestamp;
BEGIN
  IF coalesce(array_length(p_token_hash_candidates,1),0) NOT BETWEEN 1 AND 3
     OR EXISTS (SELECT 1 FROM unnest(p_token_hash_candidates) h WHERE h IS NULL OR h !~ '^([0-9a-f]{12}:)?[0-9a-f]{64}$')
     OR (SELECT count(DISTINCT h) FROM unnest(p_token_hash_candidates) h)<>array_length(p_token_hash_candidates,1)
     OR p_checked_at IS NULL OR abs(extract(epoch FROM (p_checked_at-(clock_timestamp() AT TIME ZONE 'UTC'))))>300 THEN
    RAISE EXCEPTION 'B01_INVITE_LOOKUP_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.b01_preauth_operation','invite-lookup',true),set_config('app.b01_preauth_email','',true),
          set_config('app.b01_preauth_hashes',array_to_string(p_token_hash_candidates,','),true),set_config('app.b01_preauth_token_id','',true),
          set_config('app.b01_preauth_user_id','',true),set_config('app.b01_preauth_org_id','',true),
          set_config('app.b01_preauth_licensee_id','',true),set_config('app.b01_preauth_pending_email','',true);
  SELECT array_agg(i.id ORDER BY i.id) INTO candidate_ids FROM public."Invite" i
    WHERE i."tokenHash"=ANY(p_token_hash_candidates);
  IF coalesce(array_length(candidate_ids,1),0)<>1 THEN RETURN; END IF;
  SELECT i.id,i."orgId",i."licenseeId",i.email,i.role,i."manufacturerId",i."tokenHash",i."expiresAt",i."usedAt",i."acceptedByUserId"
    INTO invite_row FROM public."Invite" i WHERE i.id=candidate_ids[1];
  PERFORM set_config('app.b01_preauth_token_id',invite_row.id,true),set_config('app.b01_preauth_email',invite_row.email,true),
          set_config('app.b01_preauth_org_id',invite_row."orgId",true),set_config('app.b01_preauth_licensee_id',coalesce(invite_row."licenseeId",''),true);
  SELECT array_agg(u.id ORDER BY u.id) INTO candidate_user_ids FROM public."User" u WHERE lower(u.email)=invite_row.email;
  IF coalesce(array_length(candidate_user_ids,1),0)<>1 THEN RETURN; END IF;
  SELECT u.id,u.email,u.role,u."orgId",u."licenseeId",u.status,u."isActive",u."disabledAt",u."deletedAt",u."passwordHash",u."emailVerifiedAt"
    INTO actor_row FROM public."User" u WHERE u.id=candidate_user_ids[1];
  IF NOT FOUND OR actor_row.email<>invite_row.email OR NOT actor_row."isActive" OR actor_row.status<>'INVITED'::public."UserStatus"
     OR actor_row."disabledAt" IS NOT NULL OR actor_row."deletedAt" IS NOT NULL OR actor_row."emailVerifiedAt" IS NOT NULL
     OR invite_row.role::text IN ('MANUFACTURER','MANUFACTURER_USER')
     OR (CASE WHEN actor_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE actor_row.role::text END)
        IS DISTINCT FROM (CASE WHEN invite_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE invite_row.role::text END)
     OR (invite_row.role::text IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (actor_row."orgId" IS NOT NULL OR actor_row."licenseeId" IS NOT NULL))
     OR (invite_row.role::text NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (actor_row."orgId" IS DISTINCT FROM invite_row."orgId" OR actor_row."licenseeId" IS DISTINCT FROM invite_row."licenseeId"))
     OR (invite_row."manufacturerId" IS NOT NULL AND actor_row.id IS DISTINCT FROM invite_row."manufacturerId") THEN RETURN; END IF;
  PERFORM set_config('app.b01_preauth_user_id',actor_row.id,true);
  PERFORM set_config('app.b01_preauth_invite_id',invite_row.id,true);
  IF invite_row."usedAt" IS NULL THEN
    IF invite_row."expiresAt"<=p_checked_at OR actor_row."passwordHash" IS NOT NULL THEN RETURN; END IF;
  ELSE
    IF invite_row."acceptedByUserId" IS DISTINCT FROM actor_row.id OR actor_row."passwordHash" IS NULL THEN RETURN; END IF;
    SELECT c.id,c."createdAt",c."expiresAt" INTO challenge_id,challenge_created_at,challenge_expires_at FROM public."InviteActivationChallenge" c
      WHERE c."inviteId"=invite_row.id AND c."userId"=actor_row.id AND c.email=invite_row.email
      AND c.purpose='INVITE_ACTIVATION' AND c."consumedAt" IS NULL AND c."supersededAt" IS NULL
      AND c."expiresAt">p_checked_at
      ORDER BY c."createdAt" DESC LIMIT 1;
    IF challenge_id IS NULL THEN RETURN; END IF;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=invite_row."orgId" AND o."isActive") THEN RETURN; END IF;
  IF invite_row."licenseeId" IS NOT NULL THEN
    SELECT l.name INTO licensee_name FROM public."Licensee" l WHERE l.id=invite_row."licenseeId" AND l."orgId"=invite_row."orgId" AND l."isActive" AND l."suspendedAt" IS NULL;
    IF NOT FOUND THEN RETURN; END IF;
  END IF;
  RETURN QUERY SELECT invite_row.email,invite_row.role::text,
    CASE WHEN invite_row."usedAt" IS NULL THEN invite_row."expiresAt" ELSE challenge_expires_at END,licensee_name,
    invite_row.role::text='MANUFACTURER_ADMIN',invite_row.id,actor_row.id,challenge_id,challenge_created_at;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.consume_invitation_token(
  p_token_hash_candidates text[],p_new_password_hash text,p_requested_name text,p_consumed_at timestamp without time zone,
  p_request_id text,p_ip_hash text,p_user_agent text,p_challenge_id text,p_code_verifier text,p_expires_at timestamp without time zone
) RETURNS TABLE("inviteId" text,"id" text,"email" text,"name" text,"role" text,"licenseeId" text,"orgId" text,"status" text,"challengeId" text,"challengeExpiresAt" timestamp without time zone)
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE invite_row record; actor_row record; candidate_ids text[]; candidate_user_ids text[]; requested_name text:=nullif(btrim(coalesce(p_requested_name,'')),''); changed integer;
BEGIN
  IF coalesce(array_length(p_token_hash_candidates,1),0) NOT BETWEEN 1 AND 3
     OR EXISTS (SELECT 1 FROM unnest(p_token_hash_candidates) h WHERE h IS NULL OR h !~ '^([0-9a-f]{12}:)?[0-9a-f]{64}$')
     OR (SELECT count(DISTINCT h) FROM unnest(p_token_hash_candidates) h)<>array_length(p_token_hash_candidates,1)
     OR p_new_password_hash IS NULL OR p_new_password_hash NOT LIKE '$argon2id$%' OR length(p_new_password_hash)>512
     OR (requested_name IS NOT NULL AND (length(requested_name)>120 OR requested_name~'[[:cntrl:]]'))
     OR p_consumed_at IS NULL OR abs(extract(epoch FROM (p_consumed_at-(clock_timestamp() AT TIME ZONE 'UTC'))))>300
     OR p_request_id IS NULL OR length(p_request_id) NOT BETWEEN 1 AND 128 OR p_request_id !~ '^[!-~]+$'
     OR (p_ip_hash IS NOT NULL AND p_ip_hash !~ '^([0-9a-f]{12}:)?[0-9a-f]{64}$')
     OR length(coalesce(p_user_agent,''))>512 OR coalesce(p_user_agent,'')~'[[:cntrl:]]'
     OR p_challenge_id IS NULL OR p_challenge_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR p_code_verifier IS NULL OR p_code_verifier !~ '^[0-9a-f]{12}:[0-9a-f]{64}$'
     OR p_expires_at IS NULL OR p_expires_at<>p_consumed_at+interval '10 minutes' THEN
    RAISE EXCEPTION 'B01_INVITE_CONSUME_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.b01_preauth_operation','invite-consume',true),set_config('app.b01_preauth_email','',true),
          set_config('app.b01_preauth_hashes',array_to_string(p_token_hash_candidates,','),true),set_config('app.b01_preauth_token_id','',true),
          set_config('app.b01_preauth_user_id','',true),set_config('app.b01_preauth_org_id','',true),
          set_config('app.b01_preauth_licensee_id','',true),set_config('app.b01_preauth_pending_email','',true);
  SELECT array_agg(i.id ORDER BY i.id) INTO candidate_ids FROM public."Invite" i
    WHERE i."tokenHash"=ANY(p_token_hash_candidates) AND i."usedAt" IS NULL AND i."expiresAt">p_consumed_at;
  IF coalesce(array_length(candidate_ids,1),0)<>1 THEN RETURN; END IF;
  SELECT i.id,i."orgId",i."licenseeId",i.email,i.role,i."manufacturerId",i."tokenHash",i."expiresAt",i."usedAt"
    INTO invite_row FROM public."Invite" i WHERE i.id=candidate_ids[1];
  PERFORM set_config('app.b01_preauth_token_id',invite_row.id,true),set_config('app.b01_preauth_email',invite_row.email,true),
          set_config('app.b01_preauth_org_id',invite_row."orgId",true),set_config('app.b01_preauth_licensee_id',coalesce(invite_row."licenseeId",''),true);
  SELECT array_agg(u.id ORDER BY u.id) INTO candidate_user_ids FROM public."User" u WHERE lower(u.email)=invite_row.email;
  IF coalesce(array_length(candidate_user_ids,1),0)<>1 THEN RETURN; END IF;
  SELECT u.id,u.email,u."passwordHash",u.name,u.role,u."orgId",u."licenseeId",u.status,u."isActive",u."disabledAt",u."deletedAt"
    INTO actor_row FROM public."User" u WHERE u.id=candidate_user_ids[1];
  PERFORM set_config('app.b01_preauth_user_id',actor_row.id,true);
  SELECT u.id,u.email,u."passwordHash",u.name,u.role,u."orgId",u."licenseeId",u.status,u."isActive",u."disabledAt",u."deletedAt"
    INTO actor_row FROM public."User" u WHERE u.id=candidate_user_ids[1] FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT i.id,i."orgId",i."licenseeId",i.email,i.role,i."manufacturerId",i."tokenHash",i."expiresAt",i."usedAt"
    INTO invite_row FROM public."Invite" i WHERE i.id=candidate_ids[1];
  IF NOT FOUND OR invite_row.email<>actor_row.email OR invite_row."usedAt" IS NOT NULL OR invite_row."expiresAt"<=p_consumed_at THEN RETURN; END IF;
  IF NOT FOUND OR actor_row.email<>invite_row.email OR NOT actor_row."isActive" OR actor_row.status<>'INVITED'::public."UserStatus"
     OR actor_row."disabledAt" IS NOT NULL OR actor_row."deletedAt" IS NOT NULL OR actor_row."passwordHash" IS NOT NULL
     OR EXISTS (SELECT 1 FROM public."User" u WHERE u.id=actor_row.id AND u."emailVerifiedAt" IS NOT NULL)
     OR invite_row.role::text IN ('MANUFACTURER','MANUFACTURER_USER')
     OR (CASE WHEN actor_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE actor_row.role::text END)
        IS DISTINCT FROM (CASE WHEN invite_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE invite_row.role::text END)
     OR (invite_row.role::text IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (actor_row."orgId" IS NOT NULL OR actor_row."licenseeId" IS NOT NULL))
     OR (invite_row.role::text NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (actor_row."orgId" IS DISTINCT FROM invite_row."orgId" OR actor_row."licenseeId" IS DISTINCT FROM invite_row."licenseeId"))
     OR (invite_row."manufacturerId" IS NOT NULL AND actor_row.id IS DISTINCT FROM invite_row."manufacturerId") THEN RETURN; END IF;
  PERFORM set_config('app.b01_preauth_user_id',actor_row.id,true);
  PERFORM set_config('app.b01_preauth_invite_id',invite_row.id,true),
    set_config('app.b01_preauth_new_challenge_id',p_challenge_id,true);
  IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=invite_row."orgId" AND o."isActive")
     OR (invite_row."licenseeId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public."Licensee" l WHERE l.id=invite_row."licenseeId" AND l."orgId"=invite_row."orgId" AND l."isActive" AND l."suspendedAt" IS NULL)) THEN RETURN; END IF;
  UPDATE public."User" u SET "passwordHash"=p_new_password_hash,name=coalesce(requested_name,u.name),
    "failedLoginAttempts"=0,"lockedUntil"=NULL,"updatedAt"=p_consumed_at WHERE u.id=actor_row.id;
  UPDATE public."Invite" i SET "usedAt"=p_consumed_at,"acceptedByUserId"=actor_row.id WHERE i.id=invite_row.id AND i."usedAt" IS NULL;
  GET DIAGNOSTICS changed=ROW_COUNT; IF changed<>1 THEN RAISE EXCEPTION 'B01_INVITE_REPLAY' USING ERRCODE='40001'; END IF;
  INSERT INTO public."InviteActivationChallenge" (id,"userId","inviteId",email,purpose,"codeVerifier","expiresAt","attemptCount","maxAttempts","createdAt")
    VALUES (p_challenge_id,actor_row.id,invite_row.id,invite_row.email,'INVITE_ACTIVATION',p_code_verifier,p_expires_at,0,5,p_consumed_at);
  PERFORM app_auth.b01_preauth_audit('AUTH_INVITE_PASSWORD_SET','Invite',invite_row.id,p_consumed_at,
    jsonb_build_object('requestId',p_request_id,'targetUserId',actor_row.id,'email',actor_row.email,'role',actor_row.role::text,'ipHash',p_ip_hash,'userAgent',p_user_agent));
  RETURN QUERY SELECT invite_row.id,actor_row.id,actor_row.email,coalesce(requested_name,actor_row.name),actor_row.role::text,
    actor_row."licenseeId",actor_row."orgId",'INVITED'::text,p_challenge_id,p_expires_at;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.verify_invite_activation(
  p_challenge_id text,p_verifier_candidates text[],p_verified_at timestamp without time zone
) RETURNS TABLE("verified" boolean,"userId" text,"email" text,"role" text)
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE challenge_row record; actor_row record; invite_row record;
BEGIN
  IF p_challenge_id IS NULL OR p_challenge_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR coalesce(array_length(p_verifier_candidates,1),0) NOT BETWEEN 1 AND 2
     OR EXISTS (SELECT 1 FROM unnest(p_verifier_candidates) h WHERE h IS NULL OR h !~ '^[0-9a-f]{12}:[0-9a-f]{64}$')
     OR p_verified_at IS NULL OR abs(extract(epoch FROM (p_verified_at-(clock_timestamp() AT TIME ZONE 'UTC'))))>300 THEN
    RETURN QUERY SELECT false,NULL::text,NULL::text,NULL::text; RETURN;
  END IF;
  PERFORM set_config('app.b01_preauth_operation','activation-verify',true),
    set_config('app.b01_preauth_token_id',p_challenge_id,true);
  SELECT c.id,c."userId",c."inviteId",c.email,c.purpose,c."codeVerifier",c."expiresAt",c."attemptCount",c."maxAttempts",c."consumedAt",c."supersededAt"
    INTO challenge_row FROM public."InviteActivationChallenge" c WHERE c.id=p_challenge_id;
  IF NOT FOUND THEN RETURN QUERY SELECT false,NULL::text,NULL::text,NULL::text; RETURN; END IF;
  PERFORM set_config('app.b01_preauth_user_id',challenge_row."userId",true),
    set_config('app.b01_preauth_invite_id',challenge_row."inviteId",true);
  SELECT u.id,u.email,u.role,u."orgId",u."licenseeId",u.status,u."isActive",u."emailVerifiedAt",u."passwordHash",u."disabledAt",u."deletedAt"
    INTO actor_row FROM public."User" u WHERE u.id=challenge_row."userId" FOR UPDATE;
  SELECT c.id,c."userId",c."inviteId",c.email,c.purpose,c."codeVerifier",c."expiresAt",c."attemptCount",c."maxAttempts",c."consumedAt",c."supersededAt"
    INTO challenge_row FROM public."InviteActivationChallenge" c WHERE c.id=p_challenge_id FOR UPDATE;
  SELECT i.id,i.email,i.role,i."orgId",i."licenseeId",i."manufacturerId",i."usedAt",i."acceptedByUserId"
    INTO invite_row FROM public."Invite" i WHERE i.id=challenge_row."inviteId";
  PERFORM set_config('app.b01_preauth_org_id',coalesce(invite_row."orgId",''),true),
    set_config('app.b01_preauth_licensee_id',coalesce(invite_row."licenseeId",''),true);
  IF actor_row.id IS NULL OR invite_row.id IS NULL OR challenge_row.purpose<>'INVITE_ACTIVATION'
     OR challenge_row."consumedAt" IS NOT NULL OR challenge_row."supersededAt" IS NOT NULL
     OR challenge_row."expiresAt"<=p_verified_at OR challenge_row."attemptCount">=5 OR challenge_row."maxAttempts"<>5
     OR actor_row.status<>'INVITED'::public."UserStatus" OR NOT actor_row."isActive" OR actor_row."emailVerifiedAt" IS NOT NULL
     OR actor_row."passwordHash" IS NULL OR actor_row."disabledAt" IS NOT NULL OR actor_row."deletedAt" IS NOT NULL
     OR challenge_row.email<>actor_row.email OR invite_row.email<>actor_row.email
     OR invite_row."acceptedByUserId" IS DISTINCT FROM actor_row.id OR invite_row."usedAt" IS NULL
     OR (CASE WHEN actor_row.role::text IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          THEN actor_row."orgId" IS NOT NULL OR actor_row."licenseeId" IS NOT NULL
          ELSE invite_row."orgId" IS DISTINCT FROM actor_row."orgId" OR invite_row."licenseeId" IS DISTINCT FROM actor_row."licenseeId" END)
     OR NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=invite_row."orgId" AND o."isActive")
     OR (invite_row."licenseeId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public."Licensee" l
          WHERE l.id=invite_row."licenseeId" AND l."orgId"=invite_row."orgId" AND l."isActive" AND l."suspendedAt" IS NULL))
     OR invite_row.role::text IN ('MANUFACTURER','MANUFACTURER_USER')
     OR (CASE WHEN actor_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE actor_row.role::text END)
        IS DISTINCT FROM (CASE WHEN invite_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE invite_row.role::text END)
     OR (invite_row."manufacturerId" IS NOT NULL AND invite_row."manufacturerId" IS DISTINCT FROM actor_row.id) THEN
    RETURN QUERY SELECT false,NULL::text,NULL::text,NULL::text; RETURN;
  END IF;
  IF challenge_row."codeVerifier"<>ALL(p_verifier_candidates) THEN
    UPDATE public."InviteActivationChallenge" c SET "attemptCount"=c."attemptCount"+1 WHERE c.id=p_challenge_id;
    RETURN QUERY SELECT false,NULL::text,NULL::text,NULL::text; RETURN;
  END IF;
  UPDATE public."InviteActivationChallenge" c SET "consumedAt"=p_verified_at WHERE c.id=p_challenge_id;
  UPDATE public."User" u SET status='ACTIVE'::public."UserStatus","emailVerifiedAt"=p_verified_at,"updatedAt"=p_verified_at WHERE u.id=actor_row.id;
  PERFORM set_config('app.b01_preauth_org_id',coalesce(actor_row."orgId",''),true),
    set_config('app.b01_preauth_licensee_id',coalesce(actor_row."licenseeId",''),true);
  PERFORM app_auth.b01_preauth_audit('AUTH_INVITE_ACTIVATED','Invite',invite_row.id,p_verified_at,'{}'::jsonb);
  RETURN QUERY SELECT true,actor_row.id,actor_row.email,actor_row.role::text;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.resend_invite_activation(
  p_challenge_id text,p_new_challenge_id text,p_code_verifier text,p_requested_at timestamp without time zone,p_expires_at timestamp without time zone
) RETURNS TABLE("challengeId" text,"email" text,"userId" text,"inviteId" text,"orgId" text,"licenseeId" text,"expiresAt" timestamp without time zone)
LANGUAGE plpgsql VOLATILE PARALLEL UNSAFE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE challenge_row record; actor_row record; invite_row record;
BEGIN
  IF p_challenge_id IS NULL OR p_challenge_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR p_new_challenge_id IS NULL OR p_new_challenge_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR p_code_verifier IS NULL OR p_code_verifier !~ '^[0-9a-f]{12}:[0-9a-f]{64}$'
     OR p_requested_at IS NULL OR abs(extract(epoch FROM (p_requested_at-(clock_timestamp() AT TIME ZONE 'UTC'))))>300
     OR p_expires_at IS NULL THEN RETURN; END IF;
  PERFORM set_config('app.b01_preauth_operation','activation-resend',true),
    set_config('app.b01_preauth_token_id',p_challenge_id,true),
    set_config('app.b01_preauth_new_challenge_id',p_new_challenge_id,true);
  SELECT c.id,c."userId",c."inviteId",c.email,c."createdAt",c."expiresAt",c."consumedAt",c."supersededAt",c.purpose
    INTO challenge_row FROM public."InviteActivationChallenge" c WHERE c.id=p_challenge_id;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('app.b01_preauth_user_id',challenge_row."userId",true),
    set_config('app.b01_preauth_invite_id',challenge_row."inviteId",true);
  SELECT u.id,u.email,u.role,u."orgId",u."licenseeId",u.status,u."isActive",u."passwordHash",u."emailVerifiedAt",u."disabledAt",u."deletedAt"
    INTO actor_row FROM public."User" u WHERE u.id=challenge_row."userId" FOR UPDATE;
  SELECT c.id,c."userId",c."inviteId",c.email,c."createdAt",c."expiresAt",c."consumedAt",c."supersededAt",c.purpose
    INTO challenge_row FROM public."InviteActivationChallenge" c WHERE c.id=p_challenge_id FOR UPDATE;
  SELECT i.id,i.email,i.role,i."orgId",i."licenseeId",i."manufacturerId",i."usedAt",i."acceptedByUserId",i."expiresAt"
    INTO invite_row FROM public."Invite" i WHERE i.id=challenge_row."inviteId";
  PERFORM set_config('app.b01_preauth_org_id',coalesce(invite_row."orgId",''),true),
    set_config('app.b01_preauth_licensee_id',coalesce(invite_row."licenseeId",''),true);
  IF actor_row.id IS NULL OR invite_row.id IS NULL OR challenge_row.purpose<>'INVITE_ACTIVATION'
     OR challenge_row."consumedAt" IS NOT NULL OR challenge_row."supersededAt" IS NOT NULL
     OR challenge_row."createdAt"+interval '60 seconds'>p_requested_at
     OR challenge_row."expiresAt"<=p_requested_at OR p_expires_at IS DISTINCT FROM challenge_row."expiresAt"
     OR actor_row.status<>'INVITED'::public."UserStatus" OR NOT actor_row."isActive"
     OR actor_row."passwordHash" IS NULL OR actor_row."emailVerifiedAt" IS NOT NULL
     OR actor_row."disabledAt" IS NOT NULL OR actor_row."deletedAt" IS NOT NULL
     OR actor_row.email<>challenge_row.email OR actor_row.email<>invite_row.email
     OR invite_row."usedAt" IS NULL
     OR invite_row."acceptedByUserId" IS DISTINCT FROM actor_row.id
     OR (CASE WHEN actor_row.role::text IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          THEN actor_row."orgId" IS NOT NULL OR actor_row."licenseeId" IS NOT NULL
          ELSE invite_row."orgId" IS DISTINCT FROM actor_row."orgId" OR invite_row."licenseeId" IS DISTINCT FROM actor_row."licenseeId" END)
     OR invite_row.role::text IN ('MANUFACTURER','MANUFACTURER_USER')
     OR (CASE WHEN actor_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE actor_row.role::text END)
        IS DISTINCT FROM (CASE WHEN invite_row.role::text IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN 'LICENSEE_ADMIN' ELSE invite_row.role::text END)
     OR (invite_row."manufacturerId" IS NOT NULL AND invite_row."manufacturerId" IS DISTINCT FROM actor_row.id)
     OR NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=invite_row."orgId" AND o."isActive")
     OR (invite_row."licenseeId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM public."Licensee" l
          WHERE l.id=invite_row."licenseeId" AND l."orgId"=invite_row."orgId" AND l."isActive" AND l."suspendedAt" IS NULL)) THEN RETURN; END IF;
  UPDATE public."InviteActivationChallenge" c SET "supersededAt"=p_requested_at WHERE c.id=p_challenge_id;
  PERFORM set_config('app.b01_preauth_email',invite_row.email,true);
  INSERT INTO public."InviteActivationChallenge" (id,"userId","inviteId",email,purpose,"codeVerifier","expiresAt","attemptCount","maxAttempts","createdAt")
    VALUES (p_new_challenge_id,actor_row.id,invite_row.id,invite_row.email,'INVITE_ACTIVATION',p_code_verifier,p_expires_at,0,5,p_requested_at);
  RETURN QUERY SELECT p_new_challenge_id,invite_row.email,actor_row.id,invite_row.id,invite_row."orgId",invite_row."licenseeId",p_expires_at;
END
$fn$;

CREATE OR REPLACE FUNCTION app_auth.require_authenticated_session(
  p_capability text,
  p_purpose text,
  p_request_id text
) RETURNS TABLE("sessionId" text,"userId" text,"role" text,"organizationId" text,"licenseeId" text,"assurance" text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE session_row record; actor_row record; capability_hash text;
BEGIN
  -- auth_session_prepare performs input validation.  Its SET LOCAL values are
  -- intentionally not relied on across a nested SECURITY DEFINER boundary;
  -- install every security-relevant setting again in this outer boundary so
  -- the protected query below is bound to this exact invocation.
  capability_hash := app_auth.auth_session_prepare(p_capability,p_purpose,p_request_id);
  PERFORM set_config('app.auth_session_hash',capability_hash,true),
          set_config('app.auth_session_id','',true),
          set_config('app.user_id','',true), set_config('app.role','',true),
          set_config('app.organization_id','',true), set_config('app.licensee_id','',true),
          set_config('app.manufacturer_id','',true), set_config('app.auth_assurance','',true),
          set_config('app.request_id',p_request_id,true), set_config('app.purpose',p_purpose,true),
          set_config('app.auth_session_verified','',true), set_config('app.auth_session_operation','verify',true),
          set_config('app.auth_session_target_id','',true);
  SELECT s.id,s."userId",s."sessionCapabilityAssurance" AS assurance
    INTO session_row
    FROM public."RefreshToken" s
   WHERE s."sessionCapabilityHash"=current_setting('app.auth_session_hash',true)
     AND s."sessionCapabilityHashVersion"='sha256-v1'
     AND s."sessionCapabilityRevokedAt" IS NULL AND s."sessionCapabilityExpiresAt">clock_timestamp()
     AND s."revokedAt" IS NULL AND s."expiresAt">clock_timestamp()
   FOR SHARE OF s;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501'; END IF;

  -- The user selector is derived from the locked, capability-bound refresh
  -- row.  It is never a caller-provided authority value.
  PERFORM set_config('app.user_id',session_row."userId",true);
  SELECT u.id,u.role::text AS role,u."orgId",u."licenseeId"
    INTO actor_row
    FROM public."User" u
   WHERE u.id=session_row."userId" AND u.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND u."isActive"
     AND u.status='ACTIVE'::public."UserStatus"
     AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.auth_session_id',session_row.id,true),
          set_config('app.user_id',actor_row.id,true), set_config('app.role',actor_row.role,true),
          set_config('app.organization_id',coalesce(actor_row."orgId",''),true),
          set_config('app.licensee_id',coalesce(actor_row."licenseeId",''),true),
          set_config('app.auth_assurance',CASE session_row.assurance WHEN 'ADMIN_MFA' THEN 'mfa-verified' WHEN 'PASSWORD' THEN 'password-verified' ELSE '' END,true),
          set_config('app.auth_session_verified','1',true);
  IF current_setting('app.auth_assurance',true)='' THEN RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT session_row.id::text,actor_row.id::text,actor_row.role::text,
    actor_row."orgId"::text,actor_row."licenseeId"::text,session_row.assurance::text;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b01_authenticated_actor(
  p_expected_user_id text,p_expected_session_id text,p_request_id text
) RETURNS TABLE(
  "sessionId" text,"userId" text,"role" text,"organizationId" text,
  "licenseeId" text,"manufacturerId" text,"authAssurance" text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record;
BEGIN
  IF current_setting('app.auth_session_verified',true)<>'1'
     OR current_setting('app.auth_session_id',true) IS DISTINCT FROM p_expected_session_id
     OR current_setting('app.user_id',true) IS DISTINCT FROM p_expected_user_id
     OR current_setting('app.request_id',true) IS DISTINCT FROM p_request_id THEN
    RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT u.id,u.role::text AS role,u."orgId",u."licenseeId",rt.id AS session_id,
         rt."sessionCapabilityAssurance" AS assurance
    INTO actor
    FROM public."RefreshToken" rt JOIN public."User" u ON u.id=rt."userId"
   WHERE rt.id=p_expected_session_id AND rt."userId"=p_expected_user_id
     AND rt."sessionCapabilityHash"=current_setting('app.auth_session_hash',true)
     AND rt."sessionCapabilityHashVersion"='sha256-v1'
     AND rt."sessionCapabilityRevokedAt" IS NULL AND rt."sessionCapabilityExpiresAt">clock_timestamp()
     AND rt."revokedAt" IS NULL AND rt."expiresAt">clock_timestamp()
     AND u.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND u."isActive" AND u.status='ACTIVE'::public."UserStatus"
     AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.auth_closure_operation','actor',true),
          set_config('app.auth_closure_session_id',actor.session_id,true),
          set_config('app.auth_closure_user_id',actor.id,true),
          set_config('app.auth_closure_role',actor.role,true),
          set_config('app.auth_closure_organization_id',coalesce(actor."orgId",''),true),
          set_config('app.auth_closure_licensee_id',coalesce(actor."licenseeId",''),true);
  RETURN QUERY SELECT actor.session_id::text,actor.id::text,actor.role::text,actor."orgId"::text,
    actor."licenseeId"::text,CASE WHEN actor.role='MANUFACTURER_ADMIN' THEN actor.id::text END,
    CASE actor.assurance WHEN 'ADMIN_MFA' THEN 'mfa-verified' ELSE 'password-verified' END;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.revalidate_authenticated_actor(
  p_user_id text,p_session_id text,p_requested_licensee_id text,p_requested_organization_id text,
  p_checked_at timestamp without time zone,p_request_id text
) RETURNS TABLE("userId" text,"role" text,"organizationId" text,"licenseeId" text,"manufacturerId" text,"authAssurance" text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record;
BEGIN
  IF p_checked_at IS NULL OR abs(extract(epoch FROM (p_checked_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'AUTH_SESSION_CAPABILITY_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(p_user_id,p_session_id,p_request_id);
  IF actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    IF p_requested_licensee_id IS NOT NULL OR p_requested_organization_id IS NOT NULL THEN RETURN; END IF;
  ELSIF actor.role IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
    IF p_requested_licensee_id IS DISTINCT FROM actor."licenseeId" OR p_requested_organization_id IS DISTINCT FROM actor."organizationId"
       OR NOT EXISTS (SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId"
         WHERE l.id=actor."licenseeId" AND l."orgId"=actor."organizationId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive") THEN RETURN; END IF;
  ELSIF actor.role='MANUFACTURER_ADMIN' THEN
    IF p_requested_licensee_id IS NULL OR p_requested_organization_id IS NULL OR NOT EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
      JOIN public."Organization" o ON o.id=l."orgId" WHERE ml."manufacturerId"=actor."userId"
        AND ml."licenseeId"=p_requested_licensee_id AND l."orgId"=p_requested_organization_id
        AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive") THEN RETURN; END IF;
  END IF;
  RETURN QUERY SELECT actor."userId"::text,actor.role::text,actor."organizationId"::text,
    CASE WHEN actor.role='MANUFACTURER_ADMIN' THEN p_requested_licensee_id ELSE actor."licenseeId" END,
    actor."manufacturerId"::text,actor."authAssurance"::text;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.load_authenticated_manufacturer_scope(
  p_requested_licensee_id text,p_requested_org_id text,p_requested_scope_version text,
  p_purpose text,p_write_audit boolean
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record; selected record; scope_link record; selected_found boolean:=false;
  link_count integer:=0; primary_count integer:=0; links jsonb:='[]'::jsonb; audit_id text;
BEGIN
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id',true),
    current_setting('app.auth_session_id',true),
    current_setting('app.request_id',true)
  );
  IF actor.role<>'MANUFACTURER_ADMIN'
     OR p_purpose NOT IN ('manufacturer-bootstrap','manufacturer-scope-switch')
     OR (p_purpose='manufacturer-scope-switch' AND actor.role<>'MANUFACTURER_ADMIN')
     OR (p_requested_licensee_id IS NOT NULL AND p_requested_licensee_id !~* '^[0-9a-f-]{36}$')
     OR (p_requested_org_id IS NOT NULL AND p_requested_org_id !~* '^[0-9a-f-]{36}$')
     OR (p_requested_licensee_id IS NOT NULL AND p_requested_scope_version IS NULL)
  THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.auth_closure_operation','manufacturer-scope-read',true),
          set_config('app.auth_closure_user_id',actor."userId",true);
  FOR scope_link IN
    SELECT ml."licenseeId",ml."isPrimary",ml."updatedAt",l.id,l.name,l.prefix,l."brandName",l."orgId"
    FROM public."ManufacturerLicenseeLink" ml
    JOIN public."Licensee" l ON l.id=ml."licenseeId"
    JOIN public."Organization" o ON o.id=l."orgId"
    WHERE ml."manufacturerId"=actor."userId" AND l."isActive"
      AND l."suspendedAt" IS NULL AND o."isActive"
    ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId"
  LOOP
    link_count:=link_count+1;
    IF link_count>100 THEN RAISE EXCEPTION 'MANUFACTURER_MEMBERSHIP_SET_TOO_LARGE' USING ERRCODE='54000'; END IF;
    IF scope_link."isPrimary" THEN primary_count:=primary_count+1; END IF;
    IF NOT selected_found
       AND (p_requested_licensee_id IS NULL OR scope_link."licenseeId"=p_requested_licensee_id)
       AND (p_requested_org_id IS NULL OR scope_link."orgId"=p_requested_org_id)
    THEN selected:=scope_link; selected_found:=true; END IF;
    links:=links||jsonb_build_array(jsonb_build_object(
      'id',scope_link.id,'name',scope_link.name,'prefix',scope_link.prefix,'brandName',scope_link."brandName",
      'orgId',scope_link."orgId",'isPrimary',scope_link."isPrimary",
      'scopeVersion',to_char(scope_link."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
    ));
  END LOOP;
  IF link_count=0 THEN RAISE EXCEPTION 'MANUFACTURER_MEMBERSHIP_REQUIRED' USING ERRCODE='42501'; END IF;
  IF primary_count>1 THEN RAISE EXCEPTION 'MANUFACTURER_MEMBERSHIP_AMBIGUOUS' USING ERRCODE='42501'; END IF;
  IF NOT selected_found AND (p_requested_licensee_id IS NOT NULL OR p_requested_org_id IS NOT NULL) THEN
    RAISE EXCEPTION 'MANUFACTURER_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_requested_scope_version IS NOT NULL
     AND to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') IS DISTINCT FROM p_requested_scope_version
  THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_STALE' USING ERRCODE='42501'; END IF;
  IF p_requested_licensee_id IS NULL AND p_requested_org_id IS NULL
     AND link_count>1
     AND NOT EXISTS (
       SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor."userId" AND ml."isPrimary"
     )
  THEN selected:=NULL; END IF;

  IF p_write_audit THEN
    audit_id:=gen_random_uuid()::text;
    PERFORM set_config('app.auth_closure_audit_id',audit_id,true);
    INSERT INTO public."AuditLogOutbox"(
      id,payload,"requestId","organizationId","licenseeId","initiatingUserId",
      "initiatingActorRoleSnapshot","expiresAt","updatedAt"
    ) VALUES (
      audit_id,jsonb_build_object(
        'userId',actor."userId",'orgId',selected."orgId",'licenseeId',selected.id,
        'action',CASE WHEN p_purpose='manufacturer-scope-switch' THEN 'MANUFACTURER_SCOPE_SWITCH' ELSE 'MANUFACTURER_BOOTSTRAP_READ' END,
        'entityType','ManufacturerLicenseeLink',
        'entityId',CASE WHEN selected.id IS NULL THEN actor."userId" ELSE actor."userId"||':'||selected.id END,
        'details',jsonb_build_object('requestId',current_setting('app.request_id',true),
          'selectedLicenseeId',selected.id,'selectedOrganizationId',selected."orgId",
          'scopeVersion',CASE WHEN selected.id IS NULL THEN NULL ELSE to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
          'assurance',actor."authAssurance",'purpose',p_purpose,
          'outcome',CASE WHEN selected.id IS NULL THEN 'SCOPE_SELECTION_REQUIRED' ELSE 'SELECTED' END)
      ),current_setting('app.request_id',true),selected."orgId",selected.id,actor."userId",actor.role,
      clock_timestamp()+interval '1 day',clock_timestamp()
    );
  END IF;

  RETURN jsonb_build_object(
    'manufacturerId',actor."userId",
    'selectedLicensee',CASE WHEN selected.id IS NULL THEN NULL ELSE jsonb_build_object(
      'id',selected.id,'name',selected.name,'prefix',selected.prefix,'brandName',selected."brandName",
      'orgId',selected."orgId",'isPrimary',selected."isPrimary",
      'scopeVersion',to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
    ) END,
    'linkedLicensees',links
  );
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.load_recent_auth_session_risk_inputs(p_limit integer)
RETURNS TABLE("createdIpHash" text,"createdUserAgent" text,"createdAt" timestamp without time zone,"actorState" jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE user_id text := current_setting('app.b01_preauth_user_id',true); actor record; selected record; links jsonb; methods text[]; mfa_enabled boolean; mfa_last timestamp without time zone; actor_state jsonb;
BEGIN
  IF user_id='' OR p_limit NOT BETWEEN 1 AND 5 THEN RAISE EXCEPTION 'AUTH_LOGIN_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT NULL::text AS id,NULL::text AS name,NULL::text AS prefix,NULL::text AS "brandName",NULL::text AS "orgId",NULL::timestamp AS "updatedAt" INTO selected;
  PERFORM set_config('app.auth_closure_operation','login-risk-read',true),set_config('app.auth_closure_user_id',user_id,true);
  SELECT u.id,u.email,u.name,u.role::text AS role,u."orgId",u."licenseeId",u."emailVerifiedAt"
    INTO actor FROM public."User" u WHERE u.id=user_id AND u.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND u."isActive" AND u.status='ACTIVE'::public."UserStatus"
      AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL AND u."emailVerifiedAt" IS NOT NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_LOGIN_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.auth_closure_organization_id',coalesce(actor."orgId",''),true),
          set_config('app.auth_closure_licensee_id',coalesce(actor."licenseeId",''),true);
  SELECT coalesce(bool_or(x.enabled),false),max(x."lastUsedAt"),coalesce(array_agg(DISTINCT x.method) FILTER (WHERE x.enabled),'{}'::text[])
    INTO mfa_enabled,mfa_last,methods FROM (
      SELECT "isEnabled" AS enabled,"lastUsedAt",'TOTP'::text AS method FROM public."AdminMfaCredential" WHERE "userId"=user_id
      UNION ALL SELECT TRUE,"lastUsedAt",'WEBAUTHN' FROM public."AdminWebAuthnCredential" WHERE "userId"=user_id
      UNION ALL SELECT TRUE,"lastUsedAt",type FROM public."UserMfaFactor" WHERE "userId"=user_id AND "disabledAt" IS NULL AND type IN ('TOTP','WEBAUTHN')
    ) x;
  IF EXISTS (SELECT 1 FROM public."UserBackupCode" WHERE "userId"=user_id AND "usedAt" IS NULL) AND 'TOTP'=ANY(methods) THEN methods:=array_append(methods,'BACKUP_CODE'); END IF;
  IF actor.role='MANUFACTURER_ADMIN' THEN
    SELECT l.id,l.name,l.prefix,l."brandName",l."orgId",ml."updatedAt" INTO selected
      FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=user_id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
      ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId" LIMIT 1;
    SELECT coalesce(jsonb_agg(jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'brandName',l."brandName",'orgId',l."orgId",'isPrimary',ml."isPrimary",'scopeVersion',to_char(ml."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId"),'[]'::jsonb)
      INTO links FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=user_id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
  ELSE
    IF actor."licenseeId" IS NOT NULL THEN
      SELECT l.id,l.name,l.prefix,l."brandName",l."orgId",NULL::timestamp AS "updatedAt" INTO selected
        FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId"
        WHERE l.id=actor."licenseeId" AND l."orgId"=actor."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
      IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_LOGIN_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    END IF;
    links:='[]'::jsonb;
  END IF;
  actor_state:=jsonb_build_object(
    'userId',actor.id,'email',actor.email,'name',actor.name,'role',actor.role,'legacyLicenseeId',actor."licenseeId",'legacyOrganizationId',actor."orgId",
    'emailVerifiedAt',actor."emailVerifiedAt",'sessionLicenseeId',selected.id,'sessionOrganizationId',CASE WHEN selected.id IS NULL THEN actor."orgId" ELSE selected."orgId" END,
    'scopeVersion',CASE WHEN actor.role='MANUFACTURER_ADMIN' THEN to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
    'selectedLicenseeId',selected.id,'selectedLicenseeName',selected.name,'selectedLicenseePrefix',selected.prefix,'selectedLicenseeBrandName',selected."brandName",'selectedLicenseeOrganizationId',selected."orgId",
    'linkedLicensees',links,'mfaRequired',actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN'),
    'mfaEnabled',mfa_enabled,'mfaEnrolled',mfa_enabled,'mfaLastUsedAt',mfa_last,'mfaMethods',methods,
    'mfaPreferredMethod',CASE WHEN 'WEBAUTHN'=ANY(methods) THEN 'WEBAUTHN' WHEN 'TOTP'=ANY(methods) THEN 'TOTP' ELSE NULL END);
  RETURN QUERY SELECT recent."createdIpHash",recent."createdUserAgent",recent."createdAt",actor_state FROM (
    SELECT rt."createdIpHash"::text,rt."createdUserAgent"::text,rt."createdAt" FROM public."RefreshToken" rt
      WHERE rt."userId"=user_id AND rt."revokedAt" IS NULL AND rt."expiresAt">clock_timestamp()
        AND (actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN') OR rt."mfaVerifiedAt" IS NOT NULL)
      ORDER BY rt."createdAt" DESC,rt.id LIMIT p_limit
  ) recent;
  IF NOT FOUND THEN RETURN QUERY SELECT NULL::text,NULL::text,NULL::timestamp,actor_state; END IF;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.record_auth_session_risk_signal(
  p_risk_score integer,p_risk_level text,p_reasons text[],p_ip_hash text,p_user_agent_hash text,p_recorded_at timestamp without time zone,
  p_password_hash text,p_challenge_ticket_hash text,p_challenge_session_hash text,p_challenge_expires_at timestamp without time zone,
  p_challenge_max_attempts integer,p_blocked_login boolean,p_request_id text
) RETURNS TABLE("recorded" boolean,"challengeCreated" boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE user_id text := current_setting('app.b01_preauth_user_id',true); actor record; challenge_id text; wants_challenge boolean := p_challenge_ticket_hash IS NOT NULL;
        audit_payload jsonb; audit_request_id text; audit_payload_digest text; audit_idempotency_key text;
BEGIN
  IF user_id='' OR p_risk_score NOT BETWEEN 0 AND 100 OR p_risk_level NOT IN ('LOW','MEDIUM','HIGH','CRITICAL')
     OR cardinality(p_reasons)>12 OR p_recorded_at IS NULL OR abs(extract(epoch FROM (p_recorded_at-clock_timestamp())))>300
     OR p_blocked_login IS NULL OR p_request_id IS NULL OR length(p_request_id) NOT BETWEEN 1 AND 128
     OR (p_password_hash IS NOT NULL AND p_password_hash !~ '^\$argon2(id|i|d)\$')
     OR wants_challenge IS DISTINCT FROM (p_challenge_session_hash IS NOT NULL AND p_challenge_expires_at IS NOT NULL AND p_challenge_max_attempts IS NOT NULL)
     OR (wants_challenge AND (p_challenge_ticket_hash !~ '^([0-9a-f]{12}:)?[a-f0-9]{64}$' OR p_challenge_session_hash !~ '^([0-9a-f]{12}:)?[a-f0-9]{64}$'
       OR p_challenge_max_attempts NOT BETWEEN 1 AND 10 OR p_challenge_expires_at<=p_recorded_at OR p_challenge_expires_at>p_recorded_at+interval '15 minutes')) THEN
    RAISE EXCEPTION 'AUTH_LOGIN_RISK_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.auth_closure_operation','login-risk-write',true),set_config('app.auth_closure_user_id',user_id,true);
  PERFORM set_config('app.auth_closure_request_id',p_request_id,true);
  UPDATE public."User" u SET "failedLoginAttempts"=0,"lockedUntil"=NULL,"lastLoginAt"=p_recorded_at,"updatedAt"=p_recorded_at,
    "passwordHash"=coalesce(p_password_hash,u."passwordHash")
    WHERE u.id=user_id AND u.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND u."isActive" AND u.status='ACTIVE'::public."UserStatus" AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL
    RETURNING u.role::text,u."orgId",u."licenseeId" INTO actor;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_LOGIN_RISK_DENIED' USING ERRCODE='42501'; END IF;
  INSERT INTO public."AuthSessionRiskSignal"(id,"userId","riskScore","riskLevel",reasons,"ipHash","userAgentHash","createdAt")
  VALUES (gen_random_uuid()::text,user_id,p_risk_score,p_risk_level::public."AuthRiskLevel",p_reasons,p_ip_hash,p_user_agent_hash,p_recorded_at);
  IF p_blocked_login THEN
    IF wants_challenge OR actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN') THEN
      RAISE EXCEPTION 'AUTH_LOGIN_RISK_DENIED' USING ERRCODE='42501';
    END IF;
    PERFORM set_config('app.auth_closure_operation','login-risk-block-audit',true),
            set_config('app.auth_closure_organization_id',coalesce(actor."orgId",''),true),
            set_config('app.auth_closure_licensee_id',coalesce(actor."licenseeId",''),true),
            set_config('app.auth_closure_risk_score',p_risk_score::text,true),
            set_config('app.auth_closure_risk_level',p_risk_level,true);
    audit_payload:=jsonb_build_object('userId',user_id,'orgId',actor."orgId",'licenseeId',actor."licenseeId",'action','AUTH_LOGIN_BLOCKED_RISK','entityType','User','entityId',user_id,
      'details',jsonb_build_object('riskScore',p_risk_score,'riskLevel',p_risk_level,'reasons',p_reasons,'userAgentHash',p_user_agent_hash),'ipHash',p_ip_hash);
    audit_request_id:=gen_random_uuid()::text;
    audit_payload_digest:=encode(sha256(convert_to(audit_payload::text,'UTF8')),'hex');
    audit_idempotency_key:=encode(sha256(convert_to('AUDIT_LOG_RECOVERY:'||audit_request_id||':'||audit_payload_digest,'UTF8')),'hex');
    PERFORM set_config('app.auth_closure_request_id',audit_request_id,true);
    INSERT INTO public."AuditLogOutbox"(id,payload,"jobType","requestId","payloadDigest","idempotencyKey","organizationId","licenseeId","initiatingUserId","initiatingActorRoleSnapshot","expiresAt","updatedAt") VALUES (
      gen_random_uuid()::text,audit_payload,'AUDIT_LOG_RECOVERY',audit_request_id,audit_payload_digest,audit_idempotency_key,
      actor."orgId",actor."licenseeId",user_id,actor.role,p_recorded_at+interval '1 day',p_recorded_at);
  END IF;
  IF wants_challenge THEN
    challenge_id:=gen_random_uuid()::text;
    PERFORM set_config('app.auth_closure_operation','login-mfa-challenge',true),set_config('app.auth_closure_challenge_id',challenge_id,true),
            set_config('app.auth_closure_challenge_hash',p_challenge_ticket_hash,true);
    INSERT INTO public."MfaLoginChallenge"(id,"userId","ticketHash",purpose,"riskScore","riskLevel",reasons,"createdIpHash","createdUserAgentHash",attempts,"maxAttempts","createdAt","updatedAt","expiresAt")
      VALUES (challenge_id,user_id,p_challenge_ticket_hash,'admin_login',p_risk_score,p_risk_level::public."AuthRiskLevel",p_reasons,p_ip_hash,p_user_agent_hash,0,p_challenge_max_attempts,p_recorded_at,p_recorded_at,p_challenge_expires_at);
    INSERT INTO public."AuditLogOutbox"(id,payload,"requestId","initiatingUserId","expiresAt","updatedAt") VALUES (
      gen_random_uuid()::text,jsonb_build_object('userId',user_id,'action','AUTH_MFA_CHALLENGE_ISSUED','entityType','MfaLoginChallenge','entityId',challenge_id,'details',jsonb_build_object('purpose','admin_login','riskScore',p_risk_score,'riskLevel',p_risk_level)),
      p_request_id,user_id,p_recorded_at+interval '1 day',p_recorded_at);
  END IF;
  RETURN QUERY SELECT true,wants_challenge;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.create_refresh_token(
  p_user_id text,p_organization_id text,p_token_hash text,p_expires_at timestamp without time zone,p_ip_hash text,p_user_agent text,
  p_authenticated_at timestamp without time zone,p_mfa_verified_at timestamp without time zone,p_created_at timestamp without time zone
) RETURNS TABLE("id" text,"expiresAt" timestamp without time zone)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE token_id text := gen_random_uuid()::text; actor record;
        authenticated_call boolean := current_setting('app.auth_session_verified',true)='1';
BEGIN
  IF p_token_hash !~ '^([0-9a-f]{12}:)?[a-f0-9]{64}$' OR p_expires_at<=p_created_at
     OR p_expires_at>p_created_at+interval '31 days' THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  IF authenticated_call THEN
    SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
      current_setting('app.user_id',true),current_setting('app.auth_session_id',true),current_setting('app.request_id',true)
    );
    IF p_user_id IS DISTINCT FROM actor."userId"
       OR (actor.role<>'MANUFACTURER_ADMIN'
           AND p_organization_id IS DISTINCT FROM nullif(current_setting('app.organization_id',true),''))
    THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  ELSIF p_user_id IS DISTINCT FROM current_setting('app.b01_preauth_user_id',true) THEN
    RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.auth_closure_operation',CASE WHEN authenticated_call THEN 'authenticated-session-create' ELSE 'login-session-create' END,true),
          set_config('app.auth_closure_user_id',p_user_id,true),
          set_config('app.auth_closure_organization_id',coalesce(p_organization_id,''),true),set_config('app.auth_closure_token_id',token_id,true),
          set_config('app.auth_closure_token_hash',p_token_hash,true);
  SELECT u.id,u.role::text AS role,u."orgId",u."licenseeId" INTO actor FROM public."User" u WHERE u.id=p_user_id AND u.role::text NOT IN ('MANUFACTURER','MANUFACTURER_USER') AND u."isActive"
    AND u.status='ACTIVE'::public."UserStatus" AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL AND u."emailVerifiedAt" IS NOT NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  IF actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND p_organization_id IS NOT NULL THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501';
  ELSIF actor.role IN ('LICENSEE_ADMIN','ORG_ADMIN') AND p_organization_id IS DISTINCT FROM actor."orgId" THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501';
  ELSIF actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
    SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId" JOIN public."Organization" o ON o.id=l."orgId"
    WHERE ml."manufacturerId"=actor.id AND l."orgId"=p_organization_id AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
  THEN RAISE EXCEPTION 'AUTH_LOGIN_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  INSERT INTO public."RefreshToken"(id,"orgId","userId","tokenHash","expiresAt","createdAt","createdIpHash","createdUserAgent","authenticatedAt","mfaVerifiedAt","lastUsedAt")
  VALUES (token_id,p_organization_id,p_user_id,p_token_hash,p_expires_at,p_created_at,p_ip_hash,p_user_agent,p_authenticated_at,p_mfa_verified_at,p_created_at);
  INSERT INTO public."AuditLogOutbox"(id,payload,"requestId","organizationId","initiatingUserId","initiatingActorRoleSnapshot","expiresAt","updatedAt") VALUES (
    gen_random_uuid()::text,jsonb_build_object('userId',p_user_id,'orgId',p_organization_id,'action',CASE WHEN p_mfa_verified_at IS NULL THEN 'AUTH_LOGIN_SUCCESS' ELSE 'AUTH_LOGIN_SUCCESS_RECENT_ADMIN_MFA' END,'entityType','User','entityId',p_user_id),
    nullif(current_setting('app.auth_closure_request_id',true),''),p_organization_id,p_user_id,actor.role,p_created_at+interval '1 day',p_created_at);
  RETURN QUERY SELECT token_id,p_expires_at;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.require_recent_sensitive_session(
  p_session_id text,p_checked_at timestamp without time zone,
  p_max_password_age_minutes integer,p_max_mfa_age_minutes integer
) RETURNS TABLE("authorized" boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record; session_row record;
BEGIN
  IF p_checked_at IS NULL OR abs(extract(epoch FROM (p_checked_at-clock_timestamp())))>300
     OR p_max_password_age_minutes NOT BETWEEN 1 AND 1440
     OR p_max_mfa_age_minutes NOT BETWEEN 1 AND 1440 THEN
    RAISE EXCEPTION 'AUTH_SENSITIVE_SESSION_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id',true),p_session_id,current_setting('app.request_id',true)
  );
  PERFORM set_config('app.auth_closure_operation','sensitive-session-read',true);
  SELECT rt."authenticatedAt",rt."mfaVerifiedAt",rt."sessionCapabilityAssurance" INTO session_row
    FROM public."RefreshToken" rt
   WHERE rt.id=p_session_id AND rt."userId"=actor."userId"
     AND rt."revokedAt" IS NULL AND rt."expiresAt">p_checked_at;
  -- Only the self-profile boundary can use password freshness in place of
  -- the historical Licensee MFA predicate. Never use a caller-supplied role.
  IF current_setting('app.purpose',true) = 'account-profile-update' THEN
    RETURN QUERY SELECT coalesce(FOUND
      AND session_row."authenticatedAt" BETWEEN p_checked_at-(p_max_password_age_minutes*interval '1 minute') AND p_checked_at
      AND CASE
        WHEN actor.role IN ('LICENSEE_ADMIN','MANUFACTURER_ADMIN')
          THEN actor."authAssurance"='password-verified' AND session_row."sessionCapabilityAssurance"='PASSWORD'
        WHEN actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN')
          THEN actor."authAssurance"='mfa-verified'
            AND session_row."mfaVerifiedAt" BETWEEN p_checked_at-(p_max_mfa_age_minutes*interval '1 minute') AND p_checked_at
        ELSE false
      END, false);
    RETURN;
  END IF;
  RETURN QUERY SELECT FOUND
    AND session_row."authenticatedAt">=p_checked_at-(p_max_password_age_minutes*interval '1 minute')
    AND (
      actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
      OR session_row."mfaVerifiedAt">=p_checked_at-(p_max_mfa_age_minutes*interval '1 minute')
    );
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.qr_stats(
  p_capability text,p_purpose text,p_request_id text,p_licensee_id text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record; result jsonb;
BEGIN
  SELECT * INTO STRICT actor FROM app_rls.qr_bind_actor(p_capability,p_purpose,p_request_id,p_licensee_id);
  IF p_purpose<>'qr-code-stats' THEN RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF actor.role='LICENSEE_ADMIN' AND p_licensee_id=actor."licenseeId" THEN
    -- Assignment is ownership, independent of lifecycle status. Mirror ASSIGN_MANUFACTURER
    -- inventory predicates without locking. A mutation must still recheck under lock.
    SELECT jsonb_build_object('total',coalesce(sum(cnt),0),'byStatus',coalesce(jsonb_object_agg(status,cnt),'{}'::jsonb),
      'assignedToManufacturers',coalesce(sum(assigned),0),'availableToAllocate',coalesce(sum(available),0))
    INTO result FROM (
      SELECT inventory.status, sum(inventory.cnt) AS cnt,
        sum(inventory.cnt) FILTER (WHERE b."manufacturerId" IS NOT NULL) AS assigned,
        sum(inventory.eligible) FILTER (WHERE b.id IS NOT NULL AND b."manufacturerId" IS NULL
          AND b."printedAt" IS NULL AND b."releasedAt" IS NULL) AS available
      FROM (
        SELECT q."batchId", q.status::text AS status, count(*) AS cnt,
          count(*) FILTER (WHERE q.status IN ('DORMANT','ACTIVE','ALLOCATED')
            AND q."printJobId" IS NULL AND q."displayCode" IS NOT NULL) AS eligible
        FROM public."QRCode" q WHERE q."licenseeId"=p_licensee_id
        GROUP BY q."batchId", q.status
      ) inventory
      LEFT JOIN public."Batch" b ON b.id=inventory."batchId" AND b."licenseeId"=p_licensee_id
      GROUP BY inventory.status
    ) s;
    RETURN result;
  END IF;
  SELECT jsonb_build_object('total',COALESCE(sum(cnt),0),'byStatus',COALESCE(jsonb_object_agg(status,cnt),'{}'::jsonb))
    INTO result FROM (SELECT status::text AS status,count(*) AS cnt FROM public."QRCode"
      WHERE p_licensee_id IS NULL OR "licenseeId"=p_licensee_id GROUP BY status) s;
  RETURN result;
END
$fn$;
