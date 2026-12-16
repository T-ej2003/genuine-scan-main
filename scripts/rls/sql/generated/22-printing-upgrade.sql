\set ON_ERROR_STOP on
BEGIN;
DO $$ BEGIN
  IF NOT pg_has_role(session_user,'mscqr_rls_cert_owner','SET') THEN RAISE EXCEPTION 'administrative executor lacks SET authority for mscqr_rls_cert_owner'; END IF;
END $$;
SET ROLE "mscqr_rls_cert_owner";
GRANT USAGE,CREATE ON SCHEMA app_rls TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("parentBatchId", "rootBatchId") ON TABLE public."Batch" TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("id", "createdAt") ON TABLE public."AuditLog" TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("id", "createdAt", "batchId", "licenseeId", "qrCodeId", "eventType", "details") ON TABLE public."TraceEvent" TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("isActive", "deletedAt") ON TABLE public."User" TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("id", "createdAt", "eventType", "previousState", "nextState", "details") ON TABLE public."PrintItemEvent" TO "mscqr_rls_cert_auth_owner";
GRANT SELECT ("registrationId", "status") ON TABLE public."PrintJobChunk" TO "mscqr_rls_cert_auth_owner";
RESET ROLE;
DO $$ BEGIN
  IF NOT pg_has_role(session_user,'mscqr_rls_cert_auth_owner','SET') THEN RAISE EXCEPTION 'administrative executor lacks SET authority for mscqr_rls_cert_auth_owner'; END IF;
END $$;
SET ROLE "mscqr_rls_cert_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.printing_maintenance_gate(
  p_scope text, p_operation text, p_actor text, p_details jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE checkpoint_key text; current_value jsonb;
BEGIN
  IF session_user NOT IN ('mscqr_rls_cert_app','mscqr_rls_cert_worker')
     OR p_operation NOT IN ('CHECK','REQUEST','STATUS','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') OR length(coalesce(p_scope,'')) NOT BETWEEN 1 AND 2048
     OR (p_operation IN ('REQUEST','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') AND nullif(p_actor,'') IS NULL)
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
  checkpoint_key:='connector-maintenance:'||encode(sha256(convert_to(p_scope,'UTF8')),'hex');
  PERFORM set_config('app.printing_maintenance_key',checkpoint_key,true);
  PERFORM pg_advisory_xact_lock(hashtextextended(checkpoint_key,0));
  INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt")
    VALUES(checkpoint_key,jsonb_build_object('state','ACTIVE','scope',p_scope),clock_timestamp(),clock_timestamp())
    ON CONFLICT(key) DO NOTHING;
  SELECT value INTO STRICT current_value FROM public."SystemCheckpoint" WHERE key=checkpoint_key FOR UPDATE;
  IF current_value->>'scope' IS DISTINCT FROM p_scope OR
     coalesce(current_value->>'state','') NOT IN ('ACTIVE','DISPATCH_FENCED')
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_STATE_INVALID' USING ERRCODE='55000'; END IF;
  IF p_operation IN ('HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') THEN
    IF p_operation='HOLD_RELEASE' AND current_value->>'state'='ACTIVE'
       AND current_value->'history'->(-1)->'hold'->'binding'=p_details->'binding'
    THEN RETURN jsonb_build_object('idempotent',true,'released',true,'dispatchFenced',false); END IF;
    IF p_operation='HOLD_REQUEST' AND current_value->>'state'='ACTIVE' THEN
      IF EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(current_value->'history','[]'::jsonb)) record
        WHERE record->'hold'->'binding'->>'attemptId'=p_details->'binding'->>'attemptId')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
        'requestId',p_details->>'requestId','requestedAt',clock_timestamp(),
        'hold',jsonb_build_object('binding',p_details->'binding'));
    ELSE
      IF current_value->>'state' IS DISTINCT FROM 'DISPATCH_FENCED' OR current_value ? 'upgrade'
         OR current_value->'hold'->'binding' IS DISTINCT FROM p_details->'binding'
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='HOLD_REQUEST' THEN
        RETURN jsonb_build_object('idempotent',true,'dispatchFenced',true);
      ELSIF p_operation='HOLD_READY' THEN
        IF current_value->'hold'->>'workDigest'=p_details->>'workDigest' AND
           current_value->'hold'->>'journalSha256'=p_details->>'journalSha256'
        THEN RETURN jsonb_build_object('idempotent',true,'ready',true,'dispatchFenced',true); END IF;
        IF current_value->'hold' ? 'workDigest'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=jsonb_set(current_value,'{hold}',current_value->'hold'||jsonb_build_object(
          'workDigest',p_details->>'workDigest','journalSha256',p_details->>'journalSha256'));
      ELSE
        IF current_value->'hold'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest'
           OR current_value->'hold'->>'journalSha256' IS DISTINCT FROM p_details->>'journalSha256'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=(current_value-'hold'-'requestId'-'requestedBy'-'requestedAt')||jsonb_build_object(
          'state','ACTIVE','history',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array(
            jsonb_build_object('hold',current_value->'hold','releasedBy',p_actor,'releasedAt',clock_timestamp())));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('idempotent',false,'released',p_operation='HOLD_RELEASE',
      'ready',p_operation='HOLD_READY','dispatchFenced',current_value->>'state'='DISPATCH_FENCED');
  END IF;
  IF current_value ? 'hold' AND p_operation IN ('REQUEST','AUTHORIZE','CONSUME','VERIFY','RELEASE')
  THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='REQUEST' AND current_value->>'state'='ACTIVE' THEN
    current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
      'requestId',p_details->>'requestId','requestedAt',clock_timestamp());
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('CHECK','LEASE') AND current_value->>'state'<>'ACTIVE'
  THEN RAISE EXCEPTION 'CONNECTOR_MAINTENANCE_FENCED' USING ERRCODE='55000'; END IF;
  -- The checkpoint row serializes diagnostic leases with automatic claims and
  -- dispatch reservations on this physical printer. An expired client request
  -- is still ambiguous; only a confirmed diagnostic releases its evidence.
  IF p_operation IN ('CHECK','LEASE') AND nullif(p_details->>'printerId','') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM jsonb_each(coalesce(current_value->'diagnostics','{}'::jsonb)) lease
      WHERE (lease.value->>'printerId'=p_details->>'printerId' OR lease.value->>'printerId' IS NULL)
        AND lease.value->>'state' IS DISTINCT FROM 'CONFIRMED'
        AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'
        AND NOT coalesce(lease.key=p_details->>'diagnosticRequestId' AND
          lease.value->>'printerId'=p_details->>'printerId' AND lease.value->>'state'='ACCEPTED',false))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    -- Local diagnostics have a separate durable record on Printer. A connector
    -- ACK is transport evidence, not physical confirmation, and must not let
    -- the next automatic chunk use the same printer before reconciliation.
    IF p_operation='CHECK' AND EXISTS (
      SELECT 1 FROM public."Printer" p
      WHERE p.id=p_details->>'printerId'
        AND p.metadata->'pendingLocalAgentTestLabel' IS NOT NULL
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IS DISTINCT FROM 'CONFIRMED'
        AND (p.metadata->'pendingLocalAgentTestLabel' ? 'claimedAt' OR
          p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF p_operation IN ('LEASE','COMPLETE','ABORT') THEN
    IF coalesce(p_details->>'requestId','') !~* '^[0-9a-f-]{36}$'
    THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='LEASE' THEN
      -- A reservation permanently blocks replay of that request, not a fresh,
      -- separately authorized diagnostic intent. All unresolved reservations
      -- remain in the maintenance inventory and require signed reconciliation.
      IF coalesce(current_value->'diagnostics','{}'::jsonb) ? (p_details->>'requestId')
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      IF nullif(p_details->>'printerId','') IS NULL OR EXISTS (
        SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=p_details->>'printerId' AND (
          pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
          (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
            pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      current_value:=jsonb_set(current_value,'{diagnostics}',coalesce(current_value->'diagnostics','{}'::jsonb)||
        jsonb_build_object(p_details->>'requestId',jsonb_build_object('state','ACCEPTED','actor',p_actor,
          'printerId',p_details->>'printerId','acceptedAt',clock_timestamp())),true);
    ELSE
      IF current_value->'diagnostics'->(p_details->>'requestId')->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'printerId' IS DISTINCT FROM p_details->>'printerId' OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'state' IS DISTINCT FROM 'ACCEPTED' OR
         (p_operation='COMPLETE' AND (p_details->>'outcome' IS DISTINCT FROM 'confirmed' OR nullif(p_details->>'deviceJobRef','') IS NULL)) OR
         (p_operation='ABORT' AND (p_details->>'outcome' IS DISTINCT FROM 'pre_dispatch_rejected' OR
           length(btrim(coalesce(p_details->>'reason',''))) NOT BETWEEN 1 AND 500))
      THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_set(current_value,ARRAY['diagnostics',p_details->>'requestId'],
        current_value->'diagnostics'->(p_details->>'requestId')||CASE WHEN p_operation='COMPLETE' THEN jsonb_build_object(
          'state','CONFIRMED','deviceJobRef',p_details->>'deviceJobRef','confirmedAt',clock_timestamp()) ELSE jsonb_build_object(
          'state','REJECTED_PRE_DISPATCH','reason',p_details->>'reason','rejectedAt',clock_timestamp()) END,false);
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('AUTHORIZE','CONSUME','VERIFY','RELEASE') THEN
    IF current_value->>'state'<>'DISPATCH_FENCED' OR
       p_details->'binding'->>'fenceRequestId' IS DISTINCT FROM current_value->>'requestId'
    THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='AUTHORIZE' THEN
      -- A lost HTTP response may retry the same signed evidence and token.
      -- A consumed token or different evidence must never be reissued.
      IF current_value->'upgrade'->>'state'='AUTHORIZED' AND
         current_value->'upgrade'->>'actor'=p_actor AND
         current_value->'upgrade'->>'tokenHash'=p_details->>'tokenHash' AND
         current_value->'upgrade'->'binding'=p_details->'binding' AND
         current_value->'upgrade'->'evidence'=p_details->'evidence' AND
         (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp()
      THEN RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true); END IF;
      IF coalesce(p_details->>'tokenHash','') !~ '^[a-f0-9]{64}$' OR
         (current_value ? 'upgrade' AND (
           current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
           (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp() OR
           coalesce((p_details->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<=(current_value->'upgrade'->>'expiresAt')::timestamptz))
      THEN RAISE EXCEPTION 'MAINTENANCE_ATTEMPT_ALREADY_EXISTS' USING ERRCODE='55000'; END IF;
      IF current_value ? 'upgrade' THEN
        current_value:=jsonb_set(current_value,'{history}',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array((current_value->'upgrade')-'tokenHash'));
      END IF;
      current_value:=current_value||jsonb_build_object('upgrade',p_details||jsonb_build_object(
        'state','AUTHORIZED','actor',p_actor,'authorizedAt',clock_timestamp()));
    ELSIF p_operation='RELEASE' THEN
      IF current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         coalesce(p_details->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$' OR
         coalesce((p_details->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         p_details->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         jsonb_path_exists(p_details->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory" && @.sha256 like_regex "^[a-f0-9]{64}$")') IS DISTINCT FROM true OR
         jsonb_path_query_first(p_details->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory").sha256') IS DISTINCT FROM
         jsonb_path_query_first(current_value->'upgrade'->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory").sha256') OR
         p_details->'evidence'->'runtime'->>'version' IS DISTINCT FROM p_details->'binding'->>'targetVersion' OR
         p_details->'evidence'->'runtime'->>'sha256' IS DISTINCT FROM p_details->'binding'->>'targetSha256' OR
         p_details->'evidence'->'runtime'->>'agentId' IS DISTINCT FROM p_details->'binding'->>'agentId' OR
         p_details->'evidence'->'runtime'->>'deviceFingerprint' IS DISTINCT FROM p_details->'binding'->>'deviceFingerprint' OR
         p_details->'evidence'->'runtime'->>'processCount' IS DISTINCT FROM '1' OR
         coalesce(p_details->'evidence'->'runtime'->>'verificationSha256','') !~ '^[a-f0-9]{64}$'
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_build_object('state','ACTIVE','scope',p_scope,'history',coalesce(current_value->'history','[]'::jsonb)||
        jsonb_build_array(jsonb_build_object('maintenance',current_value-'history','releaseEvidence',p_details->'evidence','releasedBy',p_actor,'releasedAt',clock_timestamp())));
    ELSE
      IF current_value->'upgrade'->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'upgrade'->>'tokenHash' IS DISTINCT FROM p_details->>'tokenHash' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         current_value->'upgrade'->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         coalesce((current_value->'upgrade'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         (p_operation='CONSUME' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'AUTHORIZED' AND
           current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED') OR
         (p_operation='VERIFY' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED')
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='CONSUME' THEN
        IF current_value->'upgrade'->>'state'='CONSUMED' THEN
          RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true,'idempotent',true);
        END IF;
        current_value:=jsonb_set(current_value,'{upgrade,state}',to_jsonb('CONSUMED'::text));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',current_value->>'state'<>'ACTIVE');
  END IF;
  RETURN (current_value-'upgrade'-'hold')||jsonb_build_object('upgradeAllowed',false,
    'upgradeInProgress',current_value ? 'hold' OR coalesce(current_value->'upgrade'->>'state' IN ('AUTHORIZED','CONSUMED'),false),
    'reconciliationRequired',current_value->>'state'<>'ACTIVE');
END
$fn$;

-- Upgrade-only replacements. The historical C02 package stays unchanged.
CREATE OR REPLACE FUNCTION app_rls.printing_printer_administration(
  p_capability text,
  p_purpose text,
  p_request_id text,
  p_operation text,
  p_printer_id text,
  p_payload jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE
  actor record;
  printer_row record;
  scope_licensee text;
  scope_org text;
  now_at timestamp without time zone:=transaction_timestamp();
  new_id text:=coalesce(nullif(p_printer_id,''),gen_random_uuid()::text);
  audit_action text;
  maintenance_scope text;
  maintenance_printers text[];
  maintenance_inventory jsonb;
  maintenance_snapshot jsonb;
  maintenance_binding jsonb;
  maintenance_registration record;
  terminal_job record;
  terminal_decision jsonb:=p_payload->'terminalReconciliation';
  terminal_session text;
  terminal_work_digest text;
  prior_execution jsonb;
  retirement_in_flight boolean;
BEGIN
  IF p_purpose<>'printing-printer-admin'
     OR p_operation NOT IN (
       'CREATE','UPDATE','DELETE','RELINK','RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE',
       'AUDIT_TEST','AUDIT_TEST_LABEL_ATTENTION','AUDIT_TEST_LABEL_CONFIRMED',
       'AUDIT_TEST_LABEL_QUEUED','AUDIT_DISCOVERY'
     )
     OR (p_operation<>'CREATE' AND p_printer_id !~* '^[0-9a-f-]{36}$')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  PERFORM set_config('app.printing_operation', 'printing-printer-admin-'||lower(CASE WHEN p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')
      THEN 'MAINTENANCE_INVENTORY' WHEN p_operation='MAINTENANCE_HOLD_REQUEST' THEN 'MAINTENANCE_REQUEST' ELSE p_operation END),true),
          set_config('app.printing_printer_id',new_id,true);

  IF p_operation='CREATE' THEN
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId"
      ELSE nullif(p_payload->>'licenseeId','') END;
    SELECT l."orgId" INTO STRICT scope_org FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=scope_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."organizationId" IS DISTINCT FROM scope_org
      OR actor."licenseeId" IS DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  ELSE
    SELECT p.id,p.name,p.vendor,p.model,p."connectionType",p."commandLanguage",p."ipAddress",p.host,p.port,
      p."resourcePath",p."tlsEnabled",p."printerUri",p."deliveryMode",p."gatewayId",p."gatewayLastSeenAt",
      p."gatewayStatus",p."gatewayLastError",p."nativePrinterId",p."agentId",p."deviceFingerprint",
      p."printerRegistrationId",p."orgId",p."licenseeId",p."assignedUserId",p."createdByUserId",
      p."isActive",p."isDefault",p."lastSeenAt",p."lastValidatedAt",p."lastValidationStatus",
      p."lastValidationMessage",p."capabilitySummary",p."calibrationProfile",p.metadata,p."createdAt",p."updatedAt"
      INTO printer_row FROM public."Printer" p WHERE p.id=p_printer_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=printer_row."licenseeId";
    scope_org:=printer_row."orgId";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."licenseeId" IS DISTINCT FROM scope_licensee
      OR actor."organizationId" IS DISTINCT FROM scope_org
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT (
      (
        p_operation='RELINK' AND printer_row."connectionType"='LOCAL_AGENT'
        AND (printer_row."assignedUserId"=actor."userId" OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        ))
      )
      OR (
        (p_operation LIKE 'AUDIT_%' OR p_operation IN ('RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')) AND printer_row."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer_row."licenseeId"
        )
      )
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;

  PERFORM set_config('app.printing_licensee_id',coalesce(scope_licensee,''),true),
          set_config('app.printing_organization_id',coalesce(scope_org,''),true);
  IF p_operation IN ('MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
    IF printer_row."printerRegistrationId" IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr WHERE pr.id=printer_row."printerRegistrationId"
        AND pr."userId" IS NOT DISTINCT FROM printer_row."assignedUserId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF p_operation IN ('MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      maintenance_binding:=p_payload->'binding';
      IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
         OR printer_row."printerRegistrationId" IS NULL
         OR NOT EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id AND p."isActive")
         OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id<>printer_row.id AND p."isActive"
           AND p."printerRegistrationId"=printer_row."printerRegistrationId")
         OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
         OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
         OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM actor."userId"
         OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
         OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
         OR coalesce(maintenance_binding->>'tokenHash','') !~ '^[a-f0-9]{64}$'
         OR coalesce(maintenance_binding->>'runtimeSha256','') !~ '^[a-f0-9]{64}$'
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
             AND pr."agentId"=maintenance_binding->>'agentId' AND pr."deviceFingerprint"=maintenance_binding->>'deviceFingerprint')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='MAINTENANCE_HOLD_REQUEST' THEN
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'HOLD_REQUEST',actor."userId",
          jsonb_build_object('binding',maintenance_binding,'requestId',p_request_id));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            'CONNECTOR_MAINTENANCE_HOLD_REQUESTED','Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
    END IF;
    IF p_operation IN ('MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      IF terminal_decision IS NOT NULL AND p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
      END IF;
      SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
        WHERE CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN p."printerRegistrationId"=printer_row."printerRegistrationId"
          WHEN printer_row."gatewayId" IS NOT NULL THEN p."gatewayId"=printer_row."gatewayId"
            AND p."orgId" IS NOT DISTINCT FROM scope_org AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee
            AND p."assignedUserId" IS NOT DISTINCT FROM printer_row."assignedUserId"
          ELSE p.id=printer_row.id END;
      PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true);
      -- Only PRINT_CONFIRMED/CLOSED with a durable confirmation timestamp are
      -- Keep the full bounded workset in the digest, including unissued work.
      WITH unresolved AS MATERIALIZED (
        SELECT pi.id,pi.state,pi."attemptCount",pi."printSessionId",pi."deviceJobRef",pi."failureReason",
          pi."pipelineState",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."confirmationDeadlineAt",
          pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",ps."printJobId",
          ((pi.state='RESERVED' AND pi."pipelineState"='QUEUED' OR
            pi.state='CANCELLED' AND pi."pipelineState"='STOPPED')
            AND pi."attemptCount"=0 AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL
            AND pi."agentAckedAt" IS NULL AND pi."confirmationDeadlineAt" IS NULL
            AND pi."printConfirmedAt" IS NULL AND pi."deviceJobRef" IS NULL
            AND pi."currentRenderTokenHash" IS NULL AND pi."closedAt" IS NULL
            AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
            AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
            AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)) AS "upgradeUnissued"
        FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=ANY(maintenance_printers)
          AND NOT (pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)
        ORDER BY pi.id LIMIT 513
      )
      SELECT jsonb_build_object(
        'jobs',coalesce((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM (
          SELECT id,status,"printerId","pipelineState" FROM public."PrintJob"
          WHERE id IN (SELECT "printJobId" FROM unresolved)) j),'[]'::jsonb),
        'items',coalesce((SELECT jsonb_agg(to_jsonb(i)-'printJobId' ORDER BY i.id) FROM unresolved i),'[]'::jsonb),
        'settledHistory',jsonb_build_object('items',(SELECT count(*) FROM public."PrintItem" pi
          JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
          WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)))
        INTO maintenance_inventory;
      -- Completed diagnostic leases remain in the checkpoint audit history;
      -- only ambiguous leases require per-operation reconciliation evidence.
      maintenance_inventory:=maintenance_inventory||jsonb_build_object(
        'diagnostics',(SELECT coalesce(jsonb_object_agg(lease.key,lease.value),'{}'::jsonb)
          FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IS DISTINCT FROM 'CONFIRMED' AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'),
        'settledDiagnostics',(SELECT count(*) FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IN ('CONFIRMED','REJECTED_PRE_DISPATCH')),
        'localDiagnostics',coalesce((SELECT jsonb_agg(jsonb_build_object('printerId',p.id,'job',p.metadata->'pendingLocalAgentTestLabel') ORDER BY p.id)
          FROM public."Printer" p WHERE p.id=ANY(maintenance_printers) AND p.metadata ? 'pendingLocalAgentTestLabel'
            AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IS DISTINCT FROM 'CONFIRMED'),'[]'::jsonb));
      -- LIMIT is a detection bound, never a truncated authorizable inventory.
      IF jsonb_array_length(maintenance_inventory->'items')>512 OR octet_length(maintenance_inventory::text)>1000000
      THEN RAISE EXCEPTION 'MAINTENANCE_WORKSET_TOO_LARGE' USING ERRCODE='54000',
        HINT='Keep dispatch fenced. Reconcile accepted work through its authenticated confirmation lifecycle. Do not split evidence, discard records or reset uncertain items; larger unresolved sets require a separately governed bounded reconciliation protocol.';
      END IF;
      IF p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        IF p_payload->'windowsDrain'->>'localWorkIdle' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'socketClosed' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'deviceIdle' IS DISTINCT FROM 'true'
           OR coalesce(p_payload->'windowsDrain'->>'journalSha256','') !~ '^[a-f0-9]{64}$'
           OR maintenance_inventory->'diagnostics'<>'{}'::jsonb
           OR maintenance_inventory->'localDiagnostics'<>'[]'::jsonb
           OR (terminal_decision IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
             WHERE NOT coalesce((item->>'state'='RESERVED' AND item->>'attemptCount'='0'
                 AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL
                 AND item->>'agentAckedAt' IS NULL AND item->>'deviceJobRef' IS NULL)
               OR (item->>'state'='FROZEN' AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
                 AND item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256'=p_payload->'windowsDrain'->>'journalSha256'),false)))
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
        IF terminal_decision IS NOT NULL THEN
          IF NOT coalesce(terminal_decision @> '{"maintenanceCompleted":true,"earlierOutputSegregated":true,"delayedOutputRiskAccepted":true}'
             AND terminal_decision->>'jobId' ~* '^[0-9a-f-]{36}$'
             AND p_payload->>'observationChallengeId' ~* '^[0-9a-f-]{36}$',false)
          THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
          SELECT j.id,j."batchId" INTO terminal_job FROM public."PrintJob" j
            WHERE j.id=terminal_decision->>'jobId' AND j."printerId"=printer_row.id
              AND j."manufacturerId"=actor."userId" AND j."printMode"='LOCAL_AGENT'
              AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION';
          IF NOT FOUND THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
          SELECT s.id INTO terminal_session FROM public."PrintSession" s
            WHERE s."printJobId"=terminal_job.id AND s."batchId"=terminal_job."batchId"
              AND s."manufacturerId"=actor."userId" AND s."printerId"=printer_row.id
              AND s."printerRegistrationId"=printer_row."printerRegistrationId" AND s.status='STOPPED';
          PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true),
            set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true),
            set_config('app.printing_operation','printing-readiness',true);
          SELECT value INTO prior_execution FROM public."SystemCheckpoint"
            WHERE key='connector-execution:'||printer_row."printerRegistrationId";
          PERFORM set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true),
            set_config('app.printing_batch_id',terminal_job."batchId",true);
          IF terminal_session IS NULL OR (prior_execution IS NOT NULL AND
             (prior_execution->>'state' IS DISTINCT FROM 'RELEASED' OR prior_execution->>'activatedAt' IS NULL))
             OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=ANY(maintenance_printers)
                AND j.status IN ('PENDING','SENT','PAUSED'))
             OR EXISTS (SELECT 1 FROM public."PrintSession" s WHERE s."printerId"=ANY(maintenance_printers)
                AND s.status IN ('ACTIVE','PAUSED','RESUME_PENDING'))
             OR EXISTS (SELECT 1 FROM public."PrintJobChunk" c
                WHERE c."registrationId"=printer_row."printerRegistrationId"
                  AND c.status NOT IN ('CONFIRMED','FAILED','CANCELLED'))
             OR EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
                WHERE NOT coalesce((item->>'state'='CANCELLED' AND item->>'attemptCount'='0'
                   AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL AND item->>'agentAckedAt' IS NULL
                   AND item->>'deviceJobRef' IS NULL AND item->>'printConfirmedAt' IS NULL
                   AND coalesce(item->'confirmationEvidence','null'::jsonb) IN ('null'::jsonb,'{}'::jsonb))
                 OR (item->>'printSessionId'=terminal_session AND item->>'state'='CANCELLED'
                   AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION' AND item->>'issuedAt' IS NOT NULL
                   AND item->>'dispatchedAt' IS NOT NULL AND item->>'agentAckedAt' IS NOT NULL
                   AND item->>'deviceJobRef' IS NULL AND item->>'printConfirmedAt' IS NULL
                   AND coalesce(item->'confirmationEvidence','null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)),false))
             OR NOT EXISTS (SELECT 1 FROM public."PrintItem" i WHERE i."printSessionId"=terminal_session
                AND i.state='CANCELLED' AND i."agentAckedAt" IS NOT NULL)
             OR EXISTS (SELECT 1 FROM public."PrintItem" i WHERE i."printSessionId"=terminal_session
                AND i.state='CANCELLED' AND i."agentAckedAt" IS NOT NULL AND NOT EXISTS (
                  SELECT 1 FROM public."QRCode" q WHERE q.id=i."qrCodeId" AND q."batchId"=terminal_job."batchId"
                    AND q."printJobId"=terminal_job.id AND q.status IN ('ACTIVATED','BLOCKED')
                    AND q."printedAt" IS NULL AND q."customerVerifiableAt" IS NULL))
          THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
          terminal_work_digest:=encode(sha256(convert_to(jsonb_build_array(terminal_decision,maintenance_inventory)::text,'UTF8')),'hex');
        END IF;
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'HOLD_READY' ELSE 'HOLD_RELEASE' END,
          actor."userId",jsonb_build_object('binding',maintenance_binding,
            'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
            'workDigest',coalesce(terminal_work_digest,encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'))));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          IF terminal_decision IS NOT NULL AND p_operation='MAINTENANCE_HOLD_RELEASE' THEN
            IF EXISTS (SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=terminal_job.id
                AND e."eventType"='PRINT_TERMINAL_RECONCILED' AND e.metadata->>'registrationId'=printer_row."printerRegistrationId")
            THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
            INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
              VALUES(gen_random_uuid()::text,terminal_job."batchId",terminal_job.id,'PRINT_TERMINAL_RECONCILED',
                actor."userId",terminal_decision||jsonb_build_object('printerId',printer_row.id,
                  'registrationId',printer_row."printerRegistrationId",'holdAttemptId',maintenance_binding->>'attemptId',
                  'currentObservationChallengeId',p_payload->>'observationChallengeId',
                  'workDigest',terminal_work_digest,'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
                  'historicalHostDisposition','UNKNOWN','physicalOutcome','UNKNOWN'),clock_timestamp());
          END IF;
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'CONNECTOR_MAINTENANCE_HOLD_READY'
              ELSE 'CONNECTOR_MAINTENANCE_HOLD_RELEASED' END,'Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
      IF p_operation='MAINTENANCE_INVENTORY' THEN
        RETURN maintenance_snapshot||jsonb_build_object('inventory',maintenance_inventory,
          'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'));
      END IF;
      IF p_operation IN ('MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE') THEN
        IF p_operation='MAINTENANCE_RELEASE' THEN p_payload:=p_payload||jsonb_build_object('binding',p_payload->'evidence'->'binding'); END IF;
        RETURN app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_CONSUME' THEN 'CONSUME' WHEN 'MAINTENANCE_RELEASE' THEN 'RELEASE' ELSE 'VERIFY' END,actor."userId",
          p_payload||jsonb_build_object('workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
      END IF;
      maintenance_binding:=p_payload->'evidence'->'binding';
      IF jsonb_typeof(maintenance_binding) IS DISTINCT FROM 'object' OR
        jsonb_typeof(p_payload->'evidence'->'reconciliations') IS DISTINCT FROM 'array' OR
        printer_row."printerRegistrationId" IS NULL OR maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
        OR p_payload->'evidence'->>'workDigest' IS DISTINCT FROM encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')
        OR coalesce(p_payload->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$'
        OR coalesce((p_payload->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp()
        OR coalesce((p_payload->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<(maintenance_snapshot->>'requestedAt')::timestamptz
        OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
        OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
        OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
        OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM printer_row."assignedUserId"
        OR maintenance_binding->>'fenceRequestId' IS DISTINCT FROM maintenance_snapshot->>'requestId'
        OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
        OR coalesce(maintenance_binding->>'sourceVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR coalesce(maintenance_binding->>'targetVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR maintenance_binding->>'sourceVersion'=maintenance_binding->>'targetVersion'
        OR string_to_array(maintenance_binding->>'targetVersion','.')::integer[]<=string_to_array(maintenance_binding->>'sourceVersion','.')::integer[]
        OR coalesce(maintenance_binding->>'statePath','')=''
        OR EXISTS(SELECT 1 FROM unnest(ARRAY['sourceSha256','targetSha256','installerSha256','stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256']) field
          WHERE coalesce(maintenance_binding->>field,'') !~ '^[a-f0-9]{64}$')
      THEN RAISE EXCEPTION 'MAINTENANCE_EVIDENCE_MISMATCH' USING ERRCODE='42501'; END IF;
      SELECT pr."agentId",pr."deviceFingerprint",pr."publicKeyPem" INTO STRICT maintenance_registration FROM public."PrinterRegistration" pr
        WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=printer_row."assignedUserId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL;
      IF maintenance_binding->>'publicKeySha256' IS DISTINCT FROM encode(sha256(convert_to(maintenance_registration."publicKeyPem",'UTF8')),'hex') OR
        maintenance_binding->>'agentId' IS DISTINCT FROM maintenance_registration."agentId" OR
        maintenance_binding->>'deviceFingerprint' IS DISTINCT FROM maintenance_registration."deviceFingerprint"
      THEN RAISE EXCEPTION 'MAINTENANCE_IDENTITY_MISMATCH' USING ERRCODE='42501'; END IF;
      -- Reconciliation is an audit record, never a retry/reset instruction or
      -- a claim that the legacy binary supports native drain acknowledgement.
      IF EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
        WHERE item->'upgradeUnissued' IS DISTINCT FROM 'true'::jsonb
          AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
          WHERE r->>'itemId'=item->>'id' AND (r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY')
            OR (r->>'outcome'='PROTECTED_UNKNOWN' AND item->>'state'='FROZEN'
              AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
              AND item->'dispatchMetadata'->'upgradeNoReplay'->>'entrySha256'=r->>'reference'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'isolationEvidence') proof
                WHERE proof->>'kind'='connector-work-inventory' AND proof->>'sha256'=
                  item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256')))
            AND length(coalesce(r->>'reference',''))>0))
        OR EXISTS(SELECT 1 FROM jsonb_each(maintenance_inventory->'diagnostics') lease
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=lease.key AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'localDiagnostics') diagnostic
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=diagnostic->'job'->>'testJobId' AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      THEN RAISE EXCEPTION 'MAINTENANCE_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      RETURN app_rls.printing_maintenance_gate(maintenance_scope,'AUTHORIZE',actor."userId",
        jsonb_build_object('binding',maintenance_binding,'tokenHash',p_payload->>'tokenHash',
          'expiresAt',p_payload->'evidence'->>'expiresAt','evidence',p_payload->'evidence'));
    END IF;
    RETURN app_rls.printing_maintenance_gate(maintenance_scope,
      CASE p_operation WHEN 'MAINTENANCE_REQUEST' THEN 'REQUEST' WHEN 'DIAGNOSTIC_LEASE' THEN 'LEASE' WHEN 'DIAGNOSTIC_COMPLETE' THEN 'COMPLETE' WHEN 'DIAGNOSTIC_ABORT' THEN 'ABORT' ELSE 'STATUS' END,
      actor."userId",p_payload||jsonb_build_object('requestId',p_request_id,'printerId',printer_row.id));
  END IF;
  IF p_operation IN ('UPDATE','DELETE','RELINK') THEN
    PERFORM app_rls.printing_maintenance_gate(CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;

  IF p_operation='CREATE' THEN
    IF p_payload->>'connectionType' NOT IN ('NETWORK_DIRECT','NETWORK_IPP')
       OR length(btrim(coalesce(p_payload->>'name',''))) NOT BETWEEN 2 AND 180
       OR nullif(p_payload->>'gatewaySecretHash','') IS NOT NULL
          AND p_payload->>'gatewaySecretHash' !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    INSERT INTO public."Printer"(
      id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewaySecretHash",
      "gatewayStatus","gatewayLastError","orgId","licenseeId","createdByUserId","isActive",
      "isDefault","capabilitySummary","calibrationProfile","createdAt","updatedAt"
    ) VALUES (
      new_id,btrim(p_payload->>'name'),nullif(btrim(p_payload->>'vendor'),''),
      nullif(btrim(p_payload->>'model'),''),
      (p_payload->>'connectionType')::public."PrinterConnectionType",
      coalesce(nullif(p_payload->>'commandLanguage',''),'AUTO')::public."PrinterCommandLanguage",
      nullif(btrim(p_payload->>'ipAddress'),''),nullif(btrim(p_payload->>'host'),''),
      coalesce((p_payload->>'port')::integer,
        CASE WHEN p_payload->>'connectionType'='NETWORK_IPP' THEN 631 ELSE 9100 END),
      nullif(btrim(p_payload->>'resourcePath'),''),
      coalesce((p_payload->>'tlsEnabled')::boolean,false),nullif(btrim(p_payload->>'printerUri'),''),
      coalesce(nullif(p_payload->>'deliveryMode',''),'DIRECT')::public."PrinterDeliveryMode",
      nullif(p_payload->>'gatewayId',''),nullif(p_payload->>'gatewaySecretHash',''),
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'PENDING' END,
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'Gateway has not checked in yet.' END,
      scope_org,scope_licensee,actor."userId",coalesce((p_payload->>'isActive')::boolean,true),
      coalesce((p_payload->>'isDefault')::boolean,false),p_payload->'capabilitySummary',
      p_payload->'calibrationProfile',now_at,now_at
    ) RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='UPDATE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       AND p_payload - ARRAY['lastValidationStatus','lastValidationMessage','metadata']::text[] <> '{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."Printer" SET
      name=coalesce(nullif(btrim(p_payload->>'name'),''),name),
      vendor=CASE WHEN p_payload ? 'vendor' THEN nullif(btrim(p_payload->>'vendor'),'') ELSE vendor END,
      model=CASE WHEN p_payload ? 'model' THEN nullif(btrim(p_payload->>'model'),'') ELSE model END,
      "commandLanguage"=coalesce(nullif(p_payload->>'commandLanguage','')::public."PrinterCommandLanguage","commandLanguage"),
      "ipAddress"=CASE WHEN p_payload ? 'ipAddress' THEN nullif(btrim(p_payload->>'ipAddress'),'') ELSE "ipAddress" END,
      host=CASE WHEN p_payload ? 'host' THEN nullif(btrim(p_payload->>'host'),'') ELSE host END,
      port=coalesce((p_payload->>'port')::integer,port),
      "resourcePath"=CASE WHEN p_payload ? 'resourcePath' THEN nullif(btrim(p_payload->>'resourcePath'),'') ELSE "resourcePath" END,
      "tlsEnabled"=coalesce((p_payload->>'tlsEnabled')::boolean,"tlsEnabled"),
      "printerUri"=CASE WHEN p_payload ? 'printerUri' THEN nullif(btrim(p_payload->>'printerUri'),'') ELSE "printerUri" END,
      "deliveryMode"=coalesce(nullif(p_payload->>'deliveryMode','')::public."PrinterDeliveryMode","deliveryMode"),
      "gatewayId"=coalesce(nullif(p_payload->>'gatewayId',''),"gatewayId"),
      "gatewaySecretHash"=coalesce(nullif(p_payload->>'gatewaySecretHash',''),"gatewaySecretHash"),
      "gatewayStatus"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'PENDING' ELSE "gatewayStatus" END,
      "gatewayLastError"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'Gateway has not checked in yet.' ELSE "gatewayLastError" END,
      "isActive"=coalesce((p_payload->>'isActive')::boolean,"isActive"),
      "isDefault"=coalesce((p_payload->>'isDefault')::boolean,"isDefault"),
      "capabilitySummary"=coalesce(p_payload->'capabilitySummary',"capabilitySummary"),
      "calibrationProfile"=coalesce(p_payload->'calibrationProfile',"calibrationProfile"),
      metadata=coalesce(p_payload->'metadata',metadata),
      "lastValidatedAt"=CASE WHEN p_payload ? 'lastValidationStatus' THEN now_at ELSE "lastValidatedAt" END,
      "lastValidationStatus"=coalesce(nullif(left(p_payload->>'lastValidationStatus',80),''),"lastValidationStatus"),
      "lastValidationMessage"=CASE WHEN p_payload ? 'lastValidationMessage'
        THEN nullif(left(p_payload->>'lastValidationMessage',500),'') ELSE "lastValidationMessage" END,
      "updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
	  ELSIF p_operation='RELINK' THEN
	    PERFORM set_config(
	      'app.printing_registration_id',
	      coalesce(nullif(p_payload->>'printerRegistrationId',''),''),
	      true
	    );
	    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=nullif(p_payload->>'printerRegistrationId','')
        AND pr."userId"=actor."userId" AND pr."trustStatus"='TRUSTED'
        AND pr."revokedAt" IS NULL
    ) OR NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND pa."trustValid" AND pa."signatureValid" AND pa."expiresAt">now_at
        AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(coalesce(pa.metadata->'printers','[]'::jsonb)) inventory
          WHERE coalesce(inventory->>'printerId',inventory->>'id')=nullif(p_payload->>'nativePrinterId','')
        )
    ) THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_payload->>'printerRegistrationId')::text,'CHECK',NULL,'{}'::jsonb);
    UPDATE public."Printer" SET "isDefault"=false,"updatedAt"=now_at
      WHERE "assignedUserId"=actor."userId" AND "connectionType"='LOCAL_AGENT'
        AND id<>p_printer_id;
    UPDATE public."Printer" SET
      "printerRegistrationId"=NULL,"nativePrinterId"=NULL,
      "agentId"=NULL,"deviceFingerprint"=NULL,
      "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RELINKED',
      "lastValidationMessage"='Superseded by an explicit printer relink',
      "updatedAt"=now_at
      WHERE id<>p_printer_id
        AND "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND "nativePrinterId"=nullif(p_payload->>'nativePrinterId','')
        AND "assignedUserId"=actor."userId"
        AND "orgId" IS NOT DISTINCT FROM scope_org
        AND "licenseeId" IS NOT DISTINCT FROM scope_licensee
        AND "connectionType"='LOCAL_AGENT';
    UPDATE public."Printer" SET
      "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId',''),
      "nativePrinterId"=nullif(p_payload->>'nativePrinterId',''),
      "agentId"=nullif(p_payload->>'agentId',''),
      "deviceFingerprint"=nullif(p_payload->>'deviceFingerprint',''),
      "assignedUserId"=actor."userId","isActive"=true,"isDefault"=true,
      "lastSeenAt"=now_at,"lastValidatedAt"=now_at,"lastValidationStatus"='READY',
      "lastValidationMessage"=NULL,"updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='RETIRE' THEN
    IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR printer_row."printerRegistrationId" IS NULL OR coalesce(p_payload,'{}'::jsonb)<>'{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    SELECT pr.id,pr."trustStatus",pr."revokedAt" INTO maintenance_registration
      FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org
        AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=jsonb_build_array('local',maintenance_registration.id)::text;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF maintenance_snapshot->>'state'='DISPATCH_FENCED'
       AND maintenance_registration."trustStatus"='REVOKED'
       AND maintenance_registration."revokedAt" IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public."Printer" p
         WHERE p."printerRegistrationId"=maintenance_registration.id AND p."isActive")
    THEN RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',true,'dispatchFenced',true); END IF;
    IF maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
       OR maintenance_snapshot->>'requestedBy' IS DISTINCT FROM actor."userId"
       OR coalesce((maintenance_snapshot->>'upgradeInProgress')::boolean,true)
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_FENCE_REQUIRED' USING ERRCODE='55000'; END IF;
    SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
      WHERE p."printerRegistrationId"=maintenance_registration.id
        AND p."assignedUserId"=actor."userId"
        AND p."orgId" IS NOT DISTINCT FROM scope_org
        AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee;
    IF maintenance_printers IS NULL OR NOT printer_row.id=ANY(maintenance_printers)
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true),
            set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true);
    SELECT EXISTS (SELECT 1 FROM public."PrintItem" pi
      JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('ISSUED','AGENT_ACKED'))
      INTO retirement_in_flight;
    PERFORM set_config('app.printing_operation','printing-printer-admin-retire',true);
    IF retirement_in_flight OR EXISTS (
      SELECT 1 FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
      WHERE lease.value->>'state'='ACCEPTED') OR EXISTS (
      SELECT 1 FROM public."Printer" p WHERE p.id=ANY(maintenance_printers)
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED',"revokedAt"=coalesce("revokedAt",now_at),
      "trustReason"='Manufacturer retired connector',"updatedAt"=now_at
      WHERE id=maintenance_registration.id;
    UPDATE public."Printer" SET "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RETIRED',"lastValidationMessage"='Connector registration retired',
      "updatedAt"=now_at WHERE "printerRegistrationId"=maintenance_registration.id
      AND "assignedUserId"=actor."userId" AND "orgId" IS NOT DISTINCT FROM scope_org
      AND "licenseeId" IS NOT DISTINCT FROM scope_licensee;
    PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
      'PRINTER_RETIRED','Printer',printer_row.id,jsonb_build_object('registrationId',maintenance_registration.id));
    RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',false,'dispatchFenced',true);
  ELSIF p_operation='DELETE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       OR EXISTS (SELECT 1 FROM public."PrintJob" j
         WHERE j."printerId"=printer_row.id AND j.status IN ('PENDING','SENT','PAUSED'))
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    DELETE FROM public."Printer" p WHERE p.id=p_printer_id
    RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  END IF;

  audit_action:=CASE p_operation
    WHEN 'AUDIT_TEST' THEN 'PRINTER_TESTED'
    WHEN 'AUDIT_TEST_LABEL_ATTENTION' THEN 'PRINTER_TEST_LABEL_ATTENTION'
    WHEN 'AUDIT_TEST_LABEL_CONFIRMED' THEN 'PRINTER_TEST_LABEL_CONFIRMED'
    WHEN 'AUDIT_TEST_LABEL_QUEUED' THEN 'PRINTER_TEST_LABEL_QUEUED'
    WHEN 'AUDIT_DISCOVERY' THEN 'PRINTER_DISCOVERED'
    ELSE 'PRINTER_'||p_operation END;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,scope_org,scope_licensee,
    audit_action,'Printer',printer_row.id,
    jsonb_build_object('connectionType',printer_row."connectionType",
      'deliveryMode',printer_row."deliveryMode",
      'evidence',coalesce(p_payload->'evidence','{}'::jsonb))
  );
  RETURN to_jsonb(printer_row)||jsonb_build_object('removed',p_operation='DELETE');
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.printing_reissue_request(
  p_capability text,p_purpose text,p_request_id text,p_operation text,p_reissue_id text,
  p_original_job_id text,p_quantity integer,p_range_start text,p_range_end text,p_reason text,p_decision_note text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE actor record; batch_row record; job_row record; original_session_row record; request_row record; request_id text; replacement_job_id text;
  target_batch_id text; target_original_job_id text;
  replacement_session_id text; original_session_id text; moved_count integer;
  item_count integer; safe_item_count integer;
  now_at timestamp without time zone:=transaction_timestamp();
BEGIN
  IF p_purpose<>'printing-reissue' OR p_operation NOT IN ('CREATE','FORWARD','APPROVE','REJECT','CANCEL','EXECUTE')
     OR length(coalesce(p_reason,''))>500 OR length(coalesce(p_decision_note,''))>500
     OR (p_operation='CREATE' AND p_quantity NOT BETWEEN 1 AND 200000)
     OR (p_range_start IS NOT NULL AND p_range_end IS NOT NULL AND p_range_start>p_range_end)
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
  IF p_operation='CREATE' THEN
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
    PERFORM set_config('app.printing_job_id',p_original_job_id,true);
    SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j WHERE j.id=p_original_job_id;
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||target_batch_id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."printerId",j.status,j."pipelineState",
      j.quantity,j."itemCount",j."sentAt",j."confirmedAt",j."completedAt"
      INTO STRICT job_row FROM public."PrintJob" j WHERE j.id=p_original_job_id FOR UPDATE;
    IF job_row."batchId" IS DISTINCT FROM target_batch_id THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,job_row."batchId");
    SELECT ps.id,ps.status,ps."totalItems",ps."issuedItems",ps."confirmedItems",
      ps."frozenItems",ps."completedAt" INTO STRICT original_session_row
      FROM public."PrintSession" ps WHERE ps."printJobId"=job_row.id;
    PERFORM set_config('app.printing_job_id',p_original_job_id,true),
            set_config('app.printing_original_session_id',original_session_row.id,true);
    IF actor.role<>'MANUFACTURER_ADMIN' OR job_row."manufacturerId"<>actor."userId"
       OR job_row.status NOT IN ('FAILED','PARTIALLY_COMPLETED','CONFIRMED','STOPPED')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    SELECT r.id INTO request_id FROM public."PrintReissueRequest" r
      WHERE r."originalPrintJobId"=job_row.id AND r.status IN ('PENDING','APPROVED');
    IF request_id IS NOT NULL THEN
      RETURN (SELECT to_jsonb(r)||jsonb_build_object('idempotent',true) FROM (
        SELECT request.id,request."originalPrintJobId",request."replacementPrintJobId",
          request."requestedByUserId",request."approvedByUserId",request."licenseeId",
          request."manufacturerId",request."batchId",request."requestedByRole",
          request."targetApproverRole",request.quantity,request."affectedRangeStart",
          request."affectedRangeEnd",request."decisionNote",request."approvalReferenceId",
          request.status,request.reason,request."rejectionReason",request."approvedAt",
          request."rejectedAt",request."executedAt",request."createdAt",request."updatedAt"
        FROM public."PrintReissueRequest" request WHERE request.id=request_id
      ) r);
    END IF;
    SELECT b."lifecycleState",b."releasedAt",b."suspendedAt" INTO STRICT batch_row
      FROM public."Batch" b WHERE b.id=job_row."batchId" FOR SHARE;
    IF batch_row."lifecycleState" IS NULL OR batch_row."lifecycleState"='RELEASED'
       OR (job_row.status='STOPPED' AND batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED'))
       OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF job_row.status='STOPPED' THEN
      IF job_row."pipelineState"<>'STOPPED' OR original_session_row.status<>'STOPPED'
         OR job_row."completedAt" IS NULL OR original_session_row."completedAt" IS NULL
         OR job_row."sentAt" IS NOT NULL OR job_row."confirmedAt" IS NOT NULL
         OR original_session_row."issuedItems"<>0 OR original_session_row."confirmedItems"<>0
         OR original_session_row."frozenItems"<>0 OR job_row."itemCount" IS DISTINCT FROM job_row.quantity
         OR original_session_row."totalItems"<>job_row.quantity
         OR coalesce(p_quantity,job_row.quantity)<>job_row.quantity
         OR p_range_start IS NOT NULL OR p_range_end IS NOT NULL
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      SELECT count(*),count(*) FILTER (WHERE
        pi.state='CANCELLED' AND pi."pipelineState"='STOPPED' AND pi."attemptCount"=0
        AND pi."currentRenderTokenHash" IS NULL AND pi."deviceJobRef" IS NULL
        AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
        AND pi."confirmationDeadlineAt" IS NULL AND pi."printConfirmedAt" IS NULL
        AND pi."closedAt" IS NULL AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
        AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
        AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
        AND q."batchId"=job_row."batchId" AND q."licenseeId"=actor."batchLicenseeId"
        AND q."printJobId"=job_row.id AND q.status='ACTIVATED' AND pi.code=q.code
        AND q."printedAt" IS NULL AND q."scannedAt" IS NULL AND q."scanCount"=0
        AND q."tokenNonce" IS NOT NULL AND q."tokenIssuedAt" IS NOT NULL
        AND q."tokenHash" IS NOT NULL AND q."tokenExpiresAt">clock_timestamp()
      ) INTO item_count,safe_item_count FROM public."PrintItem" pi
      JOIN public."QRCode" q ON q.id=pi."qrCodeId" WHERE pi."printSessionId"=original_session_row.id;
      IF item_count<>job_row.quantity OR safe_item_count<>job_row.quantity
         OR EXISTS (SELECT 1 FROM public."PrintItemEvent" e JOIN public."PrintItem" pi ON pi.id=e."printItemId"
           WHERE pi."printSessionId"=original_session_row.id)
         OR EXISTS (SELECT 1 FROM public."PrintJobChunk" c WHERE c."printJobId"=job_row.id
           OR c."printSessionId"=original_session_row.id)
         OR EXISTS (SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=job_row.id)
         OR EXISTS (SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
           WHERE j."batchId"=job_row."batchId" AND j.id<>job_row.id
             AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING'))
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    END IF;
    request_id:=gen_random_uuid()::text;
    PERFORM set_config('app.printing_reissue_id',request_id,true);
    INSERT INTO public."PrintReissueRequest"(
      id,"originalPrintJobId","requestedByUserId","licenseeId","manufacturerId","batchId",
      "requestedByRole","targetApproverRole",quantity,"affectedRangeStart","affectedRangeEnd",
      status,reason,"createdAt","updatedAt"
    ) VALUES (
      request_id,job_row.id,actor."userId",actor."batchLicenseeId",job_row."manufacturerId",job_row."batchId",
      actor.role,'LICENSEE_ADMIN',p_quantity,p_range_start,p_range_end,'PENDING',btrim(p_reason),now_at,now_at
    ) RETURNING id,"originalPrintJobId","replacementPrintJobId","requestedByUserId",
      "approvedByUserId","licenseeId","manufacturerId","batchId","requestedByRole",
      "targetApproverRole",quantity,"affectedRangeStart","affectedRangeEnd","decisionNote",
      "approvalReferenceId",status,reason,"rejectionReason","approvedAt","rejectedAt",
      "executedAt","createdAt","updatedAt" INTO request_row;
  ELSE
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
    PERFORM set_config('app.printing_reissue_id',p_reissue_id,true);
    IF p_operation='EXECUTE' THEN
      SELECT r."originalPrintJobId" INTO STRICT target_original_job_id
        FROM public."PrintReissueRequest" r WHERE r.id=p_reissue_id;
      PERFORM set_config('app.printing_job_id',target_original_job_id,true);
      SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j WHERE j.id=target_original_job_id;
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||target_batch_id,0));
    END IF;
    SELECT r.id,r."originalPrintJobId",r."replacementPrintJobId",r."requestedByUserId",
      r."approvedByUserId",r."licenseeId",r."manufacturerId",r."batchId",r."requestedByRole",
      r."targetApproverRole",r.quantity,r."affectedRangeStart",r."affectedRangeEnd",r."decisionNote",
      r."approvalReferenceId",r.status,r.reason,r."rejectionReason",r."approvedAt",r."rejectedAt",
      r."executedAt",r."createdAt",r."updatedAt" INTO STRICT request_row
      FROM public."PrintReissueRequest" r
      WHERE r.id=p_reissue_id FOR UPDATE;
    IF p_operation='EXECUTE' AND request_row."originalPrintJobId" IS DISTINCT FROM target_original_job_id
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    PERFORM set_config('app.printing_job_id',request_row."originalPrintJobId",true);
    IF p_operation<>'EXECUTE' THEN
      SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j
        WHERE j.id=request_row."originalPrintJobId";
    END IF;
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,target_batch_id);
    PERFORM set_config('app.printing_reissue_id',p_reissue_id,true),
            set_config('app.printing_job_id',request_row."originalPrintJobId",true);
    IF p_operation='EXECUTE' THEN
      IF actor.role<>'MANUFACTURER_ADMIN' OR request_row."requestedByUserId"<>actor."userId"
         OR request_row.status::text NOT IN ('APPROVED','EXECUTED')
      THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
      IF request_row.status::text='EXECUTED' THEN
        RETURN to_jsonb(request_row)||jsonb_build_object('idempotent',true);
      END IF;
      SELECT j.id,j."batchId",j."manufacturerId",j."printerId",j.status,j."pipelineState",j."printMode",
        j."payloadType",j.quantity,j."itemCount",j."sentAt",j."confirmedAt",j."completedAt",
        ps.id AS original_session_id,ps.status AS original_session_status,
        ps."totalItems" AS original_total_items,ps."issuedItems" AS original_issued_items,
        ps."confirmedItems" AS original_confirmed_items,ps."frozenItems" AS original_frozen_items,
        ps."completedAt" AS original_completed_at,ps."printerRegistrationId" AS original_registration_id
        INTO STRICT job_row
        FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
        WHERE j.id=request_row."originalPrintJobId" FOR UPDATE OF j;
      IF job_row."batchId" IS DISTINCT FROM target_batch_id THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      SELECT b."lifecycleState",b."releasedAt",b."suspendedAt" INTO STRICT batch_row
        FROM public."Batch" b WHERE b.id=job_row."batchId" FOR SHARE;
      IF batch_row."lifecycleState" IS NULL OR batch_row."lifecycleState"='RELEASED'
         OR (job_row.status='STOPPED' AND batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED'))
         OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      IF job_row.status NOT IN ('FAILED','PARTIALLY_COMPLETED','CONFIRMED','STOPPED','CANCELLED')
      THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      original_session_id:=job_row.original_session_id;
      PERFORM set_config('app.printing_original_session_id',original_session_id,true);
      IF job_row."pipelineState"='NEEDS_OPERATOR_ACTION' OR EXISTS (
        SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=job_row.original_session_id
          AND pi."dispatchMetadata" ? 'upgradeNoReplay')
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF job_row.status='STOPPED' THEN
        IF job_row."pipelineState"<>'STOPPED' OR job_row.original_session_status<>'STOPPED'
           OR job_row."completedAt" IS NULL OR job_row.original_completed_at IS NULL
           OR job_row."sentAt" IS NOT NULL OR job_row."confirmedAt" IS NOT NULL
           OR job_row.original_issued_items<>0 OR job_row.original_confirmed_items<>0
           OR job_row.original_frozen_items<>0 OR job_row."itemCount" IS DISTINCT FROM job_row.quantity
           OR job_row.original_total_items<>job_row.quantity
           OR coalesce(request_row.quantity,job_row.quantity)<>job_row.quantity
           OR request_row."affectedRangeStart" IS NOT NULL OR request_row."affectedRangeEnd" IS NOT NULL
        THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
        SELECT count(*),count(*) FILTER (WHERE
          pi.state='CANCELLED' AND pi."pipelineState"='STOPPED' AND pi."attemptCount"=0
          AND pi."currentRenderTokenHash" IS NULL AND pi."deviceJobRef" IS NULL
          AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
          AND pi."confirmationDeadlineAt" IS NULL AND pi."printConfirmedAt" IS NULL
          AND pi."closedAt" IS NULL AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
          AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND q."batchId"=job_row."batchId" AND q."licenseeId"=actor."batchLicenseeId"
          AND q."printJobId"=job_row.id AND q.status='ACTIVATED' AND pi.code=q.code
          AND q."printedAt" IS NULL AND q."scannedAt" IS NULL AND q."scanCount"=0
          AND q."tokenNonce" IS NOT NULL AND q."tokenIssuedAt" IS NOT NULL
          AND q."tokenHash" IS NOT NULL AND q."tokenExpiresAt">clock_timestamp()
        ) INTO item_count,safe_item_count FROM public."PrintItem" pi
        JOIN public."QRCode" q ON q.id=pi."qrCodeId" WHERE pi."printSessionId"=original_session_id;
        IF item_count<>job_row.quantity OR safe_item_count<>job_row.quantity
           OR EXISTS (SELECT 1 FROM public."PrintItemEvent" e JOIN public."PrintItem" pi ON pi.id=e."printItemId"
             WHERE pi."printSessionId"=original_session_id)
           OR EXISTS (SELECT 1 FROM public."PrintJobChunk" c WHERE c."printJobId"=job_row.id
             OR c."printSessionId"=original_session_id)
           OR EXISTS (SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=job_row.id)
           OR EXISTS (SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
             WHERE j."batchId"=job_row."batchId" AND j.id<>job_row.id
               AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING'))
        THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      END IF;
      IF job_row."printMode"='LOCAL_AGENT'::public."PrintDispatchMode" THEN
        IF job_row.original_registration_id IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
        PERFORM set_config('app.printing_registration_id',job_row.original_registration_id,true);
        IF NOT EXISTS (
          SELECT 1 FROM public."PrinterAttestation" pa
          JOIN public."Printer" p ON p.id=job_row."printerId"
          WHERE pa."printerRegistrationId"=job_row.original_registration_id
            AND pa."signatureValid" AND pa."trustValid"
            AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
            AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
            AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
              IN (p.id,coalesce(p."nativePrinterId",''))
            AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
              SELECT 1 FROM public."PrinterAgentSession" prior
              WHERE prior."registrationId"=pa."printerRegistrationId"
            )) OR EXISTS (
              SELECT 1 FROM public."PrinterAgentSession" s
              WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
                AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
                AND s."expiresAt">clock_timestamp()
                AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
                AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
                AND s.metadata->>'printerId'=p.id
                AND s.metadata->>'manufacturerId'=p."assignedUserId"
                AND s.metadata->>'orgId' IS NOT DISTINCT FROM p."orgId"
                AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM p."licenseeId"
            ))
        ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
      END IF;
      replacement_job_id:=gen_random_uuid()::text;
      replacement_session_id:=gen_random_uuid()::text;
      PERFORM set_config('app.printing_job_id',replacement_job_id,true),
              set_config('app.printing_session_row_id',replacement_session_id,true),
              set_config('app.printing_original_session_id',original_session_id,true);
      INSERT INTO public."PrintJob"(
        id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
        "payloadType",quantity,"itemCount","rangeStart","rangeEnd","reprintOfJobId","approvedByUserId",
        "reprintReason","createdAt","updatedAt"
      ) VALUES (
        replacement_job_id,'RJ-'||to_char(now_at,'YYYYMMDDHH24MISS')||'-'||upper(substr(replacement_job_id,1,6)),
        job_row."batchId",job_row."manufacturerId",job_row."printerId",'PENDING',job_row."printMode",
        'QUEUED',job_row."payloadType",coalesce(request_row.quantity,job_row.quantity),
        coalesce(request_row.quantity,job_row."itemCount"),request_row."affectedRangeStart",
        request_row."affectedRangeEnd",job_row.id,request_row."approvedByUserId",request_row.reason,now_at,now_at
      );
      INSERT INTO public."PrintSession"(
        id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","createdAt","updatedAt"
      ) VALUES (
        replacement_session_id,replacement_job_id,job_row."batchId",job_row."manufacturerId",
        job_row.original_registration_id,job_row."printerId",'ACTIVE',
        coalesce(request_row.quantity,job_row."itemCount"),now_at,now_at
      );
      WITH eligible AS (
        SELECT pi.id,pi."qrCodeId"
        FROM public."PrintItem" pi
        JOIN public."QRCode" q ON q.id=pi."qrCodeId"
        WHERE pi."printSessionId"=original_session_id
          AND pi.state IN ('FAILED','CANCELLED','RESERVED')
          AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
          AND pi."deviceJobRef" IS NULL AND pi."confirmationDeadlineAt" IS NULL
          AND pi."printConfirmedAt" IS NULL AND pi."closedAt" IS NULL AND pi."frozenAt" IS NULL
          AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND ((pi."attemptCount"=0 AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb))
            OR (pi.state='RESERVED' AND pi."dispatchMetadata" ? 'lastUnsubmittedAttemptId'
              AND NOT (pi."dispatchMetadata" ?| ARRAY['attemptId','intentAt','upgradeNoReplay'])))
          AND NOT EXISTS (SELECT 1 FROM public."PrintItemEvent" e
            WHERE e."printItemId"=pi.id AND e."eventType" IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED','FROZEN','INCIDENT_RAISED'))
          AND NOT EXISTS (SELECT 1 FROM public."PrintAuditEvent" e
            WHERE e."batchId"=job_row."batchId" AND e."qrCodeId"=q.id
              AND e."eventType" IN ('CONNECTOR_INTENT','CONNECTOR_ACK','CONNECTOR_CONFIRM','CONNECTOR_FAIL',
                'GATEWAY_ACK','GATEWAY_CONFIRM','GATEWAY_FAIL','AUTOMATIC_ACTIVATION','WORKER_DISPATCH_OUTCOME_UNCERTAIN'))
          AND q."batchId"=job_row."batchId" AND q."licenseeId"=actor."batchLicenseeId"
          AND q."printJobId"=job_row.id AND q.status='ACTIVATED' AND q.code=pi.code
          AND q."printedAt" IS NULL AND q."scannedAt" IS NULL AND q."scanCount"=0
          AND q."tokenNonce" IS NOT NULL AND q."tokenIssuedAt" IS NOT NULL
          AND q."tokenHash" IS NOT NULL AND q."tokenExpiresAt">clock_timestamp()
          AND (request_row."affectedRangeStart" IS NULL OR q."displayCode">=request_row."affectedRangeStart")
          AND (request_row."affectedRangeEnd" IS NULL OR q."displayCode"<=request_row."affectedRangeEnd")
        ORDER BY pi."issueSequence" NULLS LAST,pi.id
        FOR UPDATE
        LIMIT coalesce(request_row.quantity,job_row."itemCount")
      ), moved AS (
        UPDATE public."PrintItem" pi SET
          "printSessionId"=replacement_session_id,state='RESERVED', "pipelineState"='QUEUED',
          "attemptCount"=0,"deviceJobRef"=NULL,"dispatchMetadata"=NULL,"confirmationEvidence"=NULL,
          "issuedAt"=NULL,"dispatchedAt"=NULL,"agentAckedAt"=NULL,"printConfirmedAt"=NULL,
          "failedAt"=NULL,"failureReason"=NULL,"updatedAt"=now_at
        FROM eligible e WHERE pi.id=e.id RETURNING pi."qrCodeId"
      )
      UPDATE public."QRCode" q SET "printJobId"=replacement_job_id,"updatedAt"=now_at
        FROM moved m WHERE q.id=m."qrCodeId";
      GET DIAGNOSTICS moved_count = ROW_COUNT;
      IF moved_count<>coalesce(request_row.quantity,job_row."itemCount")
      THEN RAISE EXCEPTION 'NOT_ENOUGH_CODES'; END IF;
      UPDATE public."PrintReissueRequest" SET status='EXECUTED',
        "replacementPrintJobId"=replacement_job_id,"executedAt"=now_at,"updatedAt"=now_at
        WHERE id=request_row.id
        RETURNING id,"originalPrintJobId","replacementPrintJobId","requestedByUserId",
          "approvedByUserId","licenseeId","manufacturerId","batchId","requestedByRole",
          "targetApproverRole",quantity,"affectedRangeStart","affectedRangeEnd","decisionNote",
          "approvalReferenceId",status,reason,"rejectionReason","approvedAt","rejectedAt",
          "executedAt","createdAt","updatedAt" INTO request_row;
      request_id:=request_row.id;
    ELSE
      IF p_operation='CANCEL' THEN
        IF request_row."requestedByUserId"<>actor."userId" THEN
          RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
        END IF;
      ELSIF request_row."requestedByUserId"=actor."userId" THEN
        RAISE EXCEPTION 'MAKER_CANNOT_APPROVE' USING ERRCODE='42501';
      ELSIF p_operation='FORWARD' THEN
        IF actor.role<>'LICENSEE_ADMIN' OR request_row."targetApproverRole"<>'LICENSEE_ADMIN'
        THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
      ELSIF p_operation='APPROVE' THEN
        IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR request_row."targetApproverRole"<>'SUPER_ADMIN'
        THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
      ELSIF p_operation='REJECT' AND NOT (
        (actor.role='LICENSEE_ADMIN' AND request_row."targetApproverRole"='LICENSEE_ADMIN')
        OR (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND request_row."targetApproverRole"='SUPER_ADMIN')
      ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
      IF request_row.status::text<>'PENDING' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      IF p_operation='FORWARD' THEN
        UPDATE public."PrintReissueRequest" SET "targetApproverRole"='SUPER_ADMIN',
          "decisionNote"=nullif(btrim(p_decision_note),''),"updatedAt"=now_at
          WHERE id=request_row.id
          RETURNING id,"originalPrintJobId","replacementPrintJobId","requestedByUserId",
            "approvedByUserId","licenseeId","manufacturerId","batchId","requestedByRole",
            "targetApproverRole",quantity,"affectedRangeStart","affectedRangeEnd","decisionNote",
            "approvalReferenceId",status,reason,"rejectionReason","approvedAt","rejectedAt",
            "executedAt","createdAt","updatedAt" INTO request_row;
      ELSE
    UPDATE public."PrintReissueRequest" SET
      status=CASE p_operation WHEN 'APPROVE' THEN 'APPROVED' WHEN 'REJECT' THEN 'REJECTED' ELSE 'CANCELLED' END::public."ReissueRequestStatus",
      "approvedByUserId"=CASE WHEN p_operation='APPROVE' THEN actor."userId" ELSE "approvedByUserId" END,
      "approvedAt"=CASE WHEN p_operation='APPROVE' THEN now_at ELSE "approvedAt" END,
      "rejectedAt"=CASE WHEN p_operation='REJECT' THEN now_at ELSE "rejectedAt" END,
      "decisionNote"=nullif(btrim(p_decision_note),''),
      "rejectionReason"=CASE WHEN p_operation='REJECT' THEN nullif(btrim(p_reason),'') ELSE "rejectionReason" END,
      "updatedAt"=now_at WHERE id=request_row.id
      RETURNING id,"originalPrintJobId","replacementPrintJobId","requestedByUserId",
        "approvedByUserId","licenseeId","manufacturerId","batchId","requestedByRole",
        "targetApproverRole",quantity,"affectedRangeStart","affectedRangeEnd","decisionNote",
        "approvalReferenceId",status,reason,"rejectionReason","approvedAt","rejectedAt",
        "executedAt","createdAt","updatedAt" INTO request_row;
      END IF;
    request_id:=request_row.id;
    END IF;
  END IF;
  PERFORM app_rls.printing_write_audit(actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_REISSUE_'||p_operation,'PrintReissueRequest',request_id,
    jsonb_build_object('originalPrintJobId',coalesce(request_row."originalPrintJobId",p_original_job_id),'quantity',p_quantity)
      || CASE WHEN p_operation='EXECUTE' THEN jsonb_build_object(
        'replacementPrintJobId',replacement_job_id,'originalPrintSessionId',original_session_id,
        'replacementPrintSessionId',replacement_session_id,'movedCount',moved_count)
        ELSE '{}'::jsonb END);
  RETURN to_jsonb(request_row)||jsonb_build_object('idempotent',false);
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.printing_upgrade_protect_unknown(
  p_capability text, p_request_id text, p_printer_id text,
  p_fence_request_id text, p_journal_sha256 text, p_entries jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $fn$
DECLARE snapshot jsonb; registration_id text; expected_count integer;
  matches jsonb; entry jsonb; item_row record; marker jsonb; added integer:=0;
  settled integer:=0; diagnostic_count integer:=0; historical_count integer:=0; superseded_count integer:=0; gateway_entry_count integer:=0; prior_operation text; protected_ids jsonb:='[]'::jsonb;
BEGIN
  IF session_user <> 'mscqr_rls_cert_app' OR p_journal_sha256 IS NULL OR p_journal_sha256 !~ '^[a-f0-9]{64}$' OR
     p_fence_request_id IS NULL OR p_fence_request_id !~* '^[0-9a-f-]{36}$' OR
     p_entries IS NULL OR jsonb_typeof(p_entries) IS DISTINCT FROM 'array' OR
     jsonb_array_length(p_entries) NOT BETWEEN 1 AND 10000
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  expected_count:=jsonb_array_length(p_entries);
  IF EXISTS (
    SELECT 1 FROM jsonb_to_recordset(p_entries) AS e(name text,sha256 text,"printJobId" text,"printItemId" text,"attemptId" text,state text,"gatewayId" text)
    WHERE e.name IS NULL OR e.sha256 IS NULL OR e.state IS NULL OR
      e.name !~ '^[a-f0-9]{64}(\.gateway-attempt)?\.json$' OR e.sha256 !~ '^[a-f0-9]{64}$' OR
      (e.name ~ '\.gateway-attempt\.json$' AND e.state NOT IN ('PREPARING','PRE_DISPATCH_FAILURE','PRE_DISPATCH_REPORTED')) OR
      (e.name !~ '\.gateway-attempt\.json$' AND e.state<>'ATTEMPT_RESERVED') OR
      (e."gatewayId" IS NOT NULL AND length(e."gatewayId") NOT BETWEEN 1 AND 180) OR
      e."printJobId" IS NULL OR e."printItemId" IS NULL OR
      (e."attemptId" IS NOT NULL AND e."attemptId" !~* '^[0-9a-f-]{36}$')
  ) OR (SELECT count(DISTINCT e.name) FROM jsonb_to_recordset(p_entries) AS e(name text))<>expected_count
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;

  -- The maintenance gate serializes claims and this write on the same printer.
  snapshot:=app_rls.printing_printer_administration(
    p_capability,'printing-printer-admin',p_request_id,'MAINTENANCE_INVENTORY',p_printer_id,'{}'::jsonb);
  IF current_setting('app.printing_role',true)<>'MANUFACTURER_ADMIN' OR
     snapshot->>'state'<>'DISPATCH_FENCED' OR snapshot->>'requestId' IS DISTINCT FROM p_fence_request_id
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT p."printerRegistrationId" INTO STRICT registration_id FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."assignedUserId"=current_setting('app.printing_user_id',true)
      AND p."isActive" AND p."printerRegistrationId" IS NOT NULL;
  prior_operation:=current_setting('app.printing_operation',true);
  PERFORM set_config('app.printing_operation','printing-connector-upgrade-protect',true),
    set_config('app.printing_printer_id',p_printer_id,true);
  -- The signed runtime preserves these exact v2 reservation keys across replacement and refuses a repeat dispatch.
  IF snapshot->'inventory'->'diagnostics' IS DISTINCT FROM '{}'::jsonb OR
     snapshot->'inventory'->'localDiagnostics' IS DISTINCT FROM '[]'::jsonb
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO diagnostic_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"attemptId" text,"gatewayId" text)
    WHERE e."gatewayId" IS NULL AND e."attemptId" IS NULL AND e."printJobId"=e."printItemId"
      AND e."printItemId" ~ '^diagnostic:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND e.name=encode(sha256(convert_to(
        format('["v2","%s","%s"]', e."printJobId", e."printItemId"),'UTF8')),'hex')||'.json';
  PERFORM set_config('app.printing_operation',prior_operation,true);
  SELECT coalesce(jsonb_agg(jsonb_build_object('itemId',pi.id,'sessionId',ps.id,
      'jobId',j.id,'qrCodeId',pi."qrCodeId",'entrySha256',e.sha256,'attemptId',e."attemptId") ORDER BY pi.id),'[]'::jsonb)
    INTO matches FROM jsonb_to_recordset(p_entries)
      AS e(name text,sha256 text,"printJobId" text,"printItemId" text,"attemptId" text,state text,"gatewayId" text)
    JOIN public."PrintItem" pi ON pi.id=e."printItemId"
    JOIN public."PrintSession" ps ON ps.id=pi."printSessionId" AND ps."printJobId"=e."printJobId"
    JOIN public."PrintJob" j ON j.id=ps."printJobId"
    WHERE e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL AND ps."printerRegistrationId"=registration_id AND
      j."manufacturerId"=current_setting('app.printing_user_id',true) AND
      (e."attemptId" IS NOT DISTINCT FROM pi."dispatchMetadata"->>'attemptId' OR
        (e."attemptId" IS NOT NULL AND pi."dispatchMetadata"->>'lastUnsubmittedAttemptId'=e."attemptId" AND
          pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL AND
          (pi.state='RESERVED' OR (pi.state='FROZEN' AND
            pi."dispatchMetadata"->'upgradeNoReplay'->>'attemptId'=e."attemptId"))));
  IF (SELECT count(DISTINCT item->>'itemId') FROM jsonb_array_elements(matches) item)<>jsonb_array_length(matches)
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
  -- Governed reissue moves the same item to a replacement job. Its old
  -- journal remains evidence, but the old job can no longer dispatch the item.
  WITH RECURSIVE lineage AS (
    SELECT pi.id AS item_id,j.id AS job_id,j."reprintOfJobId" AS parent_id,
      j."manufacturerId" AS manufacturer_id,j."batchId" AS batch_id,j."printerId" AS printer_id,0 AS depth
    FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      JOIN public."PrintJob" j ON j.id=ps."printJobId"
    WHERE pi.id IN (SELECT e."printItemId" FROM jsonb_to_recordset(p_entries) AS e("printItemId" text))
      AND ps."printerRegistrationId"=registration_id
      AND j."manufacturerId"=current_setting('app.printing_user_id',true)
    UNION ALL
    SELECT l.item_id,parent.id,parent."reprintOfJobId",l.manufacturer_id,l.batch_id,l.printer_id,l.depth+1
    FROM lineage l JOIN public."PrintJob" parent ON parent.id=l.parent_id
    WHERE l.depth<32 AND parent."manufacturerId"=l.manufacturer_id
      AND parent."batchId"=l.batch_id AND parent."printerId"=l.printer_id
  )
  SELECT count(*) INTO historical_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"gatewayId" text)
    JOIN lineage l ON l.item_id=e."printItemId" AND l.job_id=e."printJobId" AND l.depth>0
    WHERE e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(matches) current_item
      WHERE current_item->>'itemId'=e."printItemId");
  -- An ABORT before committed INTENT records a durable RESUMED event. Keep
  -- its old journal, but accept it only beside a protected current attempt.
  PERFORM set_config('app.printing_upgrade_item_ids',
    (SELECT coalesce(jsonb_agg(item->>'itemId'),'[]'::jsonb)::text FROM jsonb_array_elements(matches) item),true),
    set_config('app.printing_operation','printing-connector-upgrade-protect',true);
  SELECT count(*) INTO superseded_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"attemptId" text,"gatewayId" text)
    WHERE e."attemptId" IS NOT NULL AND e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(matches) current_item
        WHERE current_item->>'itemId'=e."printItemId" AND current_item->>'jobId'=e."printJobId"
          AND current_item->>'attemptId' IS DISTINCT FROM e."attemptId")
      AND EXISTS (SELECT 1 FROM public."PrintItemEvent" event
        WHERE event."printItemId"=e."printItemId" AND event."eventType"='RESUMED'
          AND event."previousState"='ISSUED' AND event."nextState"='RESERVED'
          AND event.details->>'attemptId'=e."attemptId"
          AND (event.details->>'dispatchEvidenceVersion'='1' OR
            event.details->>'reason'='no_backend_dispatch_intent'));
  -- Gateway reservations belong to the gateway claim boundary; its retained
  -- journal and backend claim guard prevent replay independently of this local printer.
  SELECT count(*) INTO gateway_entry_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"gatewayId" text) WHERE e.name ~ '\.gateway-attempt\.json$' OR e."gatewayId" IS NOT NULL;
  PERFORM set_config('app.printing_upgrade_item_ids','[]',true),
    set_config('app.printing_operation',prior_operation,true);
  IF jsonb_array_length(matches)+diagnostic_count+historical_count+superseded_count+gateway_entry_count<>expected_count
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;

  FOR entry IN SELECT value FROM jsonb_array_elements(matches) ORDER BY value->>'itemId' LOOP
    PERFORM set_config('app.printing_operation','printing-connector-upgrade-protect',true),
      set_config('app.printing_registration_id',registration_id,true),
      set_config('app.printing_session_row_id',entry->>'sessionId',true),
      set_config('app.printing_job_id',entry->>'jobId',true),
      set_config('app.printing_item_id',entry->>'itemId',true);
    SELECT pi.state,pi."dispatchMetadata",pi."printConfirmedAt",pi."printSessionId",pi."qrCodeId"
      INTO STRICT item_row FROM public."PrintItem" pi WHERE pi.id=entry->>'itemId' FOR UPDATE;
    marker:=jsonb_build_object('journalSha256',p_journal_sha256,
      'entrySha256',entry->>'entrySha256','attemptId',entry->>'attemptId');
    IF item_row."printSessionId" IS DISTINCT FROM entry->>'sessionId' OR
       item_row."qrCodeId" IS DISTINCT FROM entry->>'qrCodeId' OR
       (item_row."dispatchMetadata" ? 'upgradeNoReplay' AND
         item_row."dispatchMetadata"->'upgradeNoReplay' IS DISTINCT FROM marker)
    THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
    IF item_row."printConfirmedAt" IS NOT NULL AND item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      settled:=settled+1;
      CONTINUE;
    END IF;
    IF item_row."printConfirmedAt" IS NOT NULL OR item_row.state IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
    protected_ids:=protected_ids||jsonb_build_array(entry->>'itemId');
    IF NOT coalesce(item_row."dispatchMetadata" ? 'upgradeNoReplay',false) THEN
      UPDATE public."PrintItem" pi SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "frozenAt"=coalesce(pi."frozenAt",clock_timestamp()),"failureReason"='physical_outcome_unconfirmed',
        "dispatchMetadata"=coalesce(pi."dispatchMetadata",'{}'::jsonb)||jsonb_build_object('upgradeNoReplay',marker),
        "updatedAt"=clock_timestamp() WHERE pi.id=entry->>'itemId';
      INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,entry->>'itemId','INCIDENT_RAISED',item_row.state,'FROZEN',
          jsonb_build_object('reason','upgrade_unknown_no_replay','journalSha256',p_journal_sha256),
          current_setting('app.printing_user_id',true),clock_timestamp());
      added:=added+1;
    END IF;
    UPDATE public."PrintSession" ps SET status=CASE WHEN ps.status IN ('ACTIVE','RESUME_PENDING') THEN 'PAUSED'::public."PrintSessionStatus" ELSE ps.status END,
      "frozenItems"=(SELECT count(*) FROM public."PrintItem" pi WHERE pi."printSessionId"=ps.id AND pi.state='FROZEN'),
      "failedReason"='physical_outcome_unconfirmed',"updatedAt"=clock_timestamp() WHERE ps.id=entry->>'sessionId';
    UPDATE public."PrintJob" j SET status=CASE WHEN j.status IN ('PENDING','SENT') THEN 'PAUSED'::public."PrintJobStatus" ELSE j.status END,
      "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=clock_timestamp()
      WHERE j.id=entry->>'jobId';
  END LOOP;
  RETURN jsonb_build_object('protected',jsonb_array_length(protected_ids),'settled',settled,'retainedDiagnostics',diagnostic_count,
    'historicalReissues',historical_count,'supersededUnsubmitted',superseded_count,'gatewayJournalEntries',gateway_entry_count,
    'protectedItemIds',protected_ids,'newlyProtected',added,'journalSha256',p_journal_sha256);
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.printing_upgrade_protect_unknown(text,text,text,text,text,jsonb) FROM PUBLIC;

-- Installer bearer authorization is distinct from the rotating browser session.
-- AUTHORIZE already bound this token and registration to the durable fence.
CREATE OR REPLACE FUNCTION app_rls.printing_upgrade_handoff(
  p_operation text, p_token_hash text, p_binding jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $fn$
DECLARE scope text; checkpoint_key text; checkpoint jsonb; actor_id text; receipt jsonb;
BEGIN
  IF session_user <> 'mscqr_rls_cert_app' OR p_operation NOT IN ('CONSUME','VERIFY','REVOKE','RELEASE_STATUS','HOLD_STATUS') OR
     coalesce(p_token_hash,'') !~ '^[a-f0-9]{64}$' OR jsonb_typeof(p_binding) IS DISTINCT FROM 'object' OR
     coalesce(p_binding->>'registrationId','') !~* '^[0-9a-f-]{36}$' OR
     coalesce(p_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$' OR
     coalesce(p_binding->>'manufacturerId','')='' OR
     coalesce(p_binding->>'printerId','') !~* '^[0-9a-f-]{36}$'
  THEN RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501'; END IF;
  actor_id:=p_binding->>'manufacturerId';
  scope:=jsonb_build_array('local',p_binding->>'registrationId')::text;
  checkpoint_key:='connector-maintenance:'||encode(sha256(convert_to(scope,'UTF8')),'hex');
  PERFORM set_config('app.printing_maintenance_key',checkpoint_key,true);
  PERFORM pg_advisory_xact_lock(hashtextextended(checkpoint_key,0));
  SELECT value INTO STRICT checkpoint FROM public."SystemCheckpoint" WHERE key=checkpoint_key FOR UPDATE;
  IF p_operation='HOLD_STATUS' THEN
    IF p_binding->>'tokenHash' IS DISTINCT FROM p_token_hash
    THEN RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501'; END IF;
    IF checkpoint->>'state'='DISPATCH_FENCED' AND checkpoint->'hold'->'binding'=p_binding THEN
      RETURN jsonb_build_object('authorized',true,'dispatchFenced',true,'released',false,
        'ready',checkpoint->'hold' ? 'workDigest','binding',p_binding);
    END IF;
    IF checkpoint->>'state'='ACTIVE' AND checkpoint->'history'->(-1)->'hold'->'binding'=p_binding THEN
      RETURN jsonb_build_object('authorized',true,'dispatchFenced',false,'released',true,'binding',p_binding);
    END IF;
    RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_operation='RELEASE_STATUS' THEN
    IF checkpoint->>'state' IS DISTINCT FROM 'ACTIVE' OR jsonb_typeof(checkpoint->'history') IS DISTINCT FROM 'array' OR
       jsonb_array_length(checkpoint->'history')=0
    THEN RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501'; END IF;
    receipt:=checkpoint->'history'->(jsonb_array_length(checkpoint->'history')-1);
    IF receipt->'releaseEvidence'->>'tokenHash' IS DISTINCT FROM p_token_hash OR
       receipt->'releaseEvidence'->'binding' IS DISTINCT FROM p_binding OR
       receipt->'maintenance'->'upgrade'->>'tokenHash' IS DISTINCT FROM p_token_hash OR
       receipt->'maintenance'->'upgrade'->'binding' IS DISTINCT FROM p_binding OR
       receipt->>'releasedBy' IS DISTINCT FROM actor_id
    THEN RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501'; END IF;
    RETURN jsonb_build_object('released',true,'dispatchFenced',false,'binding',p_binding);
  END IF;
  IF checkpoint->>'state' IS DISTINCT FROM 'DISPATCH_FENCED' OR
     checkpoint->'upgrade'->>'actor' IS DISTINCT FROM actor_id OR
     checkpoint->'upgrade'->>'tokenHash' IS DISTINCT FROM p_token_hash OR
     checkpoint->'upgrade'->'binding' IS DISTINCT FROM p_binding OR
     checkpoint->'upgrade'->'binding'->>'fenceRequestId' IS DISTINCT FROM checkpoint->>'requestId' OR
     coalesce((checkpoint->'upgrade'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
     checkpoint->'upgrade'->>'state' NOT IN ('AUTHORIZED','CONSUMED')
  THEN RAISE EXCEPTION 'UPGRADE_HANDOFF_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='REVOKE' THEN
    UPDATE public."SystemCheckpoint" SET value=jsonb_set(checkpoint,'{upgrade,state}',to_jsonb('REVOKED'::text)),
      "updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('revoked',true,'dispatchFenced',true);
  END IF;
  RETURN app_rls.printing_maintenance_gate(scope,p_operation,actor_id,
    jsonb_build_object('binding',p_binding,'tokenHash',p_token_hash,
      'workDigest',checkpoint->'upgrade'->'evidence'->>'workDigest'));
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.printing_upgrade_handoff(text,text,jsonb) FROM PUBLIC;

-- Install the recovery contracts after the historical C02 prerequisite.
CREATE OR REPLACE FUNCTION app_rls.printing_create_job(
  p_capability text,
  p_purpose text,
  p_request_id text,
  p_batch_id text,
  p_printer_id text,
  p_quantity integer,
  p_range_start text,
  p_range_end text,
  p_print_mode text,
  p_payload_type text,
  p_print_lock_token_hash text,
  p_items jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE
  actor record;
  batch_row record;
  printer_row record;
  job_id text:=gen_random_uuid()::text;
  session_id text:=gen_random_uuid()::text;
  now_at timestamp without time zone:=transaction_timestamp();
  validation_at timestamp without time zone;
  item record;
  affected integer;
BEGIN
  IF p_purpose<>'printing-create-job'
     OR p_quantity NOT BETWEEN 1 AND 200000
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR p_print_mode NOT IN ('LOCAL_AGENT','NETWORK_DIRECT','NETWORK_IPP')
     OR p_payload_type NOT IN ('PDF','ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT','IPL','CPCL','ESC_POS','JSON','OTHER')
     OR jsonb_typeof(p_items)<>'array' OR jsonb_array_length(p_items)<>p_quantity
     OR (p_print_lock_token_hash IS NOT NULL AND p_print_lock_token_hash !~ '^[0-9a-f]{64}$')
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR actor."batchManufacturerId" IS DISTINCT FROM actor."userId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||p_batch_id,0));
  SELECT b.id,b."licenseeId",b."lifecycleState",b."releasedAt",b."suspendedAt"
    INTO STRICT batch_row FROM public."Batch" b WHERE b.id=p_batch_id FOR UPDATE;
  IF batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
     OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF EXISTS (
    SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
     WHERE j."batchId"=p_batch_id AND j."manufacturerId"=actor."userId"
       AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
  ) THEN RAISE EXCEPTION 'ACTIVE_PRINT_JOB_EXISTS'; END IF;

  SELECT p.id,p."connectionType",p."commandLanguage",p."printerRegistrationId",p."nativePrinterId",
    p."assignedUserId",p."orgId",p."licenseeId"
    INTO printer_row FROM public."Printer" p
   WHERE p.id=p_printer_id AND p."isActive"
     AND p."licenseeId"=batch_row."licenseeId"
     AND (
       p."assignedUserId"=actor."userId"
       OR EXISTS (
         SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=p."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus" AND pr."revokedAt" IS NULL
       )
     );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF printer_row."connectionType"::text<>p_print_mode AND NOT (
    printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" AND p_print_mode='LOCAL_AGENT'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF (
    printer_row."connectionType"='NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>'PDF'
  ) OR (
    printer_row."connectionType"<>'NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>CASE
      WHEN printer_row."commandLanguage"::text IN (
        'ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT',
        'IPL','CPCL'
      ) THEN printer_row."commandLanguage"::text
      ELSE 'ZPL' END
  ) THEN RAISE EXCEPTION 'PRINTER_PAYLOAD_MISMATCH'; END IF;
  IF printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" THEN
    IF printer_row."printerRegistrationId" IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=printer_row."printerRegistrationId"
        AND pa."signatureValid" AND pa."trustValid"
        AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
        AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
          IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" prior
          WHERE prior."registrationId"=pa."printerRegistrationId"
        )) OR EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" s
          WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
            AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
            AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
            AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
            AND s.metadata->>'printerId'=printer_row.id
            AND s.metadata->>'manufacturerId'=printer_row."assignedUserId"
            AND s.metadata->>'orgId' IS NOT DISTINCT FROM printer_row."orgId"
            AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM printer_row."licenseeId"
        ))
    ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  -- Lock registration before the printer FK, including non-key trust updates.
  IF printer_row."printerRegistrationId" IS NOT NULL THEN
    PERFORM 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND pr."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  IF p_print_mode='LOCAL_AGENT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||p_printer_id,0));
    PERFORM set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true);
    IF EXISTS (SELECT 1 FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||printer_row."printerRegistrationId"
        AND (sc.value->>'state' IS DISTINCT FROM 'RELEASED' OR sc.value->>'activatedAt' IS NULL
          OR sc.value->>'printerId' IS DISTINCT FROM p_printer_id))
    THEN RAISE EXCEPTION 'RECOVERY_REQUIRED_BEFORE_NEW_PRINT'; END IF;
  END IF;

  PERFORM set_config('app.printing_job_id',job_id,true),
          set_config('app.printing_session_row_id',session_id,true),
          set_config('app.printing_printer_id',p_printer_id,true);
  INSERT INTO public."PrintJob"(
    id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
    "payloadType",quantity,"itemCount","rangeStart","rangeEnd","printLockTokenHash","createdAt","updatedAt"
  ) VALUES (
    job_id,'PJ-'||to_char(now_at,'YYYYMMDD')||'-'||upper(substr(replace(job_id,'-',''),1,8)),
    p_batch_id,actor."userId",p_printer_id,'PENDING',p_print_mode::public."PrintDispatchMode",
    CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END::public."PrintPipelineState",
    p_payload_type::public."PrintPayloadType",p_quantity,p_quantity,p_range_start,p_range_end,
    p_print_lock_token_hash,now_at,now_at
  );
  INSERT INTO public."PrintSession"(
    id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",
    status,"totalItems","createdAt","updatedAt"
  ) VALUES (
    session_id,job_id,p_batch_id,actor."userId",printer_row."printerRegistrationId",p_printer_id,
    'ACTIVE',p_quantity,now_at,now_at
  );

  -- Sample after locking so a wait neither rejects valid issuance nor extends expiry.
  validation_at:=clock_timestamp() AT TIME ZONE 'UTC';
  FOR item IN SELECT value,row_number() OVER () AS seq FROM jsonb_array_elements(p_items)
  LOOP
    IF item.value->>'qrCodeId' !~* '^[0-9a-f-]{36}$'
       OR item.value->>'tokenNonce' !~ '^(?:[0-9a-f]{64}|[A-Za-z0-9_-]{22})$'
       OR item.value->>'tokenHash' !~ '^[0-9a-f]{64}$'
       OR item.value->>'tokenIssuedAt' IS NULL
       OR NOT isfinite((item.value->>'tokenIssuedAt')::timestamp without time zone)
       OR (item.value->>'tokenIssuedAt')::timestamp without time zone>validation_at
       OR item.value->>'tokenExpiresAt' IS NULL
       OR NOT isfinite((item.value->>'tokenExpiresAt')::timestamp without time zone)
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=(item.value->>'tokenIssuedAt')::timestamp without time zone
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=validation_at
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."QRCode" q SET
      status='ACTIVATED', "tokenNonce"=item.value->>'tokenNonce',
      "tokenIssuedAt"=(item.value->>'tokenIssuedAt')::timestamp without time zone,
      "tokenExpiresAt"=(item.value->>'tokenExpiresAt')::timestamp without time zone,
      "tokenHash"=item.value->>'tokenHash',"printJobId"=job_id,
      "issuanceMode"='GOVERNED_PRINT',"updatedAt"=now_at
     WHERE q.id=item.value->>'qrCodeId' AND q."batchId"=p_batch_id
       AND q."licenseeId"=batch_row."licenseeId"
       AND q.status='ALLOCATED' AND q."printJobId" IS NULL
       AND (p_range_start IS NULL OR q."displayCode">=p_range_start)
       AND (p_range_end IS NULL OR q."displayCode"<=p_range_end);
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'BATCH_BUSY'; END IF;
    INSERT INTO public."PrintItem"(
      id,"printSessionId","qrCodeId",code,state,"pipelineState","issueSequence","createdAt","updatedAt"
    ) SELECT gen_random_uuid()::text,session_id,q.id,q.code,'RESERVED','QUEUED',item.seq,now_at,now_at
      FROM public."QRCode" q WHERE q.id=item.value->>'qrCodeId';
  END LOOP;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_JOB_CREATED','PrintJob',job_id,
    jsonb_build_object('batchId',p_batch_id,'printerId',p_printer_id,'quantity',p_quantity,'printSessionId',session_id)
  );
  RETURN jsonb_build_object(
    'job',jsonb_build_object('id',job_id,'batchId',p_batch_id,'manufacturerId',actor."userId",
      'printerId',p_printer_id,'status','PENDING','printMode',p_print_mode,'pipelineState',
      CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END,'quantity',p_quantity,'createdAt',now_at),
    'session',jsonb_build_object('id',session_id,'printJobId',job_id,'batchId',p_batch_id,
      'manufacturerId',actor."userId",'printerId',p_printer_id,'status','ACTIVE','totalItems',p_quantity),
    'preparedCount',p_quantity
  );
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(
  p_registration_id text,
  p_agent_id text,
  p_device_fingerprint text,
  p_nonce text,
  p_issued_at timestamp without time zone,
  p_request_id text,
  p_operation text,
  p_job_id text,
  p_item_id text,
  p_printer_id text,
  p_payload_hash text,
  p_device_job_ref text,
  p_details jsonb DEFAULT '{}'::jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE registration record; printer_row record; job_row record; session_row record; item_row record;
  now_at timestamp without time zone:=transaction_timestamp(); remaining integer; audit_actor text; activated_count integer;
  evidence_claim boolean; claim_attempt_id text; receipt_challenge record;
  recovering_receipt boolean:=p_operation='RECOVER_RECEIPT';
  completion_correlation text;
  execution_key text; execution_state jsonb; current_generation text; windows_jobs jsonb; activation_job_id text;
BEGIN
  IF p_operation NOT IN ('CLAIM','ACK','CONFIRM','FAIL','INTENT','ABORT','BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_registration_id !~* '^[0-9a-f-]{36}$'
     OR (p_operation<>'CLAIM' AND p_job_id !~* '^[0-9a-f-]{36}$')
     OR (p_item_id IS NOT NULL AND p_item_id !~* '^[0-9a-f-]{36}$')
     OR p_nonce !~ '^[A-Za-z0-9_-]{16,160}$'
     OR abs(extract(epoch FROM (now_at-p_issued_at)))>120
     OR jsonb_typeof(coalesce(p_details,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF session_user<>'mscqr_rls_cert_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_operation','printing-connector-'||
            CASE WHEN p_operation LIKE 'QUIESCENCE_%' OR p_operation='BIND_RECOVERY_PAYLOAD' THEN 'claim'
                 WHEN p_operation IN ('RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN 'confirm'
                 ELSE lower(p_operation) END,true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_registration_id,true),
          set_config('app.printing_job_id',coalesce(p_job_id,''),true),
          set_config('app.printing_item_id',coalesce(p_item_id,''),true);
  SELECT pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration FROM public."PrinterRegistration" pr
   WHERE pr.id=p_registration_id AND pr."agentId"=p_agent_id
     AND pr."deviceFingerprint"=p_device_fingerprint
     AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  IF p_operation NOT IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,p_registration_id,coalesce(p_payload_hash,repeat('0',64)),p_nonce,
    p_issued_at,p_issued_at+interval '2 minutes',true,true,
    jsonb_build_object('operation',p_operation,'requestId',p_request_id),now_at
  );
  END IF;
  SELECT p.id,p.name,p."connectionType",p."commandLanguage",p."nativePrinterId",
    p."ipAddress",p.port,p."calibrationProfile",p."capabilitySummary",p.metadata,
    p."orgId",p."licenseeId",p."assignedUserId"
    INTO STRICT printer_row FROM public."Printer" p
   WHERE (p.id=p_printer_id OR p."nativePrinterId"=p_printer_id)
     AND p."printerRegistrationId"=p_registration_id AND p."isActive"
   ORDER BY (p.id=p_printer_id) DESC,p."isDefault" DESC,p."updatedAt" DESC LIMIT 1 FOR UPDATE OF p;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_printer_id',printer_row.id,true);
  IF p_operation IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
  THEN
    PERFORM set_config('app.printing_user_id',registration."userId",true),
      set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true),
      set_config('app.printing_organization_id',coalesce(registration."orgId",''),true);
    IF p_details->>'sessionId' IS NULL OR printer_row.id<>p_printer_id OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR NOT EXISTS (SELECT 1 FROM public."User" u WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL)
       OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
         JOIN public."Organization" o ON o.id=l."orgId"
         WHERE ml."manufacturerId"=registration."userId" AND ml."licenseeId"=registration."licenseeId"
           AND l."orgId"=registration."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_details->>'deliveryMode'='PERSISTENT_SESSION' OR p_details ? 'sessionId' THEN
    IF nullif(p_details->>'sessionId','') IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_agent_session_id',p_details->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_details->>'sessionId'
        AND agent_session."registrationId"=p_registration_id
        AND agent_session."agentId"=p_agent_id
        AND agent_session."deviceFingerprint"=p_device_fingerprint
        AND agent_session."publicKeyFingerprint"=encode(sha256(convert_to(
          (SELECT r."publicKeyPem" FROM public."PrinterRegistration" r WHERE r.id=p_registration_id),
          'UTF8')),'hex')
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_operation IN ('CLAIM','INTENT') OR p_operation LIKE 'QUIESCENCE_%' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;
  IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
    IF p_operation='CLAIM' THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0))
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    ELSE
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    END IF;
    execution_key:='connector-execution:'||p_registration_id;
    PERFORM set_config('app.printing_execution_key',execution_key,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc WHERE sc.key=execution_key FOR UPDATE;
    current_generation:=coalesce(execution_state->>'generation','0');
  END IF;
  IF p_operation LIKE 'QUIESCENCE_%' THEN
    IF execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    IF EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id AND p."isActive" AND p.id<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_DISCOVER' THEN
      RETURN jsonb_build_object('printJobId',(
        SELECT j.id FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
          AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
          AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false)
        ORDER BY j."updatedAt" DESC,j.id LIMIT 1));
    END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' AND execution_state->>'state'='RELEASED'
       AND execution_state->>'jobId'=p_job_id
    THEN RETURN jsonb_build_object('release',execution_state->'release'); END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j.id=p_job_id AND j."printerId"=printer_row.id
        AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
        AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION')
       OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
         AND (j.status IN ('PENDING','SENT','PAUSED') OR
           (j.id<>p_job_id AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
            AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=p_job_id AND ps."printerId"=printer_row.id
       AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED';
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
      AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
      AND pi."dispatchedAt" IS NOT NULL AND pi."deviceJobRef" IS NULL
      AND pi."dispatchMetadata"->>'completionCorrelation' IS NULL)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT coalesce(jsonb_agg(work.job ORDER BY work.job->>'jobRef'),'[]'::jsonb) INTO windows_jobs
    FROM (
      SELECT DISTINCT jsonb_build_object('jobRef',pi."deviceJobRef")
        || coalesce(pi."dispatchMetadata"->'spoolIdentity','{}'::jsonb) AS job
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
        AND pi."deviceJobRef" IS NOT NULL AND pi."deviceJobRef" NOT LIKE 'zebra-hv:%'
    ) work;
    IF jsonb_array_length(windows_jobs)>128 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' THEN
      IF coalesce((execution_state->'clearedJobs') ? p_job_id,false)
         OR jsonb_array_length(coalesce(execution_state->'clearedJobs','[]'::jsonb))>=128
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'state' IS DISTINCT FROM 'FENCED'
         OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
         OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
         OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
         OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
      THEN
        execution_state:=jsonb_build_object('state','FENCED','generation',current_generation,
          'registrationId',p_registration_id,'printerId',printer_row.id,'jobId',p_job_id,'sessionId',p_details->>'sessionId',
          'challengeId',p_request_id,'nonce',p_nonce,'issuedAt',to_char(now_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'expiresAt',to_char(now_at+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'windowsJobs',windows_jobs,'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb));
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt") VALUES(execution_key,execution_state,now_at,now_at);
        END IF;
      END IF;
      RETURN execution_state;
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'FENCED' OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
       OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR execution_state->>'challengeId' IS DISTINCT FROM p_details->>'challengeId'
       OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
       OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF p_operation='QUIESCENCE_CONTEXT' THEN RETURN execution_state; END IF;
    IF p_details->>'generation' IS DISTINCT FROM current_generation OR p_details->>'nonce' IS DISTINCT FROM execution_state->>'nonce'
       OR p_details->'windowsJobs' IS DISTINCT FROM windows_jobs OR coalesce(p_details->>'evidenceDigest','') !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    execution_state:=execution_state||jsonb_build_object('state','RELEASED','generation',(current_generation::bigint+1)::text,
      'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb)||jsonb_build_array(p_job_id),
      'releaseChallengeId',p_details->>'challengeId','release',jsonb_build_array('mscqr.print.generation-release.v1',
        p_registration_id,p_agent_id,p_device_fingerprint,printer_row.id,current_generation,p_details->>'challengeId',
        p_details->>'evidenceDigest',(current_generation::bigint+1)::text));
    UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
    PERFORM set_config('app.printing_batch_id',(SELECT j."batchId" FROM public."PrintJob" j WHERE j.id=p_job_id),true);
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
      SELECT gen_random_uuid()::text,j."batchId",j.id,'CONNECTOR_EXECUTION_QUIESCENT',registration."userId",
        jsonb_build_object('challengeId',p_details->>'challengeId','evidenceDigest',p_details->>'evidenceDigest'),now_at
      FROM public."PrintJob" j WHERE j.id=p_job_id;
    RETURN jsonb_build_object('release',execution_state->'release');
  END IF;
  IF p_operation='RECEIPT_CHALLENGE' THEN
    -- Keep one outstanding challenge per authenticated session.
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=p_registration_id AND pa.metadata->>'operation'='RECEIPT_CHALLENGE'
      AND pa.metadata->>'sessionId'=p_details->>'sessionId' AND pa."expiresAt">clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" consumed
        WHERE consumed."printerRegistrationId"=p_registration_id AND consumed."heartbeatNonce"='receipt:'||pa.id)
    ORDER BY pa."createdAt" DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('challengeId',receipt_challenge.id,'nonce',receipt_challenge."heartbeatNonce",
      'expiresAt',to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')); END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (p_request_id,p_registration_id,repeat('0',64),p_nonce,now_at,date_trunc('milliseconds',now_at)+interval '60 seconds',
      false,false,jsonb_build_object('operation','RECEIPT_CHALLENGE','sessionId',p_details->>'sessionId',
         'printerId',printer_row.id),now_at);
    RETURN jsonb_build_object('challengeId',p_request_id,'nonce',p_nonce,'expiresAt',
      to_char(now_at+interval '60 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
  IF p_operation='CLAIM' AND p_details ? 'sessionId' AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  evidence_claim:=p_operation='CLAIM' AND p_details->>'dispatchEvidenceVersion'='1';
  IF evidence_claim AND p_details ? 'sessionId' AND NOT EXISTS (
    SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
      AND s."registrationId"=p_registration_id AND s.metadata->>'dispatchEvidenceVersion'='1'
  ) THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
        OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
        OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    IF execution_state IS NOT NULL AND execution_state->>'activatedAt' IS NULL THEN
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('activatedAt',clock_timestamp()),"updatedAt"=now_at WHERE key=execution_key;
      activation_job_id:=execution_state->>'jobId';
    END IF;
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO job_row FROM public."PrintJob" j
     WHERE j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
     ORDER BY j."createdAt",j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false,'executionActivatedJobId',activation_job_id); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintJob" prior_job
      WHERE prior_job."printerId"=printer_row.id AND prior_job.id<>job_row.id
        AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
        AND NOT (prior_job.status='STOPPED' AND coalesce((execution_state->'clearedJobs') ? prior_job.id,false)))
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO STRICT job_row FROM public."PrintJob" j
     WHERE j.id=p_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' FOR UPDATE;
  END IF;
  PERFORM set_config('app.printing_job_id',job_row.id,true),
          set_config('app.printing_batch_id',job_row."batchId",true),
          set_config('app.printing_user_id',registration."userId",true);
  PERFORM set_config('app.printing_licensee_id',(
    SELECT b."licenseeId" FROM public."Batch" b WHERE b.id=job_row."batchId"
  ),true);
  SELECT ps.id,ps."issuedItems",ps.status INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=job_row.id AND ps."printerRegistrationId"=p_registration_id
       AND (ps.status='ACTIVE'
         OR (p_operation='CLAIM' AND ps.status='RESUME_PENDING' AND job_row."pipelineState"='RESUME_PENDING')
         OR (ps.status='PAUSED' AND job_row.status='PAUSED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='STOPPED' AND job_row.status='STOPPED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='COMPLETED' AND job_row.status='CONFIRMED' AND p_operation IN ('ACK','CONFIRM','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='FAILED' AND job_row.status='FAILED' AND p_operation='FAIL')) FOR UPDATE;
  audit_actor:=registration."userId";
  PERFORM set_config('app.printing_session_row_id',session_row.id,true),
          set_config('app.printing_printer_id',printer_row.id,true);

  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  SELECT pi.id,pi."qrCodeId",pi.code,pi.state,pi."issueSequence",pi."dispatchMetadata"
      INTO item_row FROM public."PrintItem" pi
     WHERE pi."printSessionId"=session_row.id AND pi.state='RESERVED'
     ORDER BY pi."issueSequence" NULLS LAST,pi.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false); END IF;
    PERFORM set_config('app.printing_item_id',item_row.id,true);
    claim_attempt_id:=CASE WHEN evidence_claim THEN gen_random_uuid()::text ELSE NULL END;
    IF evidence_claim AND p_details->>'receiptRecoveryVersion'='1' THEN
      completion_correlation:=encode(sha256(convert_to('mscqr.print.hv-token.v1:'||claim_attempt_id,'UTF8')),'hex');
    END IF;
    UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',
      "issuedAt"=now_at,"dispatchedAt"=CASE WHEN evidence_claim THEN NULL ELSE now_at END,
      "dispatchMetadata"=CASE WHEN evidence_claim THEN jsonb_build_object(
        'dispatchEvidenceVersion',1,'attemptId',claim_attempt_id,'registrationId',p_registration_id,
        'sessionId',p_details->>'sessionId','journalState','NOT_RESERVED',
        'claimExpiresAt',now_at+interval '2 minutes','completionCorrelation',completion_correlation,
        'executionGeneration',current_generation) ELSE "dispatchMetadata" END,
      "issueSequence"=coalesce(item_row."issueSequence",session_row."issuedItems"+1),
      "attemptCount"="attemptCount"+1,"updatedAt"=now_at
      WHERE id=item_row.id;
    item_row."issueSequence":=coalesce(item_row."issueSequence",session_row."issuedItems"+1);
    UPDATE public."PrintSession" SET status='ACTIVE',"issuedItems"="issuedItems"+CASE WHEN item_row."issueSequence">session_row."issuedItems" THEN 1 ELSE 0 END,"updatedAt"=now_at WHERE id=session_row.id;
    UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER',
      "sentAt"=coalesce("sentAt",now_at),"updatedAt"=now_at WHERE id=job_row.id;
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"updatedAt"=now_at
      WHERE id=job_row."batchId" AND "lifecycleState"='CODES_GENERATED';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
    VALUES(gen_random_uuid()::text,item_row.id,'ISSUED','RESERVED','ISSUED',
      jsonb_build_object('dispatchMode','LOCAL_AGENT','registrationId',p_registration_id),audit_actor,now_at);
    RETURN (
      SELECT jsonb_build_object(
        'available',true,'printJobId',job_row.id,'printSessionId',session_row.id,
        'executionActivatedJobId',activation_job_id,
        'printItemId',item_row.id,'qrCodeId',item_row."qrCodeId",'code',item_row.code,
        'issueSequence',item_row."issueSequence",'issuedAt',now_at,
        'registrationId',p_registration_id,'attemptId',claim_attempt_id,'completionCorrelation',completion_correlation,
        'executionGeneration',CASE WHEN execution_state IS NOT NULL THEN current_generation ELSE NULL END,
        'jobNumber',job_row."jobNumber",'manufacturerId',job_row."manufacturerId",
        'reprintOfJobId',job_row."reprintOfJobId",
        'qrCode',jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'tokenNonce',q."tokenNonce",'tokenIssuedAt',q."tokenIssuedAt",
          'tokenExpiresAt',q."tokenExpiresAt",'tokenHash',q."tokenHash",'replayEpoch',q."replayEpoch",
          'status',q.status
        ),
        'batch',jsonb_build_object(
          'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'metadata',b.metadata,
          'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'location',l.location,'metadata',l.metadata)
        ),
        'manufacturer',jsonb_build_object('id',u.id,'name',u.name,'location',u.location,'metadata',u.metadata),
        'printer',jsonb_build_object(
          'id',printer_row.id,'name',printer_row.name,'connectionType',printer_row."connectionType",
          'commandLanguage',printer_row."commandLanguage",'nativePrinterId',printer_row."nativePrinterId",
          'ipAddress',printer_row."ipAddress",'port',printer_row.port,
          'calibrationProfile',printer_row."calibrationProfile",
          'capabilitySummary',printer_row."capabilitySummary",'metadata',printer_row.metadata
        )
      )
      FROM public."QRCode" q
      JOIN public."Batch" b ON b.id=job_row."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."User" u ON u.id=job_row."manufacturerId"
      WHERE q.id=item_row."qrCodeId"
    );
  END IF;

  SELECT pi.id,pi."qrCodeId",pi.state,pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata",pi."confirmationEvidence"
    INTO STRICT item_row FROM public."PrintItem" pi
   WHERE pi.id=p_item_id AND pi."printSessionId"=session_row.id FOR UPDATE;
  IF p_operation='BIND_RECOVERY_PAYLOAD' THEN
    IF job_row.status<>'SENT' OR session_row.status<>'ACTIVE' OR item_row.state<>'ISSUED'
       OR item_row."dispatchedAt" IS NOT NULL OR item_row."dispatchMetadata"->>'completionCorrelation' IS NULL
       OR item_row."dispatchMetadata"->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR coalesce(p_payload_hash,'') !~ '^[a-f0-9]{64}$'
       OR (item_row."dispatchMetadata" ? 'approvedRecoveryPayloadHash'
           AND item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash' IS DISTINCT FROM p_payload_hash)
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||jsonb_build_object('approvedRecoveryPayloadHash',p_payload_hash),
      "updatedAt"=now_at WHERE id=item_row.id;
    RETURN jsonb_build_object('bound',true);
  END IF;
  IF p_operation IN ('RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN
    completion_correlation:=item_row."dispatchMetadata"->>'completionCorrelation';
    IF completion_correlation IS NULL OR item_row."dispatchedAt" IS NULL
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
       OR p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
       OR p_details->>'originalSessionId' IS DISTINCT FROM session_row.id
       OR p_details->>'qrIdentity' IS DISTINCT FROM item_row."qrCodeId"
       OR p_device_job_ref IS DISTINCT FROM 'zebra-hv:'||completion_correlation
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    IF p_operation='RECEIPT_CONTEXT' THEN
      RETURN jsonb_build_object('expectedTokenHash',encode(sha256(convert_to(
        'MSCQR['||completion_correlation||':AUTHENTICITY CHECK]','UTF8')),'hex'));
    END IF;
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO STRICT receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa.id=p_details->>'challengeId' AND pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'operation'='RECEIPT_CHALLENGE' AND pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'printerId'=printer_row.id AND pa."expiresAt">clock_timestamp();
    IF p_details->>'challengeNonce' IS DISTINCT FROM receipt_challenge."heartbeatNonce"
       OR p_details->>'challengeExpiresAt' IS DISTINCT FROM to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR p_details->>'receiptDigest' IS NULL OR p_details->>'receiptDigest' !~ '^[a-f0-9]{64}$'
       OR p_details->>'observedAt' IS NULL
       OR (p_details->>'observedAt')::timestamptz AT TIME ZONE 'UTC' < item_row."dispatchedAt"
       OR (p_details->>'observedAt')::timestamptz > clock_timestamp()
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (gen_random_uuid()::text,p_registration_id,p_details->>'receiptDigest','receipt:'||receipt_challenge.id,
      now_at,receipt_challenge."expiresAt",false,false,jsonb_build_object('operation','RECEIPT_CONSUMED'),now_at)
    ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      IF item_row."confirmationEvidence"->>'receiptDigest'=p_details->>'receiptDigest' THEN
        RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',true);
      END IF;
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'CONNECTOR_RECEIPT_CONFLICT',audit_actor,jsonb_build_object('attemptId',p_details->>'attemptId'),now_at);
      RETURN jsonb_build_object('conflict',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') OR NOT EXISTS (
      SELECT 1 FROM public."QRCode" q WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED')
    ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    p_operation:='CONFIRM';
  END IF;
  IF p_operation IN ('ACK','CONFIRM','FAIL')
     AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
     AND p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
  THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('INTENT','ABORT') THEN
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'<>'1'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR item_row."dispatchMetadata"->>'registrationId' IS DISTINCT FROM p_registration_id
       OR p_details->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
       OR p_details->>'journalState' IS NULL
       OR p_details->>'journalState' NOT IN ('NOT_RESERVED','ATTEMPT_RESERVED')
       OR p_payload_hash !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='INTENT' THEN
      IF item_row."dispatchMetadata"->>'completionCorrelation' IS NOT NULL
         AND p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
      THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
      IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
         OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
         OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
         OR item_row."dispatchMetadata"->>'executionGeneration' IS DISTINCT FROM current_generation)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_details->>'journalState'<>'ATTEMPT_RESERVED' THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      -- A lost response is uncertain: never authorize the same physical attempt twice.
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED' OR item_row."dispatchedAt" IS NOT NULL OR item_row."agentAckedAt" IS NOT NULL
         OR now_at>(item_row."dispatchMetadata"->>'claimExpiresAt')::timestamp
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_EXPIRED' USING ERRCODE='42501'; END IF;
      UPDATE public."PrintItem" SET "dispatchedAt"=now_at,
        "dispatchMetadata"="dispatchMetadata" || jsonb_build_object('intentAt',now_at,
          'journalState','ATTEMPT_RESERVED','payloadHash',p_payload_hash),"updatedAt"=now_at WHERE id=item_row.id;
    ELSE
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED'
         OR item_row."agentAckedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      IF item_row."dispatchedAt" IS NULL THEN
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',p_details->>'attemptId',
            'journalState',p_details->>'journalState','reason',left(coalesce(p_details->>'reason','connector_aborted'),500)),
          "updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',p_details,audit_actor,now_at);
      ELSE
        IF item_row."dispatchMetadata"->>'intentAt' IS NULL OR p_details->>'journalState'<>'ATTEMPT_RESERVED'
           OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
        THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
        -- A committed intent may precede Windows submission, but abort alone cannot prove that it did.
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"='physical_outcome_unconfirmed',
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'INCIDENT_RAISED','ISSUED','ISSUED',p_details,audit_actor,now_at);
      END IF;
    END IF;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
      'CONNECTOR_'||p_operation,audit_actor,p_details,now_at);
    RETURN jsonb_build_object('printJobId',job_row.id,'printItemId',item_row.id,
      'operation',p_operation,'idempotent',false,'authorized',p_operation='INTENT');
  END IF;
  IF p_operation='ACK' THEN
    IF item_row.state IN ('AGENT_ACKED','FROZEN') AND nullif(p_device_job_ref,'') IS NOT NULL THEN
      -- The transport ACK comes before Windows submission. Retain the first
      -- spool identity only, once the same attempt reports its real spool ID.
      UPDATE public."PrintItem" SET "deviceJobRef"=p_device_job_ref,
        "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)
          || CASE WHEN p_details ? 'spoolIdentity' THEN jsonb_build_object('spoolIdentity',p_details->'spoolIdentity') ELSE '{}'::jsonb END,
        "updatedAt"=now_at
      WHERE id=item_row.id AND "deviceJobRef" IS NULL
        AND "dispatchMetadata"->>'attemptId'=p_details->>'attemptId'
        AND "dispatchMetadata"->>'sessionId'=p_details->>'sessionId'
        AND "dispatchMetadata"->>'payloadHash'=p_payload_hash;
      IF FOUND THEN RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',false); END IF;
    END IF;
    IF item_row.state IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',true);
    END IF;
    IF item_row.state<>'ISSUED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' AND item_row."dispatchMetadata"->>'intentAt' IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_INTENT_REQUIRED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
      "agentAckedAt"=now_at,"confirmationDeadlineAt"=now_at+interval '10 minutes',
      "deviceJobRef"=nullif(p_device_job_ref,''),
      "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)||p_details,"updatedAt"=now_at WHERE id=item_row.id;
  ELSIF p_operation='CONFIRM' THEN
    IF session_row.status='COMPLETED' AND item_row.state NOT IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'confirmed',true,'idempotent',true);
    END IF;
    IF NOT recovering_receipt AND item_row.state<>'AGENT_ACKED' AND NOT (
      item_row.state='FROZEN' AND item_row."agentAckedAt" IS NOT NULL
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
    ) THEN RAISE EXCEPTION 'PRINT_ACK_REQUIRED'; END IF;
    UPDATE public."PrintItem" SET state='PRINT_CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
      "printConfirmedAt"=now_at,"confirmationEvidence"=p_details,
      "deviceJobRef"=coalesce(nullif(p_device_job_ref,''),"deviceJobRef"),"failureReason"=NULL,"updatedAt"=now_at
      WHERE id=item_row.id;
    UPDATE public."QRCode" q SET "customerVerifiableAt"=now_at,"updatedAt"=now_at
      WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status='ACTIVATED'
        AND q."customerVerifiableAt" IS NULL AND q."issuanceMode"='GOVERNED_PRINT'
        AND q."tokenHash" IS NOT NULL AND q."tokenNonce" IS NOT NULL
        AND q."tokenExpiresAt">now_at AND EXISTS (SELECT 1 FROM public."Batch" b
        WHERE b.id=job_row."batchId" AND b."manufacturerId"=job_row."manufacturerId"
          AND b."licenseeId"=q."licenseeId"
          AND b."lifecycleState" NOT IN ('VOIDED','FAILED'));
    GET DIAGNOSTICS activated_count=ROW_COUNT;
    UPDATE public."QRCode" q SET status='PRINTED',"printedAt"=now_at,"printedByUserId"=audit_actor,
      "updatedAt"=now_at WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED','PRINTED');
    IF activated_count=1 THEN
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'AUTOMATIC_ACTIVATION',NULL,jsonb_build_object('printItemId',item_row.id,
          'printSessionId',session_row.id,'confirmedAt',now_at,'source','SIGNED_CONNECTOR_CONFIRM',
          'attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
    END IF;
    UPDATE public."PrintSession" SET "confirmedItems"="confirmedItems"+1,"updatedAt"=now_at
      WHERE id=session_row.id;
    SELECT count(*) INTO remaining FROM public."PrintItem" pi
      WHERE pi."printSessionId"=session_row.id AND pi.state NOT IN ('PRINT_CONFIRMED','CLOSED');
    IF remaining=0 THEN
      UPDATE public."PrintSession" SET status='COMPLETED',"failedReason"=NULL,
        "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status='CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
        "failureReason"=NULL,"confirmedAt"=now_at,"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED',"printedAt"=now_at,"updatedAt"=now_at
        WHERE id=job_row."batchId" AND "lifecycleState"='PRINT_ACKNOWLEDGED';
    ELSIF session_row.status='PAUSED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id AND pi.state='FAILED') THEN
        UPDATE public."PrintSession" SET status='FAILED',"completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        -- No physical outcome remains open; the operator may explicitly resume reserved work.
        UPDATE public."PrintJob" SET "pipelineState"='PAUSED',"failureReason"=NULL,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    ELSIF session_row.status='STOPPED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      UPDATE public."PrintJob" SET "pipelineState"='STOPPED',"updatedAt"=now_at WHERE id=job_row.id;
    END IF;
  ELSE
    IF p_operation='FAIL' AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
       AND (item_row."dispatchMetadata"->>'intentAt' IS NULL
         OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash')
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('FAILED','FROZEN') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'failed',true,'idempotent',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN
      UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
      UPDATE public."PrintSession" SET status=CASE WHEN session_row.status='STOPPED' THEN 'STOPPED'::public."PrintSessionStatus" ELSE 'PAUSED'::public."PrintSessionStatus" END,
        "failedReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status=CASE WHEN job_row.status='STOPPED' THEN 'STOPPED'::public."PrintJobStatus" ELSE 'PAUSED'::public."PrintJobStatus" END,
        "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
    ELSE
      UPDATE public."PrintItem" SET state='FAILED',"pipelineState"='FAILED',"failedAt"=now_at,
        "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"updatedAt"=now_at
        WHERE id=item_row.id;
      IF session_row.status='STOPPED' THEN
        UPDATE public."PrintJob" SET "pipelineState"=CASE WHEN EXISTS (
            SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
              AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN'))
            THEN 'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState" ELSE 'STOPPED'::public."PrintPipelineState" END,
          "updatedAt"=now_at WHERE id=job_row.id;
      ELSIF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')) THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",left(coalesce(p_details->>'reason','connector_failure'),500)),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",left(coalesce(p_details->>'reason','connector_failure'),500)),"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        UPDATE public."PrintSession" SET status='FAILED',"failedReason"=left(coalesce(p_details->>'reason','connector_failure'),500),
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    END IF;
  END IF;
  INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
  VALUES(gen_random_uuid()::text,item_row.id,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'INCIDENT_RAISED' ELSE 'FAILED' END END::public."PrintItemEventType",
    item_row.state,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'FROZEN' ELSE 'FAILED' END END::public."PrintItemState",
    p_details,audit_actor,now_at);
  INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
  VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
    'CONNECTOR_'||p_operation,audit_actor,
    jsonb_build_object('registrationId',p_registration_id,'printerId',p_printer_id,'deviceJobRef',p_device_job_ref),now_at);
  IF recovering_receipt THEN RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',false); END IF;
  RETURN jsonb_build_object('printJobId',job_row.id,'printSessionId',session_row.id,
    'printItemId',item_row.id,'operation',p_operation,'idempotent',false,
    'remainingToPrint',CASE WHEN p_operation='CONFIRM' THEN remaining ELSE NULL END);
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.printing_test_label_job(
  p_capability text,
  p_request_id text,
  p_operation text,
  p_printer_id text,
  p_connector jsonb,
  p_job jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE
  actor record;
  connector_actor record;
  registration record;
  printer_row record;
  current_job jsonb;
  next_job jsonb;
  now_at timestamp without time zone:=transaction_timestamp();
  issued_at timestamp without time zone;
  expires_at timestamp without time zone;
  fingerprint jsonb;
  execution_state jsonb;
BEGIN
  IF p_operation NOT IN ('QUEUE','CLAIM','ACK','CONFIRM','FAIL')
     OR p_request_id !~* '^[0-9a-f-]{36}$'
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR jsonb_typeof(coalesce(p_connector,'{}'::jsonb))<>'object'
     OR jsonb_typeof(coalesce(p_job,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;

  IF p_operation='QUEUE' THEN
    SELECT * INTO STRICT actor
      FROM app_rls.printing_bind_actor(p_capability,'printing-test-label',p_request_id,NULL);
    IF actor.role<>'MANUFACTURER_ADMIN'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_operation','printing-test-label-queue',true),
            set_config('app.printing_printer_id',p_printer_id,true);
    SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
      p."nativePrinterId",p."ipAddress",p.host,p.port INTO STRICT printer_row FROM public."Printer" p
      WHERE p.id=p_printer_id AND p."connectionType"='LOCAL_AGENT' AND p."isActive"
        AND p."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          JOIN public."Licensee" l ON l.id=ml."licenseeId"
          JOIN public."Organization" o ON o.id=l."orgId"
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=p."licenseeId"
            AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
        )
      FOR UPDATE;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',printer_row."printerRegistrationId")::text,'CHECK',NULL,'{}'::jsonb);
    current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
    IF current_job->>'status' IS DISTINCT FROM 'CONFIRMED' AND
       (current_job ? 'claimedAt' OR current_job->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    IF current_job IS NOT NULL
       AND coalesce(current_job->>'status','') NOT IN ('CONFIRMED','FAILED','EXPIRED')
       AND nullif(current_job->>'expiresAt','')::timestamp without time zone>now_at
    THEN RETURN current_job||jsonb_build_object('idempotent',true); END IF;
    expires_at:=nullif(p_job->>'expiresAt','')::timestamp without time zone;
    IF p_job->>'testJobId' !~* '^[0-9a-f-]{36}$'
       OR p_job->>'status'<>'PENDING'
       OR p_job->>'payloadHash' !~ '^[0-9a-f]{64}$'
       OR length(coalesce(p_job->>'payloadContent','')) NOT BETWEEN 1 AND 65536
       OR length(coalesce(p_job->>'code','')) NOT BETWEEN 1 AND 80
       OR expires_at<=now_at OR expires_at>now_at+interval '5 minutes'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',p_job,true),
      "updatedAt"=now_at
      WHERE id=printer_row.id
      RETURNING id,metadata,"orgId","licenseeId","connectionType","deliveryMode",
        "nativePrinterId","ipAddress",host,port INTO printer_row;
    PERFORM app_rls.printing_write_audit(
      actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
      'PRINTER_TEST_LABEL_QUEUED','Printer',printer_row.id,
      jsonb_build_object('testJobId',p_job->>'testJobId')
    );
    RETURN p_job||jsonb_build_object('idempotent',false);
  END IF;

  IF session_user<>'mscqr_rls_cert_app'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  issued_at:=nullif(p_connector->>'issuedAt','')::timestamp without time zone;
  IF p_connector->>'registrationId' !~* '^[0-9a-f-]{36}$'
     OR length(btrim(coalesce(p_connector->>'agentId',''))) NOT BETWEEN 1 AND 180
     OR length(btrim(coalesce(p_connector->>'deviceFingerprint',''))) NOT BETWEEN 8 AND 256
     OR p_connector->>'nonce' !~ '^[A-Za-z0-9_-]{16,160}$'
     OR issued_at IS NULL OR abs(extract(epoch FROM (now_at-issued_at)))>120
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-connector-test-label-'||lower(p_operation),true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_connector->>'registrationId',true),
          set_config('app.printing_printer_id',p_printer_id,true);
  SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration
    FROM public."PrinterRegistration" pr
    WHERE pr.id=p_connector->>'registrationId'
      AND pr."agentId"=p_connector->>'agentId'
      AND pr."deviceFingerprint"=p_connector->>'deviceFingerprint'
      AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  PERFORM set_config('app.printing_user_id',registration."userId",true),
          set_config('app.printing_organization_id',coalesce(registration."orgId",''),true),
          set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true);
  SELECT u.id,u.role::text AS role INTO STRICT connector_actor
    FROM public."User" u
    WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL;
  IF NOT EXISTS (
    SELECT 1 FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=registration.id
      AND pa."signatureValid" AND pa."trustValid"
      AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
  ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
    p."nativePrinterId",p."ipAddress",p.host,p.port,p."printerUri",p."commandLanguage",p."assignedUserId"
    INTO STRICT printer_row FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."printerRegistrationId"=registration.id
      AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
    FOR UPDATE;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  IF nullif(p_connector->>'sessionId','') IS NOT NULL THEN
    PERFORM set_config('app.printing_agent_session_id',p_connector->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_connector->>'sessionId'
        AND agent_session."registrationId"=registration.id
        AND agent_session."agentId"=p_connector->>'agentId'
        AND agent_session."deviceFingerprint"=p_connector->>'deviceFingerprint'
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
  IF p_operation='CLAIM' AND nullif(p_connector->>'sessionId','') IS NOT NULL AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_connector->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=registration.id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',registration.id)::text,'CHECK',NULL,'{}'::jsonb);
    PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||registration.id;
    IF execution_state IS NOT NULL AND (execution_state->>'state' IS DISTINCT FROM 'RELEASED'
      OR execution_state->>'activatedAt' IS NULL OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
      OR nullif(p_connector->>'sessionId','') IS NULL
      OR p_connector->>'executionGeneration' IS DISTINCT FROM execution_state->>'generation')
    THEN RETURN jsonb_build_object('available',false); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=printer_row.id AND (pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
        (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
          pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF current_job IS NULL THEN RETURN jsonb_build_object('available',false); END IF;
  expires_at:=nullif(current_job->>'expiresAt','')::timestamp without time zone;
  IF p_operation='CLAIM' AND (expires_at IS NULL OR expires_at<=now_at) THEN
    IF current_job->>'status' IS DISTINCT FROM 'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=current_job||jsonb_build_object(
      'status','EXPIRED','failedAt',now_at,
      'failedReason','The connector did not complete the printer test before expiry'
    );
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
      "updatedAt"=now_at WHERE id=printer_row.id;
    RETURN jsonb_build_object('available',false);
  END IF;

  IF p_operation='CLAIM' THEN
    IF current_job->>'status'<>'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=current_job||jsonb_build_object('status','CLAIMED','claimedAt',now_at);
  ELSE
    IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId'
    THEN RETURN jsonb_build_object('matched',false); END IF;
    IF p_operation='ACK' THEN
      IF current_job->>'status'='ACKED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status'<>'CLAIMED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object('status','ACKED','ackedAt',now_at,'ackMetadata',coalesce(p_job->'metadata','{}'::jsonb));
    ELSIF p_operation='CONFIRM' THEN
      IF current_job->>'status'='CONFIRMED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status' NOT IN ('CLAIMED','ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object(
        'status','CONFIRMED','confirmedAt',now_at,
        'payloadType',p_job->>'payloadType','deviceJobRef',p_job->>'deviceJobRef',
        'confirmationMode',coalesce(p_job->>'confirmationMode','LOCAL_QUEUE'),
        'confirmMetadata',coalesce(p_job->'metadata','{}'::jsonb)
      );
    ELSE
      IF current_job->>'status' IN ('CONFIRMED','FAILED','EXPIRED')
      THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      next_job:=current_job||jsonb_build_object(
        'status','FAILED','failedAt',now_at,
        'failedReason',left(coalesce(p_job->>'reason','Connector reported test-label failure'),500)
      );
    END IF;
  END IF;

  fingerprint:=jsonb_build_object(
    'connectionType',printer_row."connectionType",
    'deliveryMode',coalesce(printer_row."deliveryMode",'DIRECT'),
    'nativePrinterId',printer_row."nativePrinterId",
    'ipAddress',printer_row."ipAddress",'host',printer_row.host,'port',printer_row.port,
    'printerUri',printer_row."printerUri",'commandLanguage',printer_row."commandLanguage"
  );
  UPDATE public."Printer" SET metadata=
    CASE WHEN p_operation='CONFIRM' THEN
      jsonb_set(
        jsonb_set(
          jsonb_set(
            jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
            '{lastTestLabelConfirmedAt}',to_jsonb(now_at),true
          ),
          '{lastTestLabelConnectionType}',to_jsonb('LOCAL_AGENT'::text),true
        ),
        '{lastTestLabelFingerprint}',fingerprint,true
      )||jsonb_build_object('lastTestLabelDeviceJobRef',p_job->>'deviceJobRef')
    ELSE jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true) END,
    "updatedAt"=now_at
    WHERE id=printer_row.id;
  IF p_operation IN ('ACK','CONFIRM','FAIL') THEN
    PERFORM app_rls.printing_write_audit(
      connector_actor.id,connector_actor.role,registration."orgId",registration."licenseeId",
      'PRINTER_TEST_LABEL_'||p_operation,'Printer',printer_row.id,
      jsonb_build_object(
        'testJobId',current_job->>'testJobId',
        'deviceJobRef',nullif(p_job->>'deviceJobRef','')
      )
    );
  END IF;
  RETURN CASE WHEN p_operation='CLAIM'
    THEN next_job||jsonb_build_object('available',true,'executionGeneration',execution_state->>'generation')
    ELSE jsonb_build_object('matched',true,'idempotent',false,'status',next_job->>'status') END;
END
$fn$;
CREATE OR REPLACE FUNCTION app_rls.printing_connector_registration(p_capability text, p_purpose text, p_request_id text, p_operation text, p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  registration record;
  printer_input jsonb;
  printer_id text;
  native_id text;
  printer_name text;
  now_at timestamp without time zone:=transaction_timestamp();
  expires_at timestamp without time zone;
  trust_valid boolean;
BEGIN
  IF p_purpose<>'printing-connector-registration'
     OR p_operation NOT IN ('LOOKUP','HEARTBEAT')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  IF actor.role<>'MANUFACTURER_ADMIN'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-connector-registration-'||lower(p_operation),true),
          set_config('app.printing_user_id',actor."userId",true);

  IF p_operation='LOOKUP' THEN
    SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId",pr."deviceFingerprint",pr."agentId",
      pr."publicKeyPem",pr."trustStatus",pr."revokedAt",pr."approvedAt",pr."lastSeenAt",pr."updatedAt"
      INTO registration
      FROM public."PrinterRegistration" pr
      WHERE pr."userId"=actor."userId" AND pr."revokedAt" IS NULL
        AND (
          nullif(p_payload->>'deviceFingerprint','') IS NULL
          OR pr."deviceFingerprint"=p_payload->>'deviceFingerprint'
        )
      ORDER BY pr."approvedAt" DESC NULLS LAST,pr."lastSeenAt" DESC NULLS LAST,pr."updatedAt" DESC
      LIMIT 1;
    RETURN CASE WHEN registration.id IS NULL THEN NULL ELSE jsonb_build_object(
      'id',registration.id,'agentId',registration."agentId",
      'deviceFingerprint',registration."deviceFingerprint",
      'publicKeyPem',registration."publicKeyPem",'trustStatus',registration."trustStatus",
      'revokedAt',registration."revokedAt"
    ) END;
  END IF;

  trust_valid:=coalesce((p_payload->>'signatureValid')::boolean,false)
    AND coalesce((p_payload->>'connected')::boolean,false);
  expires_at:=nullif(p_payload->>'expiresAt','')::timestamp without time zone;
  IF length(btrim(coalesce(p_payload->>'agentId',''))) NOT BETWEEN 1 AND 180
     OR length(btrim(coalesce(p_payload->>'deviceFingerprint',''))) NOT BETWEEN 8 AND 256
     OR p_payload->>'publicKeyPem' NOT LIKE '%BEGIN%PUBLIC KEY%'
     OR length(p_payload->>'publicKeyPem')>8000
     OR p_payload->>'signedPayloadHash' !~ '^[0-9a-f]{64}$'
     OR length(btrim(coalesce(p_payload->>'heartbeatNonce',''))) NOT BETWEEN 12 AND 180
     OR expires_at<=now_at OR expires_at>now_at+interval '15 minutes'
     OR jsonb_typeof(coalesce(p_payload->'metadata','{}'::jsonb))<>'object'
     OR jsonb_typeof(coalesce(p_payload->'printers','[]'::jsonb))<>'array'
     OR jsonb_array_length(coalesce(p_payload->'printers','[]'::jsonb))>50
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  -- A reconnect or new identity cannot replace a fenced registration.
  PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',pr.id)::text,'CHECK',NULL,'{}'::jsonb)
    FROM public."PrinterRegistration" pr WHERE pr."userId"=actor."userId";

  SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId",pr."deviceFingerprint",pr."agentId",
    pr."publicKeyPem",pr."trustStatus",pr."revokedAt",pr."approvedAt",pr."lastSeenAt",pr."updatedAt"
    INTO registration
    FROM public."PrinterRegistration" pr
    WHERE pr."userId"=actor."userId"
      AND pr."deviceFingerprint"=btrim(p_payload->>'deviceFingerprint')
    FOR UPDATE;
  IF registration.id IS NULL THEN
    registration.id:=gen_random_uuid()::text;
    PERFORM set_config('app.printing_registration_id',registration.id,true);
    INSERT INTO public."PrinterRegistration"(
      id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem",
      "certFingerprint","trustStatus","trustReason","approvedAt","lastSeenAt","createdAt","updatedAt"
    ) VALUES (
      registration.id,actor."userId",actor."organizationId",actor."licenseeId",
      btrim(p_payload->>'deviceFingerprint'),btrim(p_payload->>'agentId'),
      p_payload->>'publicKeyPem',nullif(p_payload->>'certFingerprint',''),
      CASE WHEN trust_valid THEN 'TRUSTED' ELSE 'FAILED' END::public."PrinterTrustStatus",
      CASE WHEN trust_valid THEN NULL ELSE left(coalesce(p_payload->>'rejectionReason','Signature verification failed'),500) END,
      CASE WHEN trust_valid THEN now_at END,now_at,now_at,now_at
    ) RETURNING id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem",
      "trustStatus","revokedAt","approvedAt","lastSeenAt","updatedAt" INTO registration;
  ELSE
    PERFORM set_config('app.printing_registration_id',registration.id,true);
    IF registration."revokedAt" IS NOT NULL
       OR registration."trustStatus"='REVOKED'::public."PrinterTrustStatus"
    THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrinterRegistration" SET
      "orgId"=actor."organizationId","licenseeId"=actor."licenseeId",
      "agentId"=btrim(p_payload->>'agentId'),
      "publicKeyPem"=CASE WHEN trust_valid THEN p_payload->>'publicKeyPem' ELSE "publicKeyPem" END,
      "certFingerprint"=coalesce("certFingerprint",nullif(p_payload->>'certFingerprint','')),
      "trustStatus"=CASE WHEN trust_valid THEN 'TRUSTED' ELSE 'FAILED' END::public."PrinterTrustStatus",
      "trustReason"=CASE WHEN trust_valid THEN NULL ELSE left(coalesce(p_payload->>'rejectionReason','Signature verification failed'),500) END,
      "approvedAt"=CASE WHEN trust_valid THEN coalesce("approvedAt",now_at) ELSE "approvedAt" END,
      "lastSeenAt"=now_at,"updatedAt"=now_at
      WHERE id=registration.id
      RETURNING id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem",
        "trustStatus","revokedAt","approvedAt","lastSeenAt","updatedAt" INTO registration;
  END IF;

  IF trust_valid THEN
    UPDATE public."PrinterRegistration"
      SET "trustStatus"='REVOKED',"trustReason"='Replaced by a newer signed connector registration',
          "revokedAt"=now_at,"updatedAt"=now_at
      WHERE "userId"=actor."userId" AND id<>registration.id AND "revokedAt" IS NULL;
  END IF;

  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "sourceIpHash","userAgentHash","mtlsFingerprint","signatureValid","trustValid",
    "rejectionReason",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,registration.id,p_payload->>'signedPayloadHash',
    btrim(p_payload->>'heartbeatNonce'),now_at,expires_at,
    nullif(p_payload->>'sourceIpHash',''),nullif(p_payload->>'userAgentHash',''),
    nullif(p_payload->>'certFingerprint',''),coalesce((p_payload->>'signatureValid')::boolean,false),
    trust_valid,nullif(left(p_payload->>'rejectionReason',500),''),
    coalesce(p_payload->'metadata','{}'::jsonb),now_at
  ) ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;

  IF trust_valid THEN
    FOR printer_input IN SELECT value FROM jsonb_array_elements(coalesce(p_payload->'printers','[]'::jsonb))
    LOOP
      native_id:=left(btrim(coalesce(printer_input->>'printerId',printer_input->>'id','')),180);
      printer_name:=left(btrim(coalesce(printer_input->>'printerName',printer_input->>'name','')),180);
      IF native_id='' OR printer_name='' THEN CONTINUE; END IF;
      SELECT p.id INTO printer_id FROM public."Printer" p
        WHERE p."printerRegistrationId"=registration.id AND p."nativePrinterId"=native_id
        FOR UPDATE;
      printer_id:=coalesce(printer_id,gen_random_uuid()::text);
      PERFORM set_config('app.printing_printer_id',printer_id,true);
      INSERT INTO public."Printer"(
        id,name,vendor,model,"connectionType","commandLanguage","nativePrinterId","agentId",
        "deviceFingerprint","printerRegistrationId","orgId","licenseeId","assignedUserId",
        "createdByUserId","isActive","isDefault","lastSeenAt","lastValidatedAt",
        "lastValidationStatus","capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt"
      ) VALUES (
        printer_id,printer_name,nullif(left(printer_input->>'vendor',180),''),
        nullif(left(printer_input->>'model',180),''),
        'LOCAL_AGENT'::public."PrinterConnectionType",
        coalesce(nullif(upper(printer_input->>'commandLanguage'),'')::public."PrinterCommandLanguage",
          'AUTO'::public."PrinterCommandLanguage"),
        native_id,registration."agentId",registration."deviceFingerprint",registration.id,
        actor."organizationId",actor."licenseeId",actor."userId",actor."userId",true,
        native_id=coalesce(p_payload->'metadata'->>'selectedPrinterId',p_payload->'metadata'->>'printerId'),
        now_at,now_at,'READY',printer_input->'capabilitySummary',
        p_payload->'metadata'->'calibrationProfile',
        jsonb_build_object('online',coalesce((printer_input->>'online')::boolean,true)),now_at,now_at
      )
      ON CONFLICT ("printerRegistrationId","nativePrinterId") DO UPDATE SET
        name=excluded.name,model=excluded.model,"agentId"=excluded."agentId",
        "deviceFingerprint"=excluded."deviceFingerprint","orgId"=excluded."orgId",
        "licenseeId"=excluded."licenseeId","assignedUserId"=excluded."assignedUserId",
        "isActive"=true,"isDefault"=excluded."isDefault","lastSeenAt"=now_at,
        "lastValidatedAt"=now_at,"lastValidationStatus"='READY',
        "capabilitySummary"=excluded."capabilitySummary",
        "calibrationProfile"=excluded."calibrationProfile",metadata=coalesce("Printer".metadata,'{}'::jsonb)||excluded.metadata,"updatedAt"=now_at;
    END LOOP;
  END IF;
  RETURN jsonb_build_object('registrationId',registration.id,'trusted',trust_valid,
    'trustStatus',registration."trustStatus",'idempotent',false);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_readiness(p_capability text, p_purpose text, p_request_id text, p_operation text, p_subject_id text, p_options jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  job_row record;
  result jsonb;
  page_limit integer;
  target_batch_id text;
  target_job_id text;
  target_registration_id text;
  released_user_id text;
  approved_user_id text;
BEGIN
  IF p_purpose<>'printing-readiness'
     OR p_operation NOT IN ('BATCH','JOB','JOB_LIST','ATTENTION_QUEUE','RELEASE','REISSUE','REISSUE_REQUEST','REISSUE_LIST','PRINTABLE_ITEMS','PRINTER','PRINTER_LIST','PRINTER_STATUS','VALIDATION_EVIDENCE')
     OR (p_operation<>'REISSUE_LIST' AND (p_subject_id IS NULL OR p_subject_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'))
     OR jsonb_typeof(coalesce(p_options,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,NULL
  );
  target_job_id:=CASE WHEN p_operation IN ('JOB','REISSUE') THEN p_subject_id END;
  IF target_job_id IS NOT NULL THEN
    PERFORM set_config('app.printing_job_id',target_job_id,true);
    SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j WHERE j.id=target_job_id;
  ELSIF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    SELECT r."batchId" INTO STRICT target_batch_id FROM public."PrintReissueRequest" r WHERE r.id=p_subject_id;
  ELSIF p_operation IN ('PRINTER','PRINTER_LIST','PRINTER_STATUS') THEN
    target_batch_id:=p_options->>'batchId';
  ELSIF p_operation NOT IN ('JOB_LIST','ATTENTION_QUEUE','REISSUE_LIST') THEN
    target_batch_id:=p_subject_id;
  END IF;
  IF target_batch_id IS NOT NULL THEN
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
      p_capability,p_purpose,p_request_id,target_batch_id
    );
  END IF;

  IF p_operation IN ('BATCH','RELEASE','PRINTABLE_ITEMS') THEN
    SELECT b.id,b.name,b."licenseeId",b."manufacturerId",b."lifecycleState",
      b."sampleScanPolicy",b."totalCodes",b."printedAt",b."releasedAt"
      INTO STRICT batch_row FROM public."Batch" b WHERE b.id=target_batch_id;
    RETURN jsonb_build_object(
      'batch',jsonb_build_object(
        'id',batch_row.id,'name',batch_row.name,'licenseeId',batch_row."licenseeId",
        'manufacturerId',batch_row."manufacturerId",'lifecycleState',batch_row."lifecycleState",
        'sampleScanPolicy',batch_row."sampleScanPolicy",'totalCodes',batch_row."totalCodes",
        'printedAt',batch_row."printedAt",'releasedAt',batch_row."releasedAt"
      ),
      'printableItems',coalesce((
        SELECT jsonb_agg(jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'status',q.status,'replayEpoch',q."replayEpoch"
        ) ORDER BY q."displayCode",q.id)
        FROM (
          SELECT q.id,q.code,q."displayCode",q."licenseeId",q."batchId",
            q.status,q."replayEpoch",q."printJobId"
          FROM public."QRCode" q
           WHERE q."batchId"=batch_row.id
             AND q.status='ALLOCATED'::public."QRStatus" AND q."printJobId" IS NULL
             AND (nullif(p_options->>'rangeStart','') IS NULL OR q."displayCode">=p_options->>'rangeStart')
             AND (nullif(p_options->>'rangeEnd','') IS NULL OR q."displayCode"<=p_options->>'rangeEnd')
             AND NOT EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."qrCodeId"=q.id)
           ORDER BY q."displayCode",q.id
           LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,500),1),200000)
        ) q
      ),'[]'::jsonb),
      'qrCount',(SELECT count(*) FROM public."QRCode" q WHERE q."batchId"=batch_row.id),
      'confirmedItemCount',(SELECT count(*) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."batchId"=batch_row.id AND pi."printConfirmedAt" IS NOT NULL),
      'sampleCount',(SELECT count(DISTINCT pa."qrCodeId") FROM public."PrintAuditEvent" pa
        WHERE pa."batchId"=batch_row.id AND pa."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')),
      'sampleRequired',CASE coalesce(batch_row."sampleScanPolicy"->>'type',batch_row."sampleScanPolicy"->>'mode','ONE_PER_PRINT_JOB')
        WHEN 'ONE_PER_PRINT_JOB' THEN 1
        WHEN 'ONE_PER_ROLL' THEN 1
        WHEN 'ONE_PER_N_LABELS' THEN GREATEST(1,ceil(batch_row."totalCodes"::numeric/GREATEST(coalesce((batch_row."sampleScanPolicy"->>'n')::integer,batch_row."totalCodes"),1))::integer)
        WHEN 'PERCENTAGE' THEN GREATEST(
          GREATEST(coalesce((batch_row."sampleScanPolicy"->>'min')::integer,1),1),
          ceil(batch_row."totalCodes"*GREATEST(coalesce((batch_row."sampleScanPolicy"->>'percentage')::numeric,1),0.01)/100)::integer
        )
        ELSE 1 END,
      'latestJob',(SELECT to_jsonb(j) FROM (
        SELECT job.id,job."jobNumber",job."batchId",job."manufacturerId",job."printerId",
          job.status,job."printMode",job."pipelineState",job."payloadType",job."payloadHash",
          job.quantity,job."itemCount",job."rangeStart",job."rangeEnd",job."sentAt",
          job."completedAt",job."failureReason",job."reprintOfJobId",job."approvedByUserId",
          job."reprintReason",job."confirmedAt",job."createdAt",job."updatedAt"
        FROM public."PrintJob" job WHERE job."batchId"=batch_row.id
        ORDER BY job."createdAt" DESC LIMIT 1
      ) j)
    );
  END IF;

  IF p_operation='VALIDATION_EVIDENCE' THEN
    SELECT j.id,j."approvedByUserId",j.status,j."pipelineState",j."itemCount",j.quantity,
      j."payloadHash",j."sentAt",j."confirmedAt",j."printerId" INTO STRICT job_row
      FROM public."PrintJob" j
      WHERE j."batchId"=target_batch_id
        AND (nullif(p_options->>'printJobId','') IS NULL OR j.id=p_options->>'printJobId')
      ORDER BY j."createdAt" DESC,j.id DESC
      LIMIT 1;
    PERFORM set_config('app.printing_job_id',job_row.id,true);
    SELECT b."releasedByUserId" INTO released_user_id
      FROM public."Batch" b WHERE b.id=target_batch_id;
    approved_user_id:=job_row."approvedByUserId";
    PERFORM set_config('app.printing_released_user_id',coalesce(released_user_id,''),true),
            set_config('app.printing_approved_user_id',coalesce(approved_user_id,''),true);
    RETURN (
      WITH selected_sample AS (
        SELECT q.id,q.code,q.status,q."printedAt",q."createdAt",q."batchId",q."printJobId"
        FROM public."QRCode" q
        WHERE q."batchId"=target_batch_id AND q."printJobId"=job_row.id
          AND (
            NOT EXISTS (
              SELECT 1 FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            )
            OR q.id=(
              SELECT pae."qrCodeId" FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
              ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
            )
          )
        ORDER BY q."printedAt" NULLS LAST,q."createdAt",q.id LIMIT 1
      )
      SELECT jsonb_build_object(
        'generatedAt',transaction_timestamp(),
        'batch',jsonb_build_object(
          'id',b.id,'displayCode',coalesce(b.name,b."startCode"),
          'lifecycleState',b."lifecycleState",
          'brand',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix)
        ),
        'printJob',jsonb_build_object('id',job_row.id,'status',job_row.status,'pipelineState',job_row."pipelineState"),
        'printer',jsonb_build_object(
          'id',p.id,'name',p.name,'profileName',p.model,
          'model',p.model,'transport',
            CASE p."connectionType"
              WHEN 'NETWORK_IPP'::public."PrinterConnectionType" THEN 'ipp'
              WHEN 'LOCAL_AGENT'::public."PrinterConnectionType" THEN 'local-agent'
              ELSE 'tcp-raw' END,
          'host',coalesce(p.host,p."ipAddress"),'port',p.port
        ),
        'labelCount',coalesce(job_row."itemCount",job_row.quantity,b."totalCodes"),
        'payloadHash',job_row."payloadHash",'sentAt',job_row."sentAt",
        'physicalPrintConfirmedAt',job_row."confirmedAt",
        'sampleScanVerifiedAt',(
          SELECT pae."createdAt" FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
            AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
          ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
        ),
        'releasedAt',b."releasedAt",
        'releasedBy',CASE WHEN released_by.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',released_by.id,'displayName',coalesce(released_by.name,released_by.email),'role',released_by.role) END,
        'checker',CASE WHEN checker.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',checker.id,'displayName',coalesce(checker.name,checker.email),'role',checker.role) END,
        'sampleQr',jsonb_build_object(
          'id',sample.id,
          'publicCode',CASE WHEN coalesce((p_options->>'includePublicCode')::boolean,false) THEN sample.code END,
          'maskedPublicCode',CASE WHEN sample.code IS NULL THEN NULL
            WHEN length(sample.code)<=12 THEN left(sample.code,3)||'...'||right(sample.code,2)
            ELSE left(sample.code,6)||'...'||right(sample.code,6) END,
          'verifyUrl',NULL
        ),
        'verify',jsonb_build_object(
          'result',CASE
            WHEN sample.id IS NULL THEN 'not_found'
            WHEN sample.status='BLOCKED'::public."QRStatus" THEN 'blocked'
            WHEN b."lifecycleState"='RELEASED'::public."BatchLifecycleState" THEN 'authentic_released'
            WHEN sample.status IN ('PRINTED'::public."QRStatus",'ACTIVATED'::public."QRStatus") THEN 'authentic_not_released'
            ELSE 'not_ready' END,
          'routeUsesExactPublicCode',coalesce(sample.code LIKE 'c\_%' ESCAPE '\',false)
        ),
        'auditEventIds',coalesce((
          SELECT jsonb_agg(pae.id ORDER BY pae."createdAt",pae.id)
          FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id
            AND (pae."printJobId"=job_row.id OR pae."eventType" LIKE 'batch_release%')
        ),'[]'::jsonb),
        'auditEvents',jsonb_build_object(
          'sampleScanVerifiedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'batchReleasedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('BATCH_RELEASED','batch_released')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'approvalGrantedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('RELEASE_APPROVED','batch_release_approval_granted')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1)
        ),
        'legacyRisk',jsonb_build_object(
          'status',CASE
            WHEN legacy.total=0 THEN 'no_legacy_public_codes_in_batch'
            WHEN legacy.unsafe>0 THEN 'legacy_codes_locked'
            ELSE 'legacy_codes_review_required' END,
          'totalLegacyCodes',legacy.total,'unsafeLegacyCodes',legacy.unsafe
        )
      )
      FROM public."Batch" b
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      LEFT JOIN public."Printer" p ON p.id=job_row."printerId"
      LEFT JOIN public."User" released_by ON released_by.id=b."releasedByUserId"
      LEFT JOIN public."User" approved_by ON approved_by.id=job_row."approvedByUserId"
      LEFT JOIN public."User" checker ON checker.id=coalesce(approved_by.id,released_by.id)
      LEFT JOIN selected_sample sample ON true
      CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\') AS total,
          count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\' AND (
            q."printedAt" IS NOT NULL OR q."scannedAt" IS NOT NULL OR q."scanCount">0
            OR q.status IN ('PRINTED'::public."QRStatus",'SCANNED'::public."QRStatus",
              'REDEEMED'::public."QRStatus",'BLOCKED'::public."QRStatus")
          )) AS unsafe
        FROM public."QRCode" q WHERE q."batchId"=b.id
      ) legacy
      WHERE b.id=target_batch_id
    );
  END IF;

  IF p_operation='PRINTER_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(p) ORDER BY p."isDefault" DESC,p.name,p.id)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          printer.metadata,printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        WHERE (coalesce((p_options->>'includeInactive')::boolean,false) OR printer."isActive")
        AND (
          actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          OR (actor.role='LICENSEE_ADMIN'
            AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
          OR (actor.role='MANUFACTURER_ADMIN' AND (
            printer."assignedUserId"=actor."userId"
            OR EXISTS (
              SELECT 1 FROM public."PrinterRegistration" pr
              WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
                AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
            )
            OR EXISTS (
              SELECT 1 FROM public."ManufacturerLicenseeLink" ml
              WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer."licenseeId"
            )
          ))
        )
      ) p
    ),'[]'::jsonb);
  END IF;

  IF p_operation='PRINTER' THEN
    RETURN (
      SELECT to_jsonb(p)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          printer.metadata,printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        WHERE printer.id=p_subject_id AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN'
          AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
        OR printer."assignedUserId"=actor."userId"
        OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        )
      )
      ) p
    );
  END IF;

  IF p_operation='PRINTER_STATUS' THEN
    IF p_subject_id IS DISTINCT FROM actor."userId" THEN
      RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    SELECT pr.id INTO target_registration_id
      FROM public."PrinterRegistration" pr
      WHERE pr."userId"=actor."userId" AND pr."revokedAt" IS NULL
        AND pr."trustStatus"<>'REVOKED'::public."PrinterTrustStatus"
      ORDER BY pr."approvedAt" DESC NULLS LAST,pr."lastSeenAt" DESC NULLS LAST,pr."updatedAt" DESC
      LIMIT 1;
    PERFORM set_config('app.printing_registration_id',coalesce(target_registration_id,''),true);
    RETURN (
      WITH registration AS (
        SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId",
          pr."agentId",pr."deviceFingerprint",pr."trustStatus",pr."trustReason",
          pr."approvedAt",pr."lastSeenAt",pr."updatedAt"
        FROM public."PrinterRegistration" pr
        WHERE pr.id=target_registration_id
      ), attestation AS (
        SELECT pa.id,pa."printerRegistrationId",pa.metadata,pa."expiresAt",pa."trustValid",
          pa."signatureValid",pa."attestedAt",pa."rejectionReason",pa."createdAt",
          coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp(),false) AS session_connected,
          ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior WHERE prior."registrationId"=pa."printerRegistrationId"
          )) OR coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp()
            AND active_session."lastSignedHeartbeatAt">transaction_timestamp()-interval '35 seconds',false)) AS session_authorized
        FROM public."PrinterAttestation" pa
        JOIN registration pr ON pr.id=pa."printerRegistrationId"
        LEFT JOIN LATERAL (
            SELECT s."connectionState",s."revokedAt",s."expiresAt",s."lastSignedHeartbeatAt"
            FROM public."PrinterAgentSession" s
            WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
              AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
              AND s.metadata->>'printerId'=pa.metadata->>'printerId'
              AND s.metadata->>'manufacturerId'=pr."userId"
              AND s.metadata->>'orgId' IS NOT DISTINCT FROM pr."orgId"
              AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM pr."licenseeId"
        ) active_session ON true
        WHERE NOT (pa.metadata ? 'operation')
          AND (pa.metadata->>'source'='PERSISTENT_SESSION' OR NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior
            WHERE prior."registrationId"=pa."printerRegistrationId"
          ))
        ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
      )
      SELECT CASE WHEN pr.id IS NULL THEN jsonb_build_object(
        'connected',false,'trusted',false,'compatibilityMode',false,
        'eligibleForPrinting',false,'requiredForPrinting',true,
        'connectionClass','BLOCKED','stale',true,
        'securePrinterSession',false,'freshHelperHeartbeat',false,
        'helperConnection',false,'eligiblePrinter',false,
        'missingFields',jsonb_build_array('printerRegistration','freshHelperHeartbeat',
          'helperConnection','eligiblePrinter','securePrinterSession','selectedPrinter'),
        'registrationId',NULL,'lastHeartbeatAt',NULL,'ageSeconds',NULL,
        'error','No printer registration'
      ) ELSE (
        coalesce(pa.metadata,'{}'::jsonb)
        ||jsonb_build_object(
          'connected',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized END,
          'printerAvailable',coalesce((pa.metadata->>'connected')::boolean,false) AND pa."expiresAt">transaction_timestamp(),
          'trusted',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'compatibilityMode',false,
          'requiredForPrinting',true,
          'diagnosticRecoveryRequired',coalesce(diagnostic.pending,false),
          'diagnosticRecoveryId',diagnostic.id,
          'diagnosticRecoveryRequested',coalesce(diagnostic.requested,false),
          'eligibleForPrinting',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
            AND NOT coalesce(diagnostic.pending,false)
            AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'',
          'connectionClass',CASE WHEN pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            THEN 'TRUSTED' ELSE 'BLOCKED' END,
          'stale',pa."expiresAt"<=transaction_timestamp() OR NOT pa.session_authorized,
          'securePrinterSession',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'freshHelperHeartbeat',pa."expiresAt">transaction_timestamp() AND pa.session_authorized,
          'helperConnection',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized END,
          'eligiblePrinter',coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'',
          'missingFields','[]'::jsonb,
          'registrationId',pr.id,'agentId',pr."agentId",
          'deviceFingerprint',pr."deviceFingerprint",'trustStatus',pr."trustStatus",
          'persistentSessionRequired',true,
          'persistentSessionCapable',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION',false),
          'persistentSessionDisconnected',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected,false),
          'trustReason',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale' ELSE pr."trustReason" END,'lastHeartbeatAt',pa."attestedAt",
          'ageSeconds',greatest(0,extract(epoch FROM transaction_timestamp()-pa."attestedAt")::integer),
          'signedAttestation',jsonb_build_object(
            'required',true,'present',true,'signatureValid',pa."signatureValid",
            'fresh',pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized,
            'issuedAt',pa.metadata->>'heartbeatIssuedAt','rejectReason',pa."rejectionReason"
          ),
          'error',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale'
            WHEN pa."trustValid" AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized
            THEN NULL ELSE coalesce(pa."rejectionReason",pr."trustReason",'Printer attestation stale') END
        )
      ) END
      FROM (SELECT 1) seed
      LEFT JOIN registration pr ON true
      LEFT JOIN attestation pa ON true
      LEFT JOIN LATERAL (
          SELECT true AS pending,p.metadata->'pendingLocalAgentTestLabel'->>'testJobId' AS id,
            (p.metadata->'pendingLocalAgentTestLabel' ? 'recoveryRequestId') AS requested FROM public."Printer" p
          WHERE p.id=pa.metadata->>'printerId'
            AND p."printerRegistrationId"=pr.id AND p."assignedUserId"=pr."userId"
            AND p."licenseeId" IS NOT DISTINCT FROM pr."licenseeId"
            AND p."orgId" IS NOT DISTINCT FROM pr."orgId"
            AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
            AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')
            AND (p.metadata->'pendingLocalAgentTestLabel' ? 'claimedAt'
              OR p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
      ) diagnostic ON true
    );
  END IF;

  IF p_operation IN ('JOB','REISSUE') THEN
    SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",j.status,
      j."printMode",j."pipelineState",j."payloadType",j."payloadHash",j.quantity,j."itemCount",
      j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
      j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
      j."createdAt",j."updatedAt" INTO STRICT job_row
      FROM public."PrintJob" j WHERE j.id=target_job_id;
    RETURN jsonb_build_object(
      'job',to_jsonb(job_row),
      'session',(SELECT to_jsonb(ps) FROM (
        SELECT session.id,session."printJobId",session."batchId",session."manufacturerId",
          session."printerRegistrationId",session."printerId",session.status,session."totalItems",
          session."issuedItems",session."confirmedItems",session."frozenItems",session."failedReason",
          session."startedAt",session."completedAt",session."createdAt",session."updatedAt"
        FROM public."PrintSession" session WHERE session."printJobId"=job_row.id
      ) ps),
      'items',coalesce((SELECT jsonb_agg(
        jsonb_build_object(
          'id',pi.id,'printSessionId',pi."printSessionId",'qrCodeId',pi."qrCodeId",'code',pi.code,
          'state',pi.state,'pipelineState',pi."pipelineState",'issueSequence',pi."issueSequence",
          'attemptCount',pi."attemptCount",'deviceJobRef',pi."deviceJobRef",
          'dispatchMetadata',pi."dispatchMetadata",'confirmationEvidence',pi."confirmationEvidence",
          'issuedAt',pi."issuedAt",'dispatchedAt',pi."dispatchedAt",'agentAckedAt',pi."agentAckedAt",
          'confirmationDeadlineAt',pi."confirmationDeadlineAt",'printConfirmedAt',pi."printConfirmedAt",
          'closedAt',pi."closedAt",'frozenAt',pi."frozenAt",'failedAt',pi."failedAt",
          'failureReason',pi."failureReason",'deadLetterReason',pi."deadLetterReason",
          'createdAt',pi."createdAt",'updatedAt',pi."updatedAt",
          'qrCode',jsonb_build_object('id',q.id,'code',q.code,'displayCode',q."displayCode",'status',q.status)
        ) ORDER BY pi."issueSequence" NULLS LAST,pi.id
      ) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        JOIN public."QRCode" q ON q.id=pi."qrCodeId"
        WHERE ps."printJobId"=job_row.id),'[]'::jsonb)
    );
  END IF;

  IF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    RETURN (
      SELECT to_jsonb(r)||jsonb_build_object(
        'originalPrintJob',jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'printMode',j."printMode",'pipelineState',j."pipelineState",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        )
      )
      FROM (
        SELECT request.id,request."originalPrintJobId",request."replacementPrintJobId",
          request."requestedByUserId",request."approvedByUserId",request."licenseeId",
          request."manufacturerId",request."batchId",request."requestedByRole",
          request."targetApproverRole",request.quantity,request."affectedRangeStart",
          request."affectedRangeEnd",request."decisionNote",request."approvalReferenceId",
          request.status,request.reason,request."rejectionReason",request."approvedAt",
          request."rejectedAt",request."executedAt",request."createdAt",request."updatedAt"
        FROM public."PrintReissueRequest" request WHERE request.id=p_subject_id
      ) r
      JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
      JOIN public."Batch" b ON b.id=j."batchId"
      JOIN public."Printer" p ON p.id=j."printerId"
    );
  END IF;

  IF p_operation='REISSUE_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
      FROM (
        SELECT r.id,r."originalPrintJobId",r."replacementPrintJobId",r."requestedByUserId",
          r."approvedByUserId",r."licenseeId",r."manufacturerId",r."batchId",r."requestedByRole",
          r."targetApproverRole",r.quantity,r."affectedRangeStart",r."affectedRangeEnd",
          r."decisionNote",r."approvalReferenceId",r.status,r.reason,r."rejectionReason",
          r."approvedAt",r."rejectedAt",r."executedAt",r."createdAt",r."updatedAt",
          jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        ) AS "originalPrintJob"
        FROM public."PrintReissueRequest" r
        JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
        JOIN public."Batch" b ON b.id=j."batchId" AND b.id=r."batchId" AND b."licenseeId"=r."licenseeId"
        JOIN public."Licensee" l ON l.id=b."licenseeId" AND l."isActive" AND l."suspendedAt" IS NULL
        JOIN public."Organization" o ON o.id=l."orgId" AND o."isActive"
        JOIN public."Printer" p ON p.id=j."printerId"
        WHERE (nullif(p_options->>'status','') IS NULL OR r.status::text=p_options->>'status')
          AND (
            actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            OR (actor.role='LICENSEE_ADMIN' AND r."licenseeId"=actor."licenseeId" AND l."orgId"=actor."organizationId")
            OR (actor.role='MANUFACTURER_ADMIN' AND r."requestedByUserId"=actor."userId"
              AND b."manufacturerId"=actor."userId" AND EXISTS (
                SELECT 1 FROM public."ManufacturerLicenseeLink" ml
                WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
              ))
          )
        ORDER BY r."createdAt" DESC,r.id DESC
        LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,50),1),200)
      ) x
    ),'[]'::jsonb);
  END IF;

  IF p_operation='ATTENTION_QUEUE' THEN
    RETURN (
      WITH scoped AS (
        SELECT j.id,j."jobNumber",j.status,j."pipelineState",j."updatedAt"
        FROM public."PrintJob" j
        JOIN public."Batch" b ON b.id=j."batchId"
        WHERE (
          j.status IN ('PENDING'::public."PrintJobStatus",'SENT'::public."PrintJobStatus")
          OR j."pipelineState" IN (
            'QUEUED'::public."PrintPipelineState",'PREFLIGHT_OK'::public."PrintPipelineState",
            'SENT_TO_PRINTER'::public."PrintPipelineState",'PRINTER_ACKNOWLEDGED'::public."PrintPipelineState",
            'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState"
          )
        )
        AND (
          (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            AND (nullif(p_options->>'licenseeId','') IS NULL OR b."licenseeId"=p_options->>'licenseeId'))
          OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
          OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
            SELECT 1 FROM public."ManufacturerLicenseeLink" ml
            WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
          ))
        )
      )
      SELECT jsonb_build_object(
        'count',(SELECT count(*) FROM scoped),
        'latest',(SELECT to_jsonb(x) FROM scoped x ORDER BY x."updatedAt" DESC,x.id DESC LIMIT 1)
      )
    );
  END IF;

  page_limit:=LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,100),1),500);
  RETURN coalesce((
    SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
    FROM (
      SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",
        j.status,j."printMode",j."pipelineState",j.quantity,j."itemCount",
        j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
        j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
        j."createdAt",j."updatedAt"
      FROM public."PrintJob" j
      JOIN public."Batch" b ON b.id=j."batchId"
      WHERE (nullif(p_options->>'batchId','') IS NULL OR j."batchId"=p_options->>'batchId')
        AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
        OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
        ))
      )
      ORDER BY j."createdAt" DESC,j.id DESC LIMIT page_limit
    ) x
  ),'[]'::jsonb);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_maintenance_gate(p_scope text, p_operation text, p_actor text, p_details jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE checkpoint_key text; current_value jsonb;
BEGIN
  IF session_user NOT IN ('mscqr_rls_cert_app','mscqr_rls_cert_worker')
     OR p_operation NOT IN ('CHECK','REQUEST','STATUS','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') OR length(coalesce(p_scope,'')) NOT BETWEEN 1 AND 2048
     OR (p_operation IN ('REQUEST','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') AND nullif(p_actor,'') IS NULL)
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
  checkpoint_key:='connector-maintenance:'||encode(sha256(convert_to(p_scope,'UTF8')),'hex');
  PERFORM set_config('app.printing_maintenance_key',checkpoint_key,true);
  PERFORM pg_advisory_xact_lock(hashtextextended(checkpoint_key,0));
  INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt")
    VALUES(checkpoint_key,jsonb_build_object('state','ACTIVE','scope',p_scope),clock_timestamp(),clock_timestamp())
    ON CONFLICT(key) DO NOTHING;
  SELECT value INTO STRICT current_value FROM public."SystemCheckpoint" WHERE key=checkpoint_key FOR UPDATE;
  IF current_value->>'scope' IS DISTINCT FROM p_scope OR
     coalesce(current_value->>'state','') NOT IN ('ACTIVE','DISPATCH_FENCED')
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_STATE_INVALID' USING ERRCODE='55000'; END IF;
  IF p_operation IN ('HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') THEN
    IF p_operation='HOLD_RELEASE' AND current_value->>'state'='ACTIVE'
       AND current_value->'history'->(-1)->'hold'->'binding'=p_details->'binding'
    THEN RETURN jsonb_build_object('idempotent',true,'released',true,'dispatchFenced',false); END IF;
    IF p_operation='HOLD_REQUEST' AND current_value->>'state'='ACTIVE' THEN
      IF EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(current_value->'history','[]'::jsonb)) record
        WHERE record->'hold'->'binding'->>'attemptId'=p_details->'binding'->>'attemptId')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
        'requestId',p_details->>'requestId','requestedAt',clock_timestamp(),
        'hold',jsonb_build_object('binding',p_details->'binding'));
    ELSE
      IF current_value->>'state' IS DISTINCT FROM 'DISPATCH_FENCED' OR current_value ? 'upgrade'
         OR current_value->'hold'->'binding' IS DISTINCT FROM p_details->'binding'
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='HOLD_REQUEST' THEN
        RETURN jsonb_build_object('idempotent',true,'dispatchFenced',true);
      ELSIF p_operation='HOLD_READY' THEN
        IF current_value->'hold'->>'workDigest'=p_details->>'workDigest' AND
           current_value->'hold'->>'journalSha256'=p_details->>'journalSha256'
        THEN RETURN jsonb_build_object('idempotent',true,'ready',true,'dispatchFenced',true); END IF;
        IF current_value->'hold' ? 'workDigest'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=jsonb_set(current_value,'{hold}',current_value->'hold'||jsonb_build_object(
          'workDigest',p_details->>'workDigest','journalSha256',p_details->>'journalSha256'));
      ELSE
        IF current_value->'hold'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest'
           OR current_value->'hold'->>'journalSha256' IS DISTINCT FROM p_details->>'journalSha256'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=(current_value-'hold'-'requestId'-'requestedBy'-'requestedAt')||jsonb_build_object(
          'state','ACTIVE','history',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array(
            jsonb_build_object('hold',current_value->'hold','releasedBy',p_actor,'releasedAt',clock_timestamp())));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('idempotent',false,'released',p_operation='HOLD_RELEASE',
      'ready',p_operation='HOLD_READY','dispatchFenced',current_value->>'state'='DISPATCH_FENCED');
  END IF;
  IF current_value ? 'hold' AND p_operation IN ('REQUEST','AUTHORIZE','CONSUME','VERIFY','RELEASE')
  THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='REQUEST' AND current_value->>'state'='ACTIVE' THEN
    current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
      'requestId',p_details->>'requestId','requestedAt',clock_timestamp());
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('CHECK','LEASE') AND current_value->>'state'<>'ACTIVE'
  THEN RAISE EXCEPTION 'CONNECTOR_MAINTENANCE_FENCED' USING ERRCODE='55000'; END IF;
  -- The checkpoint row serializes diagnostic leases with automatic claims and
  -- dispatch reservations on this physical printer. An expired client request
  -- is still ambiguous; only a confirmed diagnostic releases its evidence.
  IF p_operation IN ('CHECK','LEASE') AND nullif(p_details->>'printerId','') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM jsonb_each(coalesce(current_value->'diagnostics','{}'::jsonb)) lease
      WHERE (lease.value->>'printerId'=p_details->>'printerId' OR lease.value->>'printerId' IS NULL)
        AND lease.value->>'state' IS DISTINCT FROM 'CONFIRMED'
        AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'
        AND NOT coalesce(lease.key=p_details->>'diagnosticRequestId' AND
          lease.value->>'printerId'=p_details->>'printerId' AND lease.value->>'state'='ACCEPTED',false))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    -- Local diagnostics have a separate durable record on Printer. A connector
    -- ACK is transport evidence, not physical confirmation, and must not let
    -- the next automatic chunk use the same printer before reconciliation.
    IF p_operation='CHECK' AND EXISTS (
      SELECT 1 FROM public."Printer" p
      WHERE p.id=p_details->>'printerId'
        AND p.metadata->'pendingLocalAgentTestLabel' IS NOT NULL
        AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')
        AND (p.metadata->'pendingLocalAgentTestLabel' ? 'claimedAt' OR
          p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF p_operation IN ('LEASE','COMPLETE','ABORT') THEN
    IF coalesce(p_details->>'requestId','') !~* '^[0-9a-f-]{36}$'
    THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='LEASE' THEN
      -- A reservation permanently blocks replay of that request, not a fresh,
      -- separately authorized diagnostic intent. All unresolved reservations
      -- remain in the maintenance inventory and require signed reconciliation.
      IF coalesce(current_value->'diagnostics','{}'::jsonb) ? (p_details->>'requestId')
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      IF nullif(p_details->>'printerId','') IS NULL OR EXISTS (
        SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=p_details->>'printerId' AND (
          pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
          (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
            pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      current_value:=jsonb_set(current_value,'{diagnostics}',coalesce(current_value->'diagnostics','{}'::jsonb)||
        jsonb_build_object(p_details->>'requestId',jsonb_build_object('state','ACCEPTED','actor',p_actor,
          'printerId',p_details->>'printerId','acceptedAt',clock_timestamp())),true);
    ELSE
      IF current_value->'diagnostics'->(p_details->>'requestId')->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'printerId' IS DISTINCT FROM p_details->>'printerId' OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'state' IS DISTINCT FROM 'ACCEPTED' OR
         (p_operation='COMPLETE' AND (p_details->>'outcome' IS DISTINCT FROM 'confirmed' OR nullif(p_details->>'deviceJobRef','') IS NULL)) OR
         (p_operation='ABORT' AND (p_details->>'outcome' IS DISTINCT FROM 'pre_dispatch_rejected' OR
           length(btrim(coalesce(p_details->>'reason',''))) NOT BETWEEN 1 AND 500))
      THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_set(current_value,ARRAY['diagnostics',p_details->>'requestId'],
        current_value->'diagnostics'->(p_details->>'requestId')||CASE WHEN p_operation='COMPLETE' THEN jsonb_build_object(
          'state','CONFIRMED','deviceJobRef',p_details->>'deviceJobRef','confirmedAt',clock_timestamp()) ELSE jsonb_build_object(
          'state','REJECTED_PRE_DISPATCH','reason',p_details->>'reason','rejectedAt',clock_timestamp()) END,false);
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('AUTHORIZE','CONSUME','VERIFY','RELEASE') THEN
    IF current_value->>'state'<>'DISPATCH_FENCED' OR
       p_details->'binding'->>'fenceRequestId' IS DISTINCT FROM current_value->>'requestId'
    THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='AUTHORIZE' THEN
      -- A lost HTTP response may retry the same signed evidence and token.
      -- A consumed token or different evidence must never be reissued.
      IF current_value->'upgrade'->>'state'='AUTHORIZED' AND
         current_value->'upgrade'->>'actor'=p_actor AND
         current_value->'upgrade'->>'tokenHash'=p_details->>'tokenHash' AND
         current_value->'upgrade'->'binding'=p_details->'binding' AND
         current_value->'upgrade'->'evidence'=p_details->'evidence' AND
         (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp()
      THEN RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true); END IF;
      IF coalesce(p_details->>'tokenHash','') !~ '^[a-f0-9]{64}$' OR
         (current_value ? 'upgrade' AND (
           current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
           (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp() OR
           coalesce((p_details->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<=(current_value->'upgrade'->>'expiresAt')::timestamptz))
      THEN RAISE EXCEPTION 'MAINTENANCE_ATTEMPT_ALREADY_EXISTS' USING ERRCODE='55000'; END IF;
      IF current_value ? 'upgrade' THEN
        current_value:=jsonb_set(current_value,'{history}',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array((current_value->'upgrade')-'tokenHash'));
      END IF;
      current_value:=current_value||jsonb_build_object('upgrade',p_details||jsonb_build_object(
        'state','AUTHORIZED','actor',p_actor,'authorizedAt',clock_timestamp()));
    ELSIF p_operation='RELEASE' THEN
      IF current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         coalesce(p_details->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$' OR
         coalesce((p_details->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         p_details->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         p_details->'evidence'->'runtime'->>'version' IS DISTINCT FROM p_details->'binding'->>'targetVersion' OR
         p_details->'evidence'->'runtime'->>'sha256' IS DISTINCT FROM p_details->'binding'->>'targetSha256' OR
         p_details->'evidence'->'runtime'->>'agentId' IS DISTINCT FROM p_details->'binding'->>'agentId' OR
         p_details->'evidence'->'runtime'->>'deviceFingerprint' IS DISTINCT FROM p_details->'binding'->>'deviceFingerprint' OR
         p_details->'evidence'->'runtime'->>'processCount' IS DISTINCT FROM '1' OR
         coalesce(p_details->'evidence'->'runtime'->>'verificationSha256','') !~ '^[a-f0-9]{64}$'
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_build_object('state','ACTIVE','scope',p_scope,'history',coalesce(current_value->'history','[]'::jsonb)||
        jsonb_build_array(jsonb_build_object('maintenance',current_value-'history','releaseEvidence',p_details->'evidence','releasedBy',p_actor,'releasedAt',clock_timestamp())));
    ELSE
      IF current_value->'upgrade'->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'upgrade'->>'tokenHash' IS DISTINCT FROM p_details->>'tokenHash' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         current_value->'upgrade'->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         coalesce((current_value->'upgrade'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         (p_operation='CONSUME' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'AUTHORIZED' AND
           current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED') OR
         (p_operation='VERIFY' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED')
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='CONSUME' THEN
        IF current_value->'upgrade'->>'state'='CONSUMED' THEN
          RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true,'idempotent',true);
        END IF;
        current_value:=jsonb_set(current_value,'{upgrade,state}',to_jsonb('CONSUMED'::text));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',current_value->>'state'<>'ACTIVE');
  END IF;
  RETURN (current_value-'upgrade'-'hold')||jsonb_build_object('upgradeAllowed',false,
    'upgradeInProgress',current_value ? 'hold' OR coalesce(current_value->'upgrade'->>'state' IN ('AUTHORIZED','CONSUMED'),false),
    'reconciliationRequired',current_value->>'state'<>'ACTIVE');
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_printer_administration(p_capability text, p_purpose text, p_request_id text, p_operation text, p_printer_id text, p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  printer_row record;
  scope_licensee text;
  scope_org text;
  now_at timestamp without time zone:=transaction_timestamp();
  new_id text:=coalesce(nullif(p_printer_id,''),gen_random_uuid()::text);
  audit_action text;
  maintenance_scope text;
  maintenance_printers text[];
  maintenance_inventory jsonb;
  maintenance_snapshot jsonb;
  maintenance_binding jsonb;
  maintenance_registration record;
  retirement_in_flight boolean;
BEGIN
  IF p_purpose<>'printing-printer-admin'
     OR p_operation NOT IN (
       'CREATE','UPDATE','DELETE','RELINK','RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE',
       'AUDIT_TEST','AUDIT_TEST_LABEL_ATTENTION','AUDIT_TEST_LABEL_CONFIRMED',
       'AUDIT_TEST_LABEL_QUEUED','AUDIT_DISCOVERY'
     )
     OR (p_operation<>'CREATE' AND p_printer_id !~* '^[0-9a-f-]{36}$')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  PERFORM set_config('app.printing_operation', 'printing-printer-admin-'||lower(CASE WHEN p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')
      THEN 'MAINTENANCE_INVENTORY' WHEN p_operation='MAINTENANCE_HOLD_REQUEST' THEN 'MAINTENANCE_REQUEST' ELSE p_operation END),true),
          set_config('app.printing_printer_id',new_id,true);

  IF p_operation='CREATE' THEN
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId"
      ELSE nullif(p_payload->>'licenseeId','') END;
    SELECT l."orgId" INTO STRICT scope_org FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=scope_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."organizationId" IS DISTINCT FROM scope_org
      OR actor."licenseeId" IS DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  ELSE
    SELECT p.id,p.name,p.vendor,p.model,p."connectionType",p."commandLanguage",p."ipAddress",p.host,p.port,
      p."resourcePath",p."tlsEnabled",p."printerUri",p."deliveryMode",p."gatewayId",p."gatewayLastSeenAt",
      p."gatewayStatus",p."gatewayLastError",p."nativePrinterId",p."agentId",p."deviceFingerprint",
      p."printerRegistrationId",p."orgId",p."licenseeId",p."assignedUserId",p."createdByUserId",
      p."isActive",p."isDefault",p."lastSeenAt",p."lastValidatedAt",p."lastValidationStatus",
      p."lastValidationMessage",p."capabilitySummary",p."calibrationProfile",p.metadata,p."createdAt",p."updatedAt"
      INTO printer_row FROM public."Printer" p WHERE p.id=p_printer_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=printer_row."licenseeId";
    scope_org:=printer_row."orgId";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."licenseeId" IS DISTINCT FROM scope_licensee
      OR actor."organizationId" IS DISTINCT FROM scope_org
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT (
      (
        p_operation='RELINK' AND printer_row."connectionType"='LOCAL_AGENT'
        AND (printer_row."assignedUserId"=actor."userId" OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        ))
      )
      OR (
        (p_operation LIKE 'AUDIT_%' OR p_operation IN ('RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')) AND printer_row."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer_row."licenseeId"
        )
      )
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;

  PERFORM set_config('app.printing_licensee_id',coalesce(scope_licensee,''),true),
          set_config('app.printing_organization_id',coalesce(scope_org,''),true);
  IF p_operation IN ('MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
    IF printer_row."printerRegistrationId" IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr WHERE pr.id=printer_row."printerRegistrationId"
        AND pr."userId" IS NOT DISTINCT FROM printer_row."assignedUserId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF p_operation IN ('MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      maintenance_binding:=p_payload->'binding';
      IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
         OR printer_row."printerRegistrationId" IS NULL
         OR NOT EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id AND p."isActive")
         OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id<>printer_row.id AND p."isActive"
           AND p."printerRegistrationId"=printer_row."printerRegistrationId")
         OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
         OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
         OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM actor."userId"
         OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
         OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
         OR coalesce(maintenance_binding->>'tokenHash','') !~ '^[a-f0-9]{64}$'
         OR coalesce(maintenance_binding->>'runtimeSha256','') !~ '^[a-f0-9]{64}$'
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
             AND pr."agentId"=maintenance_binding->>'agentId' AND pr."deviceFingerprint"=maintenance_binding->>'deviceFingerprint')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='MAINTENANCE_HOLD_REQUEST' THEN
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'HOLD_REQUEST',actor."userId",
          jsonb_build_object('binding',maintenance_binding,'requestId',p_request_id));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            'CONNECTOR_MAINTENANCE_HOLD_REQUESTED','Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
    END IF;
    IF p_operation IN ('MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
        WHERE CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN p."printerRegistrationId"=printer_row."printerRegistrationId"
          WHEN printer_row."gatewayId" IS NOT NULL THEN p."gatewayId"=printer_row."gatewayId"
            AND p."orgId" IS NOT DISTINCT FROM scope_org AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee
            AND p."assignedUserId" IS NOT DISTINCT FROM printer_row."assignedUserId"
          ELSE p.id=printer_row.id END;
      PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true);
      -- Only PRINT_CONFIRMED/CLOSED with a durable confirmation timestamp are
      -- settled. Legacy backfill also writes that timestamp (without JSON
      -- evidence). FAILED/FROZEN/CANCELLED remain governably reissuable; even a
      -- never-issued RESERVED item is pending work and must be reconciled.
      -- One bounded workset feeds inventory, authorization and consumption.
      WITH unresolved AS MATERIALIZED (
        SELECT pi.id,pi.state,pi."attemptCount",pi."printSessionId",pi."deviceJobRef",pi."failureReason",
          pi."pipelineState",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."confirmationDeadlineAt",
          pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",ps."printJobId"
        FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=ANY(maintenance_printers)
          AND NOT (pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)
        ORDER BY pi.id LIMIT 513
      )
      SELECT jsonb_build_object(
        'jobs',coalesce((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM (
          SELECT id,status,"printerId","pipelineState" FROM public."PrintJob"
          WHERE id IN (SELECT "printJobId" FROM unresolved)) j),'[]'::jsonb),
        'items',coalesce((SELECT jsonb_agg(to_jsonb(i)-'printJobId' ORDER BY i.id) FROM unresolved i),'[]'::jsonb),
        'settledHistory',jsonb_build_object('items',(SELECT count(*) FROM public."PrintItem" pi
          JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
          WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)))
        INTO maintenance_inventory;
      -- Completed diagnostic leases remain in the checkpoint audit history;
      -- only ambiguous leases require per-operation reconciliation evidence.
      maintenance_inventory:=maintenance_inventory||jsonb_build_object(
        'diagnostics',(SELECT coalesce(jsonb_object_agg(lease.key,lease.value),'{}'::jsonb)
          FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IS DISTINCT FROM 'CONFIRMED' AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'),
        'settledDiagnostics',(SELECT count(*) FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IN ('CONFIRMED','REJECTED_PRE_DISPATCH')),
        'localDiagnostics',coalesce((SELECT jsonb_agg(jsonb_build_object('printerId',p.id,'job',p.metadata->'pendingLocalAgentTestLabel') ORDER BY p.id)
          FROM public."Printer" p WHERE p.id=ANY(maintenance_printers) AND p.metadata ? 'pendingLocalAgentTestLabel'
            AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')),'[]'::jsonb));
      -- LIMIT is a detection bound, never a truncated authorizable inventory.
      IF jsonb_array_length(maintenance_inventory->'items')>512 OR octet_length(maintenance_inventory::text)>1000000
      THEN RAISE EXCEPTION 'MAINTENANCE_WORKSET_TOO_LARGE' USING ERRCODE='54000',
        HINT='Keep dispatch fenced. Reconcile accepted work through its authenticated confirmation lifecycle. Do not split evidence, discard records or reset uncertain items; larger unresolved sets require a separately governed bounded reconciliation protocol.';
      END IF;
      IF p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        IF p_payload->'windowsDrain'->>'localWorkIdle' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'socketClosed' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'deviceIdle' IS DISTINCT FROM 'true'
           OR coalesce(p_payload->'windowsDrain'->>'journalSha256','') !~ '^[a-f0-9]{64}$'
           OR maintenance_inventory->'diagnostics'<>'{}'::jsonb
           OR maintenance_inventory->'localDiagnostics'<>'[]'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
             WHERE NOT coalesce((item->>'state'='RESERVED' AND item->>'attemptCount'='0'
                 AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL
                 AND item->>'agentAckedAt' IS NULL AND item->>'deviceJobRef' IS NULL)
               OR (item->>'state'='FROZEN' AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
                 AND item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256'=p_payload->'windowsDrain'->>'journalSha256'),false))
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'HOLD_READY' ELSE 'HOLD_RELEASE' END,
          actor."userId",jsonb_build_object('binding',maintenance_binding,
            'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
            'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'CONNECTOR_MAINTENANCE_HOLD_READY'
              ELSE 'CONNECTOR_MAINTENANCE_HOLD_RELEASED' END,'Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
      IF p_operation='MAINTENANCE_INVENTORY' THEN
        RETURN maintenance_snapshot||jsonb_build_object('inventory',maintenance_inventory,
          'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'));
      END IF;
      IF p_operation IN ('MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE') THEN
        IF p_operation='MAINTENANCE_RELEASE' THEN p_payload:=p_payload||jsonb_build_object('binding',p_payload->'evidence'->'binding'); END IF;
        RETURN app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_CONSUME' THEN 'CONSUME' WHEN 'MAINTENANCE_RELEASE' THEN 'RELEASE' ELSE 'VERIFY' END,actor."userId",
          p_payload||jsonb_build_object('workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
      END IF;
      maintenance_binding:=p_payload->'evidence'->'binding';
      IF jsonb_typeof(maintenance_binding) IS DISTINCT FROM 'object' OR
        jsonb_typeof(p_payload->'evidence'->'reconciliations') IS DISTINCT FROM 'array' OR
        printer_row."printerRegistrationId" IS NULL OR maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
        OR p_payload->'evidence'->>'workDigest' IS DISTINCT FROM encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')
        OR coalesce(p_payload->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$'
        OR coalesce((p_payload->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp()
        OR coalesce((p_payload->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<(maintenance_snapshot->>'requestedAt')::timestamptz
        OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
        OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
        OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
        OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM printer_row."assignedUserId"
        OR maintenance_binding->>'fenceRequestId' IS DISTINCT FROM maintenance_snapshot->>'requestId'
        OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
        OR coalesce(maintenance_binding->>'sourceVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR coalesce(maintenance_binding->>'targetVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR maintenance_binding->>'sourceVersion'=maintenance_binding->>'targetVersion'
        OR string_to_array(maintenance_binding->>'targetVersion','.')::integer[]<=string_to_array(maintenance_binding->>'sourceVersion','.')::integer[]
        OR coalesce(maintenance_binding->>'statePath','')=''
        OR EXISTS(SELECT 1 FROM unnest(ARRAY['sourceSha256','targetSha256','installerSha256','stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256']) field
          WHERE coalesce(maintenance_binding->>field,'') !~ '^[a-f0-9]{64}$')
      THEN RAISE EXCEPTION 'MAINTENANCE_EVIDENCE_MISMATCH' USING ERRCODE='42501'; END IF;
      SELECT pr."agentId",pr."deviceFingerprint",pr."publicKeyPem" INTO STRICT maintenance_registration FROM public."PrinterRegistration" pr
        WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=printer_row."assignedUserId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL;
      IF maintenance_binding->>'publicKeySha256' IS DISTINCT FROM encode(sha256(convert_to(maintenance_registration."publicKeyPem",'UTF8')),'hex') OR
        maintenance_binding->>'agentId' IS DISTINCT FROM maintenance_registration."agentId" OR
        maintenance_binding->>'deviceFingerprint' IS DISTINCT FROM maintenance_registration."deviceFingerprint"
      THEN RAISE EXCEPTION 'MAINTENANCE_IDENTITY_MISMATCH' USING ERRCODE='42501'; END IF;
      -- Reconciliation is an audit record, never a retry/reset instruction or
      -- a claim that the legacy binary supports native drain acknowledgement.
      IF EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
        WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
          WHERE r->>'itemId'=item->>'id' AND (r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY')
            OR (r->>'outcome'='PROTECTED_UNKNOWN' AND item->>'state'='FROZEN'
              AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
              AND item->'dispatchMetadata'->'upgradeNoReplay'->>'entrySha256'=r->>'reference'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'isolationEvidence') proof
                WHERE proof->>'kind'='connector-work-inventory' AND proof->>'sha256'=
                  item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256')))
            AND length(coalesce(r->>'reference',''))>0))
        OR EXISTS(SELECT 1 FROM jsonb_each(maintenance_inventory->'diagnostics') lease
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=lease.key AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'localDiagnostics') diagnostic
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=diagnostic->'job'->>'testJobId' AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      THEN RAISE EXCEPTION 'MAINTENANCE_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      RETURN app_rls.printing_maintenance_gate(maintenance_scope,'AUTHORIZE',actor."userId",
        jsonb_build_object('binding',maintenance_binding,'tokenHash',p_payload->>'tokenHash',
          'expiresAt',p_payload->'evidence'->>'expiresAt','evidence',p_payload->'evidence'));
    END IF;
    RETURN app_rls.printing_maintenance_gate(maintenance_scope,
      CASE p_operation WHEN 'MAINTENANCE_REQUEST' THEN 'REQUEST' WHEN 'DIAGNOSTIC_LEASE' THEN 'LEASE' WHEN 'DIAGNOSTIC_COMPLETE' THEN 'COMPLETE' WHEN 'DIAGNOSTIC_ABORT' THEN 'ABORT' ELSE 'STATUS' END,
      actor."userId",p_payload||jsonb_build_object('requestId',p_request_id,'printerId',printer_row.id));
  END IF;
  IF p_operation IN ('UPDATE','DELETE','RELINK') THEN
    PERFORM app_rls.printing_maintenance_gate(CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;

  IF p_operation='CREATE' THEN
    IF p_payload->>'connectionType' NOT IN ('NETWORK_DIRECT','NETWORK_IPP')
       OR length(btrim(coalesce(p_payload->>'name',''))) NOT BETWEEN 2 AND 180
       OR nullif(p_payload->>'gatewaySecretHash','') IS NOT NULL
          AND p_payload->>'gatewaySecretHash' !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    INSERT INTO public."Printer"(
      id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewaySecretHash",
      "gatewayStatus","gatewayLastError","orgId","licenseeId","createdByUserId","isActive",
      "isDefault","capabilitySummary","calibrationProfile","createdAt","updatedAt"
    ) VALUES (
      new_id,btrim(p_payload->>'name'),nullif(btrim(p_payload->>'vendor'),''),
      nullif(btrim(p_payload->>'model'),''),
      (p_payload->>'connectionType')::public."PrinterConnectionType",
      coalesce(nullif(p_payload->>'commandLanguage',''),'AUTO')::public."PrinterCommandLanguage",
      nullif(btrim(p_payload->>'ipAddress'),''),nullif(btrim(p_payload->>'host'),''),
      coalesce((p_payload->>'port')::integer,
        CASE WHEN p_payload->>'connectionType'='NETWORK_IPP' THEN 631 ELSE 9100 END),
      nullif(btrim(p_payload->>'resourcePath'),''),
      coalesce((p_payload->>'tlsEnabled')::boolean,false),nullif(btrim(p_payload->>'printerUri'),''),
      coalesce(nullif(p_payload->>'deliveryMode',''),'DIRECT')::public."PrinterDeliveryMode",
      nullif(p_payload->>'gatewayId',''),nullif(p_payload->>'gatewaySecretHash',''),
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'PENDING' END,
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'Gateway has not checked in yet.' END,
      scope_org,scope_licensee,actor."userId",coalesce((p_payload->>'isActive')::boolean,true),
      coalesce((p_payload->>'isDefault')::boolean,false),p_payload->'capabilitySummary',
      p_payload->'calibrationProfile',now_at,now_at
    ) RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='UPDATE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       AND p_payload - ARRAY['lastValidationStatus','lastValidationMessage','metadata']::text[] <> '{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."Printer" SET
      name=coalesce(nullif(btrim(p_payload->>'name'),''),name),
      vendor=CASE WHEN p_payload ? 'vendor' THEN nullif(btrim(p_payload->>'vendor'),'') ELSE vendor END,
      model=CASE WHEN p_payload ? 'model' THEN nullif(btrim(p_payload->>'model'),'') ELSE model END,
      "commandLanguage"=coalesce(nullif(p_payload->>'commandLanguage','')::public."PrinterCommandLanguage","commandLanguage"),
      "ipAddress"=CASE WHEN p_payload ? 'ipAddress' THEN nullif(btrim(p_payload->>'ipAddress'),'') ELSE "ipAddress" END,
      host=CASE WHEN p_payload ? 'host' THEN nullif(btrim(p_payload->>'host'),'') ELSE host END,
      port=coalesce((p_payload->>'port')::integer,port),
      "resourcePath"=CASE WHEN p_payload ? 'resourcePath' THEN nullif(btrim(p_payload->>'resourcePath'),'') ELSE "resourcePath" END,
      "tlsEnabled"=coalesce((p_payload->>'tlsEnabled')::boolean,"tlsEnabled"),
      "printerUri"=CASE WHEN p_payload ? 'printerUri' THEN nullif(btrim(p_payload->>'printerUri'),'') ELSE "printerUri" END,
      "deliveryMode"=coalesce(nullif(p_payload->>'deliveryMode','')::public."PrinterDeliveryMode","deliveryMode"),
      "gatewayId"=coalesce(nullif(p_payload->>'gatewayId',''),"gatewayId"),
      "gatewaySecretHash"=coalesce(nullif(p_payload->>'gatewaySecretHash',''),"gatewaySecretHash"),
      "gatewayStatus"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'PENDING' ELSE "gatewayStatus" END,
      "gatewayLastError"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'Gateway has not checked in yet.' ELSE "gatewayLastError" END,
      "isActive"=coalesce((p_payload->>'isActive')::boolean,"isActive"),
      "isDefault"=coalesce((p_payload->>'isDefault')::boolean,"isDefault"),
      "capabilitySummary"=coalesce(p_payload->'capabilitySummary',"capabilitySummary"),
      "calibrationProfile"=coalesce(p_payload->'calibrationProfile',"calibrationProfile"),
      metadata=CASE WHEN printer_row."connectionType"='LOCAL_AGENT' AND p_payload ? 'metadata' THEN
        (p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff'])
        || (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(metadata,'{}'::jsonb)) e
            WHERE e.key IN ('pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff'))
        ELSE coalesce(p_payload->'metadata',metadata) END,
      "lastValidatedAt"=CASE WHEN p_payload ? 'lastValidationStatus' THEN now_at ELSE "lastValidatedAt" END,
      "lastValidationStatus"=coalesce(nullif(left(p_payload->>'lastValidationStatus',80),''),"lastValidationStatus"),
      "lastValidationMessage"=CASE WHEN p_payload ? 'lastValidationMessage'
        THEN nullif(left(p_payload->>'lastValidationMessage',500),'') ELSE "lastValidationMessage" END,
      "updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
	  ELSIF p_operation='RELINK' THEN
	    PERFORM set_config(
	      'app.printing_registration_id',
	      coalesce(nullif(p_payload->>'printerRegistrationId',''),''),
	      true
	    );
	    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=nullif(p_payload->>'printerRegistrationId','')
        AND pr."userId"=actor."userId" AND pr."trustStatus"='TRUSTED'
        AND pr."revokedAt" IS NULL
    ) OR NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND pa."trustValid" AND pa."signatureValid" AND pa."expiresAt">now_at
        AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(coalesce(pa.metadata->'printers','[]'::jsonb)) inventory
          WHERE coalesce(inventory->>'printerId',inventory->>'id')=nullif(p_payload->>'nativePrinterId','')
        )
    ) THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_payload->>'printerRegistrationId')::text,'CHECK',NULL,'{}'::jsonb);
    UPDATE public."Printer" SET "isDefault"=false,"updatedAt"=now_at
      WHERE "assignedUserId"=actor."userId" AND "connectionType"='LOCAL_AGENT'
        AND id<>p_printer_id;
    UPDATE public."Printer" SET
      "printerRegistrationId"=NULL,"nativePrinterId"=NULL,
      "agentId"=NULL,"deviceFingerprint"=NULL,
      "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RELINKED',
      "lastValidationMessage"='Superseded by an explicit printer relink',
      "updatedAt"=now_at
      WHERE id<>p_printer_id
        AND "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND "nativePrinterId"=nullif(p_payload->>'nativePrinterId','')
        AND "assignedUserId"=actor."userId"
        AND "orgId" IS NOT DISTINCT FROM scope_org
        AND "licenseeId" IS NOT DISTINCT FROM scope_licensee
        AND "connectionType"='LOCAL_AGENT';
    UPDATE public."Printer" SET
      "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId',''),
      "nativePrinterId"=nullif(p_payload->>'nativePrinterId',''),
      "agentId"=nullif(p_payload->>'agentId',''),
      "deviceFingerprint"=nullif(p_payload->>'deviceFingerprint',''),
      "assignedUserId"=actor."userId","isActive"=true,"isDefault"=true,
      "lastSeenAt"=now_at,"lastValidatedAt"=now_at,"lastValidationStatus"='READY',
      "lastValidationMessage"=NULL,"updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='RETIRE' THEN
    IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR printer_row."printerRegistrationId" IS NULL OR coalesce(p_payload,'{}'::jsonb)<>'{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    SELECT pr.id,pr."trustStatus",pr."revokedAt" INTO maintenance_registration
      FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org
        AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=jsonb_build_array('local',maintenance_registration.id)::text;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF maintenance_snapshot->>'state'='DISPATCH_FENCED'
       AND maintenance_registration."trustStatus"='REVOKED'
       AND maintenance_registration."revokedAt" IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public."Printer" p
         WHERE p."printerRegistrationId"=maintenance_registration.id AND p."isActive")
    THEN RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',true,'dispatchFenced',true); END IF;
    IF maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
       OR maintenance_snapshot->>'requestedBy' IS DISTINCT FROM actor."userId"
       OR coalesce((maintenance_snapshot->>'upgradeInProgress')::boolean,true)
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_FENCE_REQUIRED' USING ERRCODE='55000'; END IF;
    SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
      WHERE p."printerRegistrationId"=maintenance_registration.id
        AND p."assignedUserId"=actor."userId"
        AND p."orgId" IS NOT DISTINCT FROM scope_org
        AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee;
    IF maintenance_printers IS NULL OR NOT printer_row.id=ANY(maintenance_printers)
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true),
            set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true);
    SELECT EXISTS (SELECT 1 FROM public."PrintItem" pi
      JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('ISSUED','AGENT_ACKED'))
      INTO retirement_in_flight;
    PERFORM set_config('app.printing_operation','printing-printer-admin-retire',true);
    IF retirement_in_flight OR EXISTS (
      SELECT 1 FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
      WHERE lease.value->>'state'='ACCEPTED') OR EXISTS (
      SELECT 1 FROM public."Printer" p WHERE p.id=ANY(maintenance_printers)
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED',"revokedAt"=coalesce("revokedAt",now_at),
      "trustReason"='Manufacturer retired connector',"updatedAt"=now_at
      WHERE id=maintenance_registration.id;
    UPDATE public."Printer" SET "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RETIRED',"lastValidationMessage"='Connector registration retired',
      "updatedAt"=now_at WHERE "printerRegistrationId"=maintenance_registration.id
      AND "assignedUserId"=actor."userId" AND "orgId" IS NOT DISTINCT FROM scope_org
      AND "licenseeId" IS NOT DISTINCT FROM scope_licensee;
    PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
      'PRINTER_RETIRED','Printer',printer_row.id,jsonb_build_object('registrationId',maintenance_registration.id));
    RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',false,'dispatchFenced',true);
  ELSIF p_operation='DELETE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       OR EXISTS (SELECT 1 FROM public."PrintJob" j
         WHERE j."printerId"=printer_row.id AND j.status IN ('PENDING','SENT','PAUSED'))
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    DELETE FROM public."Printer" p WHERE p.id=p_printer_id
    RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  END IF;

  audit_action:=CASE p_operation
    WHEN 'AUDIT_TEST' THEN 'PRINTER_TESTED'
    WHEN 'AUDIT_TEST_LABEL_ATTENTION' THEN 'PRINTER_TEST_LABEL_ATTENTION'
    WHEN 'AUDIT_TEST_LABEL_CONFIRMED' THEN 'PRINTER_TEST_LABEL_CONFIRMED'
    WHEN 'AUDIT_TEST_LABEL_QUEUED' THEN 'PRINTER_TEST_LABEL_QUEUED'
    WHEN 'AUDIT_DISCOVERY' THEN 'PRINTER_DISCOVERED'
    ELSE 'PRINTER_'||p_operation END;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,scope_org,scope_licensee,
    audit_action,'Printer',printer_row.id,
    jsonb_build_object('connectionType',printer_row."connectionType",
      'deliveryMode',printer_row."deliveryMode",
      'evidence',coalesce(p_payload->'evidence','{}'::jsonb))
  );
  RETURN to_jsonb(printer_row)||jsonb_build_object('removed',p_operation='DELETE');
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_create_job(p_capability text, p_purpose text, p_request_id text, p_batch_id text, p_printer_id text, p_quantity integer, p_range_start text, p_range_end text, p_print_mode text, p_payload_type text, p_print_lock_token_hash text, p_items jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  printer_row record;
  job_id text:=gen_random_uuid()::text;
  session_id text:=gen_random_uuid()::text;
  now_at timestamp without time zone:=transaction_timestamp();
  validation_at timestamp without time zone;
  item record;
  affected integer;
BEGIN
  IF p_purpose<>'printing-create-job'
     OR p_quantity NOT BETWEEN 1 AND 200000
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR p_print_mode NOT IN ('LOCAL_AGENT','NETWORK_DIRECT','NETWORK_IPP')
     OR p_payload_type NOT IN ('PDF','ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT','IPL','CPCL','ESC_POS','JSON','OTHER')
     OR jsonb_typeof(p_items)<>'array' OR jsonb_array_length(p_items)<>p_quantity
     OR (p_print_lock_token_hash IS NOT NULL AND p_print_lock_token_hash !~ '^[0-9a-f]{64}$')
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR actor."batchManufacturerId" IS DISTINCT FROM actor."userId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||p_batch_id,0));
  SELECT b.id,b."licenseeId",b."lifecycleState",b."releasedAt",b."suspendedAt"
    INTO STRICT batch_row FROM public."Batch" b WHERE b.id=p_batch_id FOR UPDATE;
  IF batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
     OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF EXISTS (
    SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
     WHERE j."batchId"=p_batch_id AND j."manufacturerId"=actor."userId"
       AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
  ) THEN RAISE EXCEPTION 'ACTIVE_PRINT_JOB_EXISTS'; END IF;

  SELECT p.id,p."connectionType",p."commandLanguage",p."printerRegistrationId",p."nativePrinterId",
    p."assignedUserId",p."orgId",p."licenseeId"
    INTO printer_row FROM public."Printer" p
   WHERE p.id=p_printer_id AND p."isActive"
     AND p."licenseeId"=batch_row."licenseeId"
     AND (
       p."assignedUserId"=actor."userId"
       OR EXISTS (
         SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=p."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus" AND pr."revokedAt" IS NULL
       )
     );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF printer_row."connectionType"='LOCAL_AGENT' AND EXISTS (
    SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id
      AND concat_ws(' ',p."nativePrinterId",p.name,p.model) ~* 'fax|pdf|onenote|xps|document writer'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF printer_row."connectionType"::text<>p_print_mode AND NOT (
    printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" AND p_print_mode='LOCAL_AGENT'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF (
    printer_row."connectionType"='NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>'PDF'
  ) OR (
    printer_row."connectionType"<>'NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>CASE
      WHEN printer_row."commandLanguage"::text IN (
        'ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT',
        'IPL','CPCL'
      ) THEN printer_row."commandLanguage"::text
      ELSE 'ZPL' END
  ) THEN RAISE EXCEPTION 'PRINTER_PAYLOAD_MISMATCH'; END IF;
  IF printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" THEN
    IF printer_row."printerRegistrationId" IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=printer_row."printerRegistrationId"
        AND pa."signatureValid" AND pa."trustValid"
        AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
        AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
          IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" prior
          WHERE prior."registrationId"=pa."printerRegistrationId"
        )) OR EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" s
          WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
            AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
            AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
            AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
            AND s.metadata->>'printerId'=printer_row.id
            AND s.metadata->>'manufacturerId'=printer_row."assignedUserId"
            AND s.metadata->>'orgId' IS NOT DISTINCT FROM printer_row."orgId"
            AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM printer_row."licenseeId"
        ))
    ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  -- Lock registration before the printer FK, including non-key trust updates.
  IF printer_row."printerRegistrationId" IS NOT NULL THEN
    PERFORM 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND pr."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  IF p_print_mode='LOCAL_AGENT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||p_printer_id,0));
    PERFORM set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true);
    IF EXISTS (SELECT 1 FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||printer_row."printerRegistrationId"
        AND (sc.value->>'state' IS DISTINCT FROM 'RELEASED' OR sc.value->>'activatedAt' IS NULL
          OR sc.value->>'printerId' IS DISTINCT FROM p_printer_id))
    THEN RAISE EXCEPTION 'RECOVERY_REQUIRED_BEFORE_NEW_PRINT'; END IF;
  END IF;

  PERFORM set_config('app.printing_job_id',job_id,true),
          set_config('app.printing_session_row_id',session_id,true),
          set_config('app.printing_printer_id',p_printer_id,true);
  INSERT INTO public."PrintJob"(
    id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
    "payloadType",quantity,"itemCount","rangeStart","rangeEnd","printLockTokenHash","createdAt","updatedAt"
  ) VALUES (
    job_id,'PJ-'||to_char(now_at,'YYYYMMDD')||'-'||upper(substr(replace(job_id,'-',''),1,8)),
    p_batch_id,actor."userId",p_printer_id,'PENDING',p_print_mode::public."PrintDispatchMode",
    CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END::public."PrintPipelineState",
    p_payload_type::public."PrintPayloadType",p_quantity,p_quantity,p_range_start,p_range_end,
    p_print_lock_token_hash,now_at,now_at
  );
  INSERT INTO public."PrintSession"(
    id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",
    status,"totalItems","createdAt","updatedAt"
  ) VALUES (
    session_id,job_id,p_batch_id,actor."userId",printer_row."printerRegistrationId",p_printer_id,
    'ACTIVE',p_quantity,now_at,now_at
  );

  -- Sample after locking so a wait neither rejects valid issuance nor extends expiry.
  validation_at:=clock_timestamp() AT TIME ZONE 'UTC';
  FOR item IN SELECT value,row_number() OVER () AS seq FROM jsonb_array_elements(p_items)
  LOOP
    IF item.value->>'qrCodeId' !~* '^[0-9a-f-]{36}$'
       OR item.value->>'tokenNonce' !~ '^(?:[0-9a-f]{64}|[A-Za-z0-9_-]{22})$'
       OR item.value->>'tokenHash' !~ '^[0-9a-f]{64}$'
       OR item.value->>'tokenIssuedAt' IS NULL
       OR NOT isfinite((item.value->>'tokenIssuedAt')::timestamp without time zone)
       OR (item.value->>'tokenIssuedAt')::timestamp without time zone>validation_at
       OR item.value->>'tokenExpiresAt' IS NULL
       OR NOT isfinite((item.value->>'tokenExpiresAt')::timestamp without time zone)
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=(item.value->>'tokenIssuedAt')::timestamp without time zone
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=validation_at
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."QRCode" q SET
      status='ACTIVATED', "tokenNonce"=item.value->>'tokenNonce',
      "tokenIssuedAt"=(item.value->>'tokenIssuedAt')::timestamp without time zone,
      "tokenExpiresAt"=(item.value->>'tokenExpiresAt')::timestamp without time zone,
      "tokenHash"=item.value->>'tokenHash',"printJobId"=job_id,
      "issuanceMode"='GOVERNED_PRINT',"updatedAt"=now_at
     WHERE q.id=item.value->>'qrCodeId' AND q."batchId"=p_batch_id
       AND q."licenseeId"=batch_row."licenseeId"
       AND q.status='ALLOCATED' AND q."printJobId" IS NULL
       AND (p_range_start IS NULL OR q."displayCode">=p_range_start)
       AND (p_range_end IS NULL OR q."displayCode"<=p_range_end);
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'BATCH_BUSY'; END IF;
    INSERT INTO public."PrintItem"(
      id,"printSessionId","qrCodeId",code,state,"pipelineState","issueSequence","createdAt","updatedAt"
    ) SELECT gen_random_uuid()::text,session_id,q.id,q.code,'RESERVED','QUEUED',item.seq,now_at,now_at
      FROM public."QRCode" q WHERE q.id=item.value->>'qrCodeId';
  END LOOP;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_JOB_CREATED','PrintJob',job_id,
    jsonb_build_object('batchId',p_batch_id,'printerId',p_printer_id,'quantity',p_quantity,'printSessionId',session_id)
  );
  RETURN jsonb_build_object(
    'job',jsonb_build_object('id',job_id,'batchId',p_batch_id,'manufacturerId',actor."userId",
      'printerId',p_printer_id,'status','PENDING','printMode',p_print_mode,'pipelineState',
      CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END,'quantity',p_quantity,'createdAt',now_at),
    'session',jsonb_build_object('id',session_id,'printJobId',job_id,'batchId',p_batch_id,
      'manufacturerId',actor."userId",'printerId',p_printer_id,'status','ACTIVE','totalItems',p_quantity),
    'preparedCount',p_quantity
  );
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(p_registration_id text, p_agent_id text, p_device_fingerprint text, p_nonce text, p_issued_at timestamp without time zone, p_request_id text, p_operation text, p_job_id text, p_item_id text, p_printer_id text, p_payload_hash text, p_device_job_ref text, p_details jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE registration record; printer_row record; job_row record; session_row record; item_row record;
  now_at timestamp without time zone:=transaction_timestamp(); remaining integer; audit_actor text; activated_count integer;
  evidence_claim boolean; claim_attempt_id text; receipt_challenge record;
  recovering_receipt boolean:=p_operation='RECOVER_RECEIPT';
  completion_correlation text;
  execution_key text; execution_state jsonb; current_generation text; windows_jobs jsonb; activation_job_id text;
BEGIN
  IF p_operation NOT IN ('CLAIM','ACK','CONFIRM','FAIL','INTENT','ABORT','BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_registration_id !~* '^[0-9a-f-]{36}$'
     OR (p_operation<>'CLAIM' AND p_job_id !~* '^[0-9a-f-]{36}$')
     OR (p_item_id IS NOT NULL AND p_item_id !~* '^[0-9a-f-]{36}$')
     OR p_nonce !~ '^[A-Za-z0-9_-]{16,160}$'
     OR abs(extract(epoch FROM (now_at-p_issued_at)))>120
     OR jsonb_typeof(coalesce(p_details,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF session_user<>'mscqr_rls_cert_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_operation','printing-connector-'||
            CASE WHEN p_operation LIKE 'QUIESCENCE_%' OR p_operation='BIND_RECOVERY_PAYLOAD' THEN 'claim'
                 WHEN p_operation IN ('RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN 'confirm'
                 ELSE lower(p_operation) END,true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_registration_id,true),
          set_config('app.printing_job_id',coalesce(p_job_id,''),true),
          set_config('app.printing_item_id',coalesce(p_item_id,''),true);
  SELECT pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration FROM public."PrinterRegistration" pr
   WHERE pr.id=p_registration_id AND pr."agentId"=p_agent_id
     AND pr."deviceFingerprint"=p_device_fingerprint
     AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  IF p_operation NOT IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,p_registration_id,coalesce(p_payload_hash,repeat('0',64)),p_nonce,
    p_issued_at,p_issued_at+interval '2 minutes',true,true,
    jsonb_build_object('operation',p_operation,'requestId',p_request_id),now_at
  );
  END IF;
  SELECT p.id,p.name,p."connectionType",p."commandLanguage",p."nativePrinterId",
    p."ipAddress",p.port,p."calibrationProfile",p."capabilitySummary",p.metadata,
    p."orgId",p."licenseeId",p."assignedUserId"
    INTO STRICT printer_row FROM public."Printer" p
   WHERE (p.id=p_printer_id OR p."nativePrinterId"=p_printer_id)
     AND p."printerRegistrationId"=p_registration_id AND p."isActive"
   ORDER BY (p.id=p_printer_id) DESC,p."isDefault" DESC,p."updatedAt" DESC LIMIT 1 FOR UPDATE OF p;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_printer_id',printer_row.id,true);
  IF p_operation IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
  THEN
    PERFORM set_config('app.printing_user_id',registration."userId",true),
      set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true),
      set_config('app.printing_organization_id',coalesce(registration."orgId",''),true);
    IF p_details->>'sessionId' IS NULL OR printer_row.id<>p_printer_id OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR NOT EXISTS (SELECT 1 FROM public."User" u WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL)
       OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
         JOIN public."Organization" o ON o.id=l."orgId"
         WHERE ml."manufacturerId"=registration."userId" AND ml."licenseeId"=registration."licenseeId"
           AND l."orgId"=registration."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_details->>'deliveryMode'='PERSISTENT_SESSION' OR p_details ? 'sessionId' THEN
    IF nullif(p_details->>'sessionId','') IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_agent_session_id',p_details->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_details->>'sessionId'
        AND agent_session."registrationId"=p_registration_id
        AND agent_session."agentId"=p_agent_id
        AND agent_session."deviceFingerprint"=p_device_fingerprint
        AND agent_session."publicKeyFingerprint"=encode(sha256(convert_to(
          (SELECT r."publicKeyPem" FROM public."PrinterRegistration" r WHERE r.id=p_registration_id),
          'UTF8')),'hex')
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_operation IN ('CLAIM','INTENT') OR p_operation LIKE 'QUIESCENCE_%' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;
  IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
    IF p_operation='CLAIM' THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0))
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    ELSE
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    END IF;
    execution_key:='connector-execution:'||p_registration_id;
    PERFORM set_config('app.printing_execution_key',execution_key,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc WHERE sc.key=execution_key FOR UPDATE;
    current_generation:=coalesce(execution_state->>'generation','0');
  END IF;
  IF p_operation LIKE 'QUIESCENCE_%' THEN
    IF execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    IF EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id AND p."isActive" AND p.id<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_DISCOVER' THEN
      RETURN jsonb_build_object('printJobId',(
        SELECT j.id FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
          AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
          AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false)
        ORDER BY j."updatedAt" DESC,j.id LIMIT 1));
    END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' AND execution_state->>'state'='RELEASED'
       AND execution_state->>'jobId'=p_job_id
    THEN RETURN jsonb_build_object('release',execution_state->'release'); END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j.id=p_job_id AND j."printerId"=printer_row.id
        AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
        AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION')
       OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
         AND (j.status IN ('PENDING','SENT','PAUSED') OR
           (j.id<>p_job_id AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
            AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=p_job_id AND ps."printerId"=printer_row.id
       AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED';
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
      AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
      AND pi."dispatchedAt" IS NOT NULL AND pi."deviceJobRef" IS NULL
      AND pi."dispatchMetadata"->>'completionCorrelation' IS NULL)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT coalesce(jsonb_agg(work.job ORDER BY work.job->>'jobRef'),'[]'::jsonb) INTO windows_jobs
    FROM (
      SELECT DISTINCT jsonb_build_object('jobRef',pi."deviceJobRef")
        || coalesce(pi."dispatchMetadata"->'spoolIdentity','{}'::jsonb) AS job
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
        AND pi."deviceJobRef" IS NOT NULL AND pi."deviceJobRef" NOT LIKE 'zebra-hv:%'
    ) work;
    IF jsonb_array_length(windows_jobs)>128 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' THEN
      IF coalesce((execution_state->'clearedJobs') ? p_job_id,false)
         OR jsonb_array_length(coalesce(execution_state->'clearedJobs','[]'::jsonb))>=128
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'state' IS DISTINCT FROM 'FENCED'
         OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
         OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
         OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
         OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
      THEN
        execution_state:=jsonb_build_object('state','FENCED','generation',current_generation,
          'registrationId',p_registration_id,'printerId',printer_row.id,'jobId',p_job_id,'sessionId',p_details->>'sessionId',
          'challengeId',p_request_id,'nonce',p_nonce,'issuedAt',to_char(now_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'expiresAt',to_char(now_at+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'windowsJobs',windows_jobs,'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb));
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt") VALUES(execution_key,execution_state,now_at,now_at);
        END IF;
      END IF;
      RETURN execution_state;
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'FENCED' OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
       OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR execution_state->>'challengeId' IS DISTINCT FROM p_details->>'challengeId'
       OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
       OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF p_operation='QUIESCENCE_CONTEXT' THEN RETURN execution_state; END IF;
    IF p_details->>'generation' IS DISTINCT FROM current_generation OR p_details->>'nonce' IS DISTINCT FROM execution_state->>'nonce'
       OR p_details->'windowsJobs' IS DISTINCT FROM windows_jobs OR coalesce(p_details->>'evidenceDigest','') !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    execution_state:=execution_state||jsonb_build_object('state','RELEASED','generation',(current_generation::bigint+1)::text,
      'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb)||jsonb_build_array(p_job_id),
      'releaseChallengeId',p_details->>'challengeId','release',jsonb_build_array('mscqr.print.generation-release.v1',
        p_registration_id,p_agent_id,p_device_fingerprint,printer_row.id,current_generation,p_details->>'challengeId',
        p_details->>'evidenceDigest',(current_generation::bigint+1)::text));
    UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
    PERFORM set_config('app.printing_batch_id',(SELECT j."batchId" FROM public."PrintJob" j WHERE j.id=p_job_id),true);
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
      SELECT gen_random_uuid()::text,j."batchId",j.id,'CONNECTOR_EXECUTION_QUIESCENT',registration."userId",
        jsonb_build_object('challengeId',p_details->>'challengeId','evidenceDigest',p_details->>'evidenceDigest'),now_at
      FROM public."PrintJob" j WHERE j.id=p_job_id;
    RETURN jsonb_build_object('release',execution_state->'release');
  END IF;
  IF p_operation='RECEIPT_CHALLENGE' THEN
    -- Keep one outstanding challenge per authenticated session.
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=p_registration_id AND pa.metadata->>'operation'='RECEIPT_CHALLENGE'
      AND pa.metadata->>'sessionId'=p_details->>'sessionId' AND pa."expiresAt">clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" consumed
        WHERE consumed."printerRegistrationId"=p_registration_id AND consumed."heartbeatNonce"='receipt:'||pa.id)
    ORDER BY pa."createdAt" DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('challengeId',receipt_challenge.id,'nonce',receipt_challenge."heartbeatNonce",
      'expiresAt',to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')); END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (p_request_id,p_registration_id,repeat('0',64),p_nonce,now_at,date_trunc('milliseconds',now_at)+interval '60 seconds',
      false,false,jsonb_build_object('operation','RECEIPT_CHALLENGE','sessionId',p_details->>'sessionId',
         'printerId',printer_row.id),now_at);
    RETURN jsonb_build_object('challengeId',p_request_id,'nonce',p_nonce,'expiresAt',
      to_char(now_at+interval '60 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
  IF p_operation='CLAIM' AND p_details ? 'sessionId' AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  evidence_claim:=p_operation='CLAIM' AND p_details->>'dispatchEvidenceVersion'='1';
  IF evidence_claim AND p_details ? 'sessionId' AND NOT EXISTS (
    SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
      AND s."registrationId"=p_registration_id AND s.metadata->>'dispatchEvidenceVersion'='1'
  ) THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
        OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
        OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    IF execution_state IS NOT NULL AND execution_state->>'activatedAt' IS NULL THEN
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('activatedAt',clock_timestamp()),"updatedAt"=now_at WHERE key=execution_key;
      activation_job_id:=execution_state->>'jobId';
    END IF;
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO job_row FROM public."PrintJob" j
     WHERE j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
       AND (printer_row.metadata->>'diagnosticRecoveryProductionCutoff' IS NULL
         OR j."createdAt">(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp)
     ORDER BY j."createdAt",j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false,'executionActivatedJobId',activation_job_id); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintJob" prior_job
      WHERE prior_job."printerId"=printer_row.id AND prior_job.id<>job_row.id
        AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
        AND NOT (prior_job.status='STOPPED' AND coalesce((execution_state->'clearedJobs') ? prior_job.id,false)))
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO STRICT job_row FROM public."PrintJob" j
     WHERE j.id=p_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' FOR UPDATE;
  END IF;
  IF p_operation='INTENT' AND EXISTS (
    SELECT 1 FROM public."PrintJob" j WHERE j.id=job_row.id
      AND j."createdAt"<=(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp
  ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  PERFORM set_config('app.printing_job_id',job_row.id,true),
          set_config('app.printing_batch_id',job_row."batchId",true),
          set_config('app.printing_user_id',registration."userId",true);
  PERFORM set_config('app.printing_licensee_id',(
    SELECT b."licenseeId" FROM public."Batch" b WHERE b.id=job_row."batchId"
  ),true);
  SELECT ps.id,ps."issuedItems",ps.status INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=job_row.id AND ps."printerRegistrationId"=p_registration_id
       AND (ps.status='ACTIVE'
         OR (p_operation='CLAIM' AND ps.status='RESUME_PENDING' AND job_row."pipelineState"='RESUME_PENDING')
         OR (ps.status='PAUSED' AND job_row.status='PAUSED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='STOPPED' AND job_row.status='STOPPED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='COMPLETED' AND job_row.status='CONFIRMED' AND p_operation IN ('ACK','CONFIRM','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='FAILED' AND job_row.status='FAILED' AND p_operation='FAIL')) FOR UPDATE;
  audit_actor:=registration."userId";
  PERFORM set_config('app.printing_session_row_id',session_row.id,true),
          set_config('app.printing_printer_id',printer_row.id,true);

  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  SELECT pi.id,pi."qrCodeId",pi.code,pi.state,pi."issueSequence",pi."dispatchMetadata"
      INTO item_row FROM public."PrintItem" pi
     WHERE pi."printSessionId"=session_row.id AND pi.state='RESERVED'
     ORDER BY pi."issueSequence" NULLS LAST,pi.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false); END IF;
    PERFORM set_config('app.printing_item_id',item_row.id,true);
    claim_attempt_id:=CASE WHEN evidence_claim THEN gen_random_uuid()::text ELSE NULL END;
    IF evidence_claim AND p_details->>'receiptRecoveryVersion'='1' THEN
      completion_correlation:=encode(sha256(convert_to('mscqr.print.hv-token.v1:'||claim_attempt_id,'UTF8')),'hex');
    END IF;
    UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',
      "issuedAt"=now_at,"dispatchedAt"=CASE WHEN evidence_claim THEN NULL ELSE now_at END,
      "dispatchMetadata"=CASE WHEN evidence_claim THEN jsonb_build_object(
        'dispatchEvidenceVersion',1,'attemptId',claim_attempt_id,'registrationId',p_registration_id,
        'sessionId',p_details->>'sessionId','journalState','NOT_RESERVED',
        'claimExpiresAt',now_at+interval '2 minutes','completionCorrelation',completion_correlation,
        'executionGeneration',current_generation) ELSE "dispatchMetadata" END,
      "issueSequence"=coalesce(item_row."issueSequence",session_row."issuedItems"+1),
      "attemptCount"="attemptCount"+1,"updatedAt"=now_at
      WHERE id=item_row.id;
    item_row."issueSequence":=coalesce(item_row."issueSequence",session_row."issuedItems"+1);
    UPDATE public."PrintSession" SET status='ACTIVE',"issuedItems"="issuedItems"+CASE WHEN item_row."issueSequence">session_row."issuedItems" THEN 1 ELSE 0 END,"updatedAt"=now_at WHERE id=session_row.id;
    UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER',
      "sentAt"=coalesce("sentAt",now_at),"updatedAt"=now_at WHERE id=job_row.id;
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"updatedAt"=now_at
      WHERE id=job_row."batchId" AND "lifecycleState"='CODES_GENERATED';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
    VALUES(gen_random_uuid()::text,item_row.id,'ISSUED','RESERVED','ISSUED',
      jsonb_build_object('dispatchMode','LOCAL_AGENT','registrationId',p_registration_id),audit_actor,now_at);
    RETURN (
      SELECT jsonb_build_object(
        'available',true,'printJobId',job_row.id,'printSessionId',session_row.id,
        'executionActivatedJobId',activation_job_id,
        'printItemId',item_row.id,'qrCodeId',item_row."qrCodeId",'code',item_row.code,
        'issueSequence',item_row."issueSequence",'issuedAt',now_at,
        'registrationId',p_registration_id,'attemptId',claim_attempt_id,'completionCorrelation',completion_correlation,
        'executionGeneration',CASE WHEN execution_state IS NOT NULL THEN current_generation ELSE NULL END,
        'jobNumber',job_row."jobNumber",'manufacturerId',job_row."manufacturerId",
        'reprintOfJobId',job_row."reprintOfJobId",
        'qrCode',jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'tokenNonce',q."tokenNonce",'tokenIssuedAt',q."tokenIssuedAt",
          'tokenExpiresAt',q."tokenExpiresAt",'tokenHash',q."tokenHash",'replayEpoch',q."replayEpoch",
          'status',q.status
        ),
        'batch',jsonb_build_object(
          'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'metadata',b.metadata,
          'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'location',l.location,'metadata',l.metadata)
        ),
        'manufacturer',jsonb_build_object('id',u.id,'name',u.name,'location',u.location,'metadata',u.metadata),
        'printer',jsonb_build_object(
          'id',printer_row.id,'name',printer_row.name,'connectionType',printer_row."connectionType",
          'commandLanguage',printer_row."commandLanguage",'nativePrinterId',printer_row."nativePrinterId",
          'ipAddress',printer_row."ipAddress",'port',printer_row.port,
          'calibrationProfile',printer_row."calibrationProfile",
          'capabilitySummary',printer_row."capabilitySummary",'metadata',printer_row.metadata
        )
      )
      FROM public."QRCode" q
      JOIN public."Batch" b ON b.id=job_row."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."User" u ON u.id=job_row."manufacturerId"
      WHERE q.id=item_row."qrCodeId"
    );
  END IF;

  SELECT pi.id,pi."qrCodeId",pi.state,pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata",pi."confirmationEvidence"
    INTO STRICT item_row FROM public."PrintItem" pi
   WHERE pi.id=p_item_id AND pi."printSessionId"=session_row.id FOR UPDATE;
  IF p_operation='BIND_RECOVERY_PAYLOAD' THEN
    IF job_row.status<>'SENT' OR session_row.status<>'ACTIVE' OR item_row.state<>'ISSUED'
       OR item_row."dispatchedAt" IS NOT NULL OR item_row."dispatchMetadata"->>'completionCorrelation' IS NULL
       OR item_row."dispatchMetadata"->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR coalesce(p_payload_hash,'') !~ '^[a-f0-9]{64}$'
       OR (item_row."dispatchMetadata" ? 'approvedRecoveryPayloadHash'
           AND item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash' IS DISTINCT FROM p_payload_hash)
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||jsonb_build_object('approvedRecoveryPayloadHash',p_payload_hash),
      "updatedAt"=now_at WHERE id=item_row.id;
    RETURN jsonb_build_object('bound',true);
  END IF;
  IF p_operation IN ('RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN
    completion_correlation:=item_row."dispatchMetadata"->>'completionCorrelation';
    IF completion_correlation IS NULL OR item_row."dispatchedAt" IS NULL
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
       OR p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
       OR p_details->>'originalSessionId' IS DISTINCT FROM session_row.id
       OR p_details->>'qrIdentity' IS DISTINCT FROM item_row."qrCodeId"
       OR p_device_job_ref IS DISTINCT FROM 'zebra-hv:'||completion_correlation
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    IF p_operation='RECEIPT_CONTEXT' THEN
      RETURN jsonb_build_object('expectedTokenHash',encode(sha256(convert_to(
        'MSCQR['||completion_correlation||':AUTHENTICITY CHECK]','UTF8')),'hex'));
    END IF;
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO STRICT receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa.id=p_details->>'challengeId' AND pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'operation'='RECEIPT_CHALLENGE' AND pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'printerId'=printer_row.id AND pa."expiresAt">clock_timestamp();
    IF p_details->>'challengeNonce' IS DISTINCT FROM receipt_challenge."heartbeatNonce"
       OR p_details->>'challengeExpiresAt' IS DISTINCT FROM to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR p_details->>'receiptDigest' IS NULL OR p_details->>'receiptDigest' !~ '^[a-f0-9]{64}$'
       OR p_details->>'observedAt' IS NULL
       OR (p_details->>'observedAt')::timestamptz AT TIME ZONE 'UTC' < item_row."dispatchedAt"
       OR (p_details->>'observedAt')::timestamptz > clock_timestamp()
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (gen_random_uuid()::text,p_registration_id,p_details->>'receiptDigest','receipt:'||receipt_challenge.id,
      now_at,receipt_challenge."expiresAt",false,false,jsonb_build_object('operation','RECEIPT_CONSUMED'),now_at)
    ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      IF item_row."confirmationEvidence"->>'receiptDigest'=p_details->>'receiptDigest' THEN
        RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',true);
      END IF;
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'CONNECTOR_RECEIPT_CONFLICT',audit_actor,jsonb_build_object('attemptId',p_details->>'attemptId'),now_at);
      RETURN jsonb_build_object('conflict',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') OR NOT EXISTS (
      SELECT 1 FROM public."QRCode" q WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED')
    ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    p_operation:='CONFIRM';
  END IF;
  IF p_operation IN ('ACK','CONFIRM','FAIL')
     AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
     AND p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
  THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('INTENT','ABORT') THEN
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'<>'1'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR item_row."dispatchMetadata"->>'registrationId' IS DISTINCT FROM p_registration_id
       OR p_details->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
       OR p_details->>'journalState' IS NULL
       OR p_details->>'journalState' NOT IN ('NOT_RESERVED','ATTEMPT_RESERVED')
       OR p_payload_hash !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='INTENT' THEN
      IF item_row."dispatchMetadata"->>'completionCorrelation' IS NOT NULL
         AND p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
      THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
      IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
         OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
         OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
         OR item_row."dispatchMetadata"->>'executionGeneration' IS DISTINCT FROM current_generation)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_details->>'journalState'<>'ATTEMPT_RESERVED' THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      -- A lost response is uncertain: never authorize the same physical attempt twice.
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED' OR item_row."dispatchedAt" IS NOT NULL OR item_row."agentAckedAt" IS NOT NULL
         OR now_at>(item_row."dispatchMetadata"->>'claimExpiresAt')::timestamp
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_EXPIRED' USING ERRCODE='42501'; END IF;
      UPDATE public."PrintItem" SET "dispatchedAt"=now_at,
        "dispatchMetadata"="dispatchMetadata" || jsonb_build_object('intentAt',now_at,
          'journalState','ATTEMPT_RESERVED','payloadHash',p_payload_hash),"updatedAt"=now_at WHERE id=item_row.id;
    ELSE
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED'
         OR item_row."agentAckedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      IF item_row."dispatchedAt" IS NULL THEN
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',p_details->>'attemptId',
            'journalState',p_details->>'journalState','reason',left(coalesce(p_details->>'reason','connector_aborted'),500)),
          "updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',p_details,audit_actor,now_at);
      ELSE
        IF item_row."dispatchMetadata"->>'intentAt' IS NULL OR p_details->>'journalState'<>'ATTEMPT_RESERVED'
           OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
        THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
        -- A committed intent may precede Windows submission, but abort alone cannot prove that it did.
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"='physical_outcome_unconfirmed',
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'INCIDENT_RAISED','ISSUED','ISSUED',p_details,audit_actor,now_at);
      END IF;
    END IF;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
      'CONNECTOR_'||p_operation,audit_actor,p_details,now_at);
    RETURN jsonb_build_object('printJobId',job_row.id,'printItemId',item_row.id,
      'operation',p_operation,'idempotent',false,'authorized',p_operation='INTENT');
  END IF;
  IF p_operation='ACK' THEN
    IF item_row.state IN ('AGENT_ACKED','FROZEN') AND nullif(p_device_job_ref,'') IS NOT NULL THEN
      -- The transport ACK comes before Windows submission. Retain the first
      -- spool identity only, once the same attempt reports its real spool ID.
      UPDATE public."PrintItem" SET "deviceJobRef"=p_device_job_ref,
        "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)
          || CASE WHEN p_details ? 'spoolIdentity' THEN jsonb_build_object('spoolIdentity',p_details->'spoolIdentity') ELSE '{}'::jsonb END,
        "updatedAt"=now_at
      WHERE id=item_row.id AND "deviceJobRef" IS NULL
        AND "dispatchMetadata"->>'attemptId'=p_details->>'attemptId'
        AND "dispatchMetadata"->>'sessionId'=p_details->>'sessionId'
        AND "dispatchMetadata"->>'payloadHash'=p_payload_hash;
      IF FOUND THEN RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',false); END IF;
    END IF;
    IF item_row.state IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',true);
    END IF;
    IF item_row.state<>'ISSUED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' AND item_row."dispatchMetadata"->>'intentAt' IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_INTENT_REQUIRED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
      "agentAckedAt"=now_at,"confirmationDeadlineAt"=now_at+interval '10 minutes',
      "deviceJobRef"=nullif(p_device_job_ref,''),
      "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)||p_details,"updatedAt"=now_at WHERE id=item_row.id;
  ELSIF p_operation='CONFIRM' THEN
    IF session_row.status='COMPLETED' AND item_row.state NOT IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'confirmed',true,'idempotent',true);
    END IF;
    IF NOT recovering_receipt AND item_row.state<>'AGENT_ACKED' AND NOT (
      item_row.state='FROZEN' AND item_row."agentAckedAt" IS NOT NULL
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
    ) THEN RAISE EXCEPTION 'PRINT_ACK_REQUIRED'; END IF;
    UPDATE public."PrintItem" SET state='PRINT_CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
      "printConfirmedAt"=now_at,"confirmationEvidence"=p_details,
      "deviceJobRef"=coalesce(nullif(p_device_job_ref,''),"deviceJobRef"),"failureReason"=NULL,"updatedAt"=now_at
      WHERE id=item_row.id;
    UPDATE public."QRCode" q SET "customerVerifiableAt"=now_at,"updatedAt"=now_at
      WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status='ACTIVATED'
        AND q."customerVerifiableAt" IS NULL AND q."issuanceMode"='GOVERNED_PRINT'
        AND q."tokenHash" IS NOT NULL AND q."tokenNonce" IS NOT NULL
        AND q."tokenExpiresAt">now_at AND EXISTS (SELECT 1 FROM public."Batch" b
        WHERE b.id=job_row."batchId" AND b."manufacturerId"=job_row."manufacturerId"
          AND b."licenseeId"=q."licenseeId"
          AND b."lifecycleState" NOT IN ('VOIDED','FAILED'));
    GET DIAGNOSTICS activated_count=ROW_COUNT;
    UPDATE public."QRCode" q SET status='PRINTED',"printedAt"=now_at,"printedByUserId"=audit_actor,
      "updatedAt"=now_at WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED','PRINTED');
    IF activated_count=1 THEN
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'AUTOMATIC_ACTIVATION',NULL,jsonb_build_object('printItemId',item_row.id,
          'printSessionId',session_row.id,'confirmedAt',now_at,'source','SIGNED_CONNECTOR_CONFIRM',
          'attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
    END IF;
    UPDATE public."PrintSession" SET "confirmedItems"="confirmedItems"+1,"updatedAt"=now_at
      WHERE id=session_row.id;
    SELECT count(*) INTO remaining FROM public."PrintItem" pi
      WHERE pi."printSessionId"=session_row.id AND pi.state NOT IN ('PRINT_CONFIRMED','CLOSED');
    IF remaining=0 THEN
      UPDATE public."PrintSession" SET status='COMPLETED',"failedReason"=NULL,
        "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status='CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
        "failureReason"=NULL,"confirmedAt"=now_at,"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED',"printedAt"=now_at,"updatedAt"=now_at
        WHERE id=job_row."batchId" AND "lifecycleState"='PRINT_ACKNOWLEDGED';
    ELSIF session_row.status='PAUSED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id AND pi.state='FAILED') THEN
        UPDATE public."PrintSession" SET status='FAILED',"completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        -- No physical outcome remains open; the operator may explicitly resume reserved work.
        UPDATE public."PrintJob" SET "pipelineState"='PAUSED',"failureReason"=NULL,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    ELSIF session_row.status='STOPPED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      UPDATE public."PrintJob" SET "pipelineState"='STOPPED',"updatedAt"=now_at WHERE id=job_row.id;
    END IF;
  ELSE
    IF p_operation='FAIL' AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
       AND (item_row."dispatchMetadata"->>'intentAt' IS NULL
         OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash')
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('FAILED','FROZEN') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'failed',true,'idempotent',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN
      UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
      UPDATE public."PrintSession" SET status=CASE WHEN session_row.status='STOPPED' THEN 'STOPPED'::public."PrintSessionStatus" ELSE 'PAUSED'::public."PrintSessionStatus" END,
        "failedReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status=CASE WHEN job_row.status='STOPPED' THEN 'STOPPED'::public."PrintJobStatus" ELSE 'PAUSED'::public."PrintJobStatus" END,
        "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
    ELSE
      UPDATE public."PrintItem" SET state='FAILED',"pipelineState"='FAILED',"failedAt"=now_at,
        "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"updatedAt"=now_at
        WHERE id=item_row.id;
      IF session_row.status='STOPPED' THEN
        UPDATE public."PrintJob" SET "pipelineState"=CASE WHEN EXISTS (
            SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
              AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN'))
            THEN 'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState" ELSE 'STOPPED'::public."PrintPipelineState" END,
          "updatedAt"=now_at WHERE id=job_row.id;
      ELSIF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')) THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",left(coalesce(p_details->>'reason','connector_failure'),500)),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",left(coalesce(p_details->>'reason','connector_failure'),500)),"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        UPDATE public."PrintSession" SET status='FAILED',"failedReason"=left(coalesce(p_details->>'reason','connector_failure'),500),
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    END IF;
  END IF;
  INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
  VALUES(gen_random_uuid()::text,item_row.id,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'INCIDENT_RAISED' ELSE 'FAILED' END END::public."PrintItemEventType",
    item_row.state,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'FROZEN' ELSE 'FAILED' END END::public."PrintItemState",
    p_details,audit_actor,now_at);
  INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
  VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
    'CONNECTOR_'||p_operation,audit_actor,
    jsonb_build_object('registrationId',p_registration_id,'printerId',p_printer_id,'deviceJobRef',p_device_job_ref),now_at);
  IF recovering_receipt THEN RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',false); END IF;
  RETURN jsonb_build_object('printJobId',job_row.id,'printSessionId',session_row.id,
    'printItemId',item_row.id,'operation',p_operation,'idempotent',false,
    'remainingToPrint',CASE WHEN p_operation='CONFIRM' THEN remaining ELSE NULL END);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_test_label_job(p_capability text, p_request_id text, p_operation text, p_printer_id text, p_connector jsonb, p_job jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  connector_actor record;
  registration record;
  printer_row record;
  current_job jsonb;
  next_job jsonb;
  now_at timestamp without time zone:=transaction_timestamp();
  issued_at timestamp without time zone;
  expires_at timestamp without time zone;
  fingerprint jsonb;
  execution_state jsonb;
BEGIN
  IF p_operation NOT IN ('QUEUE','CLAIM','ACK','CONFIRM','FAIL','REQUEST_UNKNOWN','SETTLE_UNKNOWN','COMPLETION_UNAVAILABLE')
     OR p_request_id !~* '^[0-9a-f-]{36}$'
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR jsonb_typeof(coalesce(p_connector,'{}'::jsonb))<>'object'
     OR jsonb_typeof(coalesce(p_job,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;

  IF p_operation IN ('QUEUE','REQUEST_UNKNOWN') THEN
    SELECT * INTO STRICT actor
      FROM app_rls.printing_bind_actor(p_capability,'printing-test-label',p_request_id,NULL);
    IF actor.role<>'MANUFACTURER_ADMIN'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_operation','printing-test-label-queue',true),
            set_config('app.printing_printer_id',p_printer_id,true);
    SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
      p."nativePrinterId",p."ipAddress",p.host,p.port INTO STRICT printer_row FROM public."Printer" p
      WHERE p.id=p_printer_id AND p."connectionType"='LOCAL_AGENT' AND p."isActive"
        AND p."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          JOIN public."Licensee" l ON l.id=ml."licenseeId"
          JOIN public."Organization" o ON o.id=l."orgId"
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=p."licenseeId"
            AND p."orgId"=l."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
        )
      FOR UPDATE;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',printer_row."printerRegistrationId")::text,'CHECK',NULL,'{}'::jsonb);
    current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
    IF p_operation='REQUEST_UNKNOWN' THEN
      IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId' OR current_job IS NULL
      THEN
        IF p_job->>'testJobId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'testJobId'
        THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
        RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
      END IF;
      IF current_job->>'status'='UNKNOWN' THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
      IF current_job->>'status' NOT IN ('CLAIMED','ACKED','FAILED')
         OR NOT (current_job ? 'claimedAt')
         OR coalesce(nullif(current_job->>'expiresAt','')::timestamp,'infinity'::timestamp)>now_at
      THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      IF current_job ? 'recoveryRequestId'
      THEN RETURN jsonb_build_object('status','WAITING_FOR_CONNECTOR','idempotent',true); END IF;
      UPDATE public."Printer" SET metadata=jsonb_set(metadata,'{pendingLocalAgentTestLabel}',
        current_job||jsonb_build_object('recoveryRequestId',p_request_id),true),"updatedAt"=now_at
        WHERE id=printer_row.id;
      PERFORM app_rls.printing_write_audit(actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
        'PRINTER_TEST_LABEL_UNKNOWN_REQUESTED','Printer',printer_row.id,
        jsonb_build_object('testJobId',p_job->>'testJobId','recoveryRequestId',p_request_id));
      RETURN jsonb_build_object('status','WAITING_FOR_CONNECTOR','idempotent',false);
    END IF;
    IF coalesce(current_job->>'status','') NOT IN ('CONFIRMED','UNKNOWN') AND
       (current_job ? 'claimedAt' OR current_job->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    IF current_job IS NOT NULL
       AND coalesce(current_job->>'status','') NOT IN ('CONFIRMED','FAILED','EXPIRED','UNKNOWN')
       AND nullif(current_job->>'expiresAt','')::timestamp without time zone>now_at
    THEN RETURN current_job||jsonb_build_object('idempotent',true); END IF;
    expires_at:=nullif(p_job->>'expiresAt','')::timestamp without time zone;
    IF p_job->>'testJobId' !~* '^[0-9a-f-]{36}$'
       OR p_job->>'status'<>'PENDING'
       OR p_job->>'payloadHash' !~ '^[0-9a-f]{64}$'
       OR length(coalesce(p_job->>'payloadContent','')) NOT BETWEEN 1 AND 65536
       OR length(coalesce(p_job->>'code','')) NOT BETWEEN 1 AND 80
       OR expires_at<=now_at OR expires_at>now_at+interval '5 minutes'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',p_job,true),
      "updatedAt"=now_at
      WHERE id=printer_row.id
      RETURNING id,metadata,"orgId","licenseeId","connectionType","deliveryMode",
        "nativePrinterId","ipAddress",host,port INTO printer_row;
    PERFORM app_rls.printing_write_audit(
      actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
      'PRINTER_TEST_LABEL_QUEUED','Printer',printer_row.id,
      jsonb_build_object('testJobId',p_job->>'testJobId')
    );
    RETURN p_job||jsonb_build_object('idempotent',false);
  END IF;

  IF session_user<>'mscqr_rls_cert_app'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  issued_at:=nullif(p_connector->>'issuedAt','')::timestamp without time zone;
  IF p_connector->>'registrationId' !~* '^[0-9a-f-]{36}$'
     OR length(btrim(coalesce(p_connector->>'agentId',''))) NOT BETWEEN 1 AND 180
     OR length(btrim(coalesce(p_connector->>'deviceFingerprint',''))) NOT BETWEEN 8 AND 256
     OR p_connector->>'nonce' !~ '^[A-Za-z0-9_-]{16,160}$'
     OR issued_at IS NULL OR abs(extract(epoch FROM (now_at-issued_at)))>120
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-connector-test-label-'||lower(CASE p_operation WHEN 'SETTLE_UNKNOWN' THEN 'CONFIRM' WHEN 'COMPLETION_UNAVAILABLE' THEN 'FAIL' ELSE p_operation END),true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_connector->>'registrationId',true),
          set_config('app.printing_printer_id',p_printer_id,true);
  SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration
    FROM public."PrinterRegistration" pr
    WHERE pr.id=p_connector->>'registrationId'
      AND pr."agentId"=p_connector->>'agentId'
      AND pr."deviceFingerprint"=p_connector->>'deviceFingerprint'
      AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  PERFORM set_config('app.printing_user_id',registration."userId",true),
          set_config('app.printing_organization_id',coalesce(registration."orgId",''),true),
          set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true);
  SELECT u.id,u.role::text AS role INTO STRICT connector_actor
    FROM public."User" u
    WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL;
  IF NOT EXISTS (
    SELECT 1 FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=registration.id
      AND pa."signatureValid" AND pa."trustValid"
      AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
  ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
    p."nativePrinterId",p."ipAddress",p.host,p.port,p."printerUri",p."commandLanguage",p."assignedUserId"
    INTO STRICT printer_row FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."printerRegistrationId"=registration.id
      AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
    FOR UPDATE;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  IF nullif(p_connector->>'sessionId','') IS NOT NULL THEN
    PERFORM set_config('app.printing_agent_session_id',p_connector->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_connector->>'sessionId'
        AND agent_session."registrationId"=registration.id
        AND agent_session."agentId"=p_connector->>'agentId'
        AND agent_session."deviceFingerprint"=p_connector->>'deviceFingerprint'
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
  IF p_operation='CLAIM' AND nullif(p_connector->>'sessionId','') IS NOT NULL AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_connector->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=registration.id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('CLAIM','SETTLE_UNKNOWN') THEN
    IF p_operation='SETTLE_UNKNOWN' THEN
      PERFORM set_config('app.printing_operation','printing-connector-test-label-claim',true);
    END IF;
    PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||registration.id;
    IF p_operation='SETTLE_UNKNOWN' THEN
      PERFORM set_config('app.printing_operation','printing-connector-test-label-confirm',true);
    END IF;
    IF current_job ? 'recoveryRequestId' AND current_job->>'status' IN ('CLAIMED','ACKED','FAILED')
       AND nullif(p_connector->>'sessionId','') IS NOT NULL
       AND p_connector->>'diagnosticRecoveryVersion'='1'
       AND coalesce(p_connector->>'diagnosticRecoveryGeneration','0')=coalesce(execution_state->>'generation','0')
    THEN
      PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',registration.id)::text,'CHECK',NULL,'{}'::jsonb);
      IF p_operation='CLAIM' THEN
        RETURN jsonb_build_object('available',true,'recovery',true,'testJobId',current_job->>'testJobId',
          'recoveryRequestId',current_job->>'recoveryRequestId','payloadHash',current_job->>'payloadHash',
          'recoveryGeneration',coalesce(execution_state->>'generation','0'));
      END IF;
      IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId'
         OR p_job->>'recoveryRequestId' IS DISTINCT FROM current_job->>'recoveryRequestId'
         OR p_job->>'payloadHash' IS DISTINCT FROM current_job->>'payloadHash'
         OR p_connector->>'diagnosticRecoveryGeneration' IS DISTINCT FROM coalesce(execution_state->>'generation','0')
      THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      next_job:=current_job||jsonb_build_object('status','UNKNOWN','settledAt',now_at);
      UPDATE public."Printer" SET metadata=metadata||jsonb_build_object(
        'pendingLocalAgentTestLabel',next_job,'lastLocalDiagnosticSettlement',next_job-'scanUrl'-'payloadContent',
        'diagnosticRecoveryProductionCutoff',clock_timestamp() AT TIME ZONE 'UTC'),"updatedAt"=now_at
        WHERE id=printer_row.id;
      PERFORM app_rls.printing_write_audit(connector_actor.id,connector_actor.role,registration."orgId",registration."licenseeId",
        'PRINTER_TEST_LABEL_UNKNOWN_SETTLED','Printer',printer_row.id,
        (next_job-'scanUrl'-'payloadContent'-'printer'-'calibrationProfile')||jsonb_build_object(
          'connectorSessionId',p_connector->>'sessionId','generation',p_connector->>'diagnosticRecoveryGeneration'));
      RETURN jsonb_build_object('status','UNKNOWN','idempotent',false);
    END IF;
    IF p_operation='SETTLE_UNKNOWN' THEN
      IF p_job->>'testJobId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'testJobId'
         AND p_job->>'recoveryRequestId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'recoveryRequestId'
         AND p_job->>'payloadHash'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'payloadHash'
         AND p_connector->>'diagnosticRecoveryGeneration'=coalesce(execution_state->>'generation','0')
      THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
      RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
    END IF;
  END IF;
  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',registration.id)::text,'CHECK',NULL,'{}'::jsonb);
    PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||registration.id;
    IF execution_state IS NOT NULL AND (execution_state->>'state' IS DISTINCT FROM 'RELEASED'
      OR execution_state->>'activatedAt' IS NULL OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
      OR nullif(p_connector->>'sessionId','') IS NULL
      OR p_connector->>'executionGeneration' IS DISTINCT FROM execution_state->>'generation')
    THEN RETURN jsonb_build_object('available',false); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=printer_row.id AND (pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
        (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
          pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF current_job IS NULL THEN RETURN jsonb_build_object('available',false); END IF;
  expires_at:=nullif(current_job->>'expiresAt','')::timestamp without time zone;
  IF p_operation='CLAIM' AND (expires_at IS NULL OR expires_at<=now_at) THEN
    IF current_job->>'status' IS DISTINCT FROM 'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=current_job||jsonb_build_object(
      'status','EXPIRED','failedAt',now_at,
      'failedReason','The connector did not complete the printer test before expiry'
    );
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
      "updatedAt"=now_at WHERE id=printer_row.id;
    RETURN jsonb_build_object('available',false);
  END IF;

  IF p_operation='CLAIM' THEN
    IF current_job->>'status'<>'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=current_job||jsonb_build_object('status','CLAIMED','claimedAt',now_at);
  ELSE
    IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId'
    THEN RETURN jsonb_build_object('matched',false); END IF;
    IF current_job->>'status'='UNKNOWN' THEN
      RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
    END IF;
    IF p_operation='COMPLETION_UNAVAILABLE' THEN
      IF current_job->>'status'<>'ACKED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object('completionUnavailableAt',now_at);
    ELSIF p_operation='ACK' THEN
      IF current_job->>'status'='ACKED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status'<>'CLAIMED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object('status','ACKED','ackedAt',now_at,'ackMetadata',coalesce(p_job->'metadata','{}'::jsonb));
    ELSIF p_operation='CONFIRM' THEN
      IF current_job->>'status'='CONFIRMED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status' NOT IN ('CLAIMED','ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object(
        'status','CONFIRMED','confirmedAt',now_at,
        'payloadType',p_job->>'payloadType','deviceJobRef',p_job->>'deviceJobRef',
        'confirmationMode',coalesce(p_job->>'confirmationMode','LOCAL_QUEUE'),
        'confirmMetadata',coalesce(p_job->'metadata','{}'::jsonb)
      );
    ELSE
      IF current_job->>'status' IN ('CONFIRMED','FAILED','EXPIRED')
      THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      next_job:=current_job||jsonb_build_object(
        'status','FAILED','failedAt',now_at,
        'failedReason',left(coalesce(p_job->>'reason','Connector reported test-label failure'),500)
      );
    END IF;
  END IF;

  fingerprint:=jsonb_build_object(
    'connectionType',printer_row."connectionType",
    'deliveryMode',coalesce(printer_row."deliveryMode",'DIRECT'),
    'nativePrinterId',printer_row."nativePrinterId",
    'ipAddress',printer_row."ipAddress",'host',printer_row.host,'port',printer_row.port,
    'printerUri',printer_row."printerUri",'commandLanguage',printer_row."commandLanguage"
  );
  UPDATE public."Printer" SET metadata=
    CASE WHEN p_operation='CONFIRM' THEN
      jsonb_set(
        jsonb_set(
          jsonb_set(
            jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
            '{lastTestLabelConfirmedAt}',to_jsonb(now_at),true
          ),
          '{lastTestLabelConnectionType}',to_jsonb('LOCAL_AGENT'::text),true
        ),
        '{lastTestLabelFingerprint}',fingerprint,true
      )||jsonb_build_object('lastTestLabelDeviceJobRef',p_job->>'deviceJobRef')
    ELSE jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true) END,
    "updatedAt"=now_at
    WHERE id=printer_row.id;
  IF p_operation IN ('ACK','CONFIRM','FAIL','COMPLETION_UNAVAILABLE') THEN
    PERFORM app_rls.printing_write_audit(
      connector_actor.id,connector_actor.role,registration."orgId",registration."licenseeId",
      'PRINTER_TEST_LABEL_'||p_operation,'Printer',printer_row.id,
      jsonb_build_object(
        'testJobId',current_job->>'testJobId',
        'deviceJobRef',nullif(p_job->>'deviceJobRef','')
      )
    );
  END IF;
  RETURN CASE WHEN p_operation='CLAIM'
    THEN next_job||jsonb_build_object('available',true,'executionGeneration',execution_state->>'generation')
    ELSE jsonb_build_object('matched',true,'idempotent',false,'status',next_job->>'status') END;
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_readiness(p_capability text, p_purpose text, p_request_id text, p_operation text, p_subject_id text, p_options jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  job_row record;
  result jsonb;
  page_limit integer;
  target_batch_id text;
  target_job_id text;
  target_registration_id text;
  released_user_id text;
  approved_user_id text;
BEGIN
  IF p_purpose<>'printing-readiness'
     OR p_operation NOT IN ('BATCH','JOB','JOB_LIST','ATTENTION_QUEUE','RELEASE','REISSUE','REISSUE_REQUEST','REISSUE_LIST','PRINTABLE_ITEMS','PRINTER','PRINTER_LIST','PRINTER_STATUS','VALIDATION_EVIDENCE')
     OR (p_operation<>'REISSUE_LIST' AND (p_subject_id IS NULL OR p_subject_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'))
     OR jsonb_typeof(coalesce(p_options,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,NULL
  );
  target_job_id:=CASE WHEN p_operation IN ('JOB','REISSUE') THEN p_subject_id END;
  IF target_job_id IS NOT NULL THEN
    PERFORM set_config('app.printing_job_id',target_job_id,true);
    SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j WHERE j.id=target_job_id;
  ELSIF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    SELECT r."batchId" INTO STRICT target_batch_id FROM public."PrintReissueRequest" r WHERE r.id=p_subject_id;
  ELSIF p_operation IN ('PRINTER','PRINTER_LIST','PRINTER_STATUS') THEN
    target_batch_id:=p_options->>'batchId';
  ELSIF p_operation NOT IN ('JOB_LIST','ATTENTION_QUEUE','REISSUE_LIST') THEN
    target_batch_id:=p_subject_id;
  END IF;
  IF target_batch_id IS NOT NULL THEN
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
      p_capability,p_purpose,p_request_id,target_batch_id
    );
  END IF;

  IF p_operation IN ('BATCH','RELEASE','PRINTABLE_ITEMS') THEN
    SELECT b.id,b.name,b."licenseeId",b."manufacturerId",b."lifecycleState",
      b."sampleScanPolicy",b."totalCodes",b."printedAt",b."releasedAt"
      INTO STRICT batch_row FROM public."Batch" b WHERE b.id=target_batch_id;
    RETURN jsonb_build_object(
      'batch',jsonb_build_object(
        'id',batch_row.id,'name',batch_row.name,'licenseeId',batch_row."licenseeId",
        'manufacturerId',batch_row."manufacturerId",'lifecycleState',batch_row."lifecycleState",
        'sampleScanPolicy',batch_row."sampleScanPolicy",'totalCodes',batch_row."totalCodes",
        'printedAt',batch_row."printedAt",'releasedAt',batch_row."releasedAt"
      ),
      'printableItems',coalesce((
        SELECT jsonb_agg(jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'status',q.status,'replayEpoch',q."replayEpoch"
        ) ORDER BY q."displayCode",q.id)
        FROM (
          SELECT q.id,q.code,q."displayCode",q."licenseeId",q."batchId",
            q.status,q."replayEpoch",q."printJobId"
          FROM public."QRCode" q
           WHERE q."batchId"=batch_row.id
             AND q.status='ALLOCATED'::public."QRStatus" AND q."printJobId" IS NULL
             AND (nullif(p_options->>'rangeStart','') IS NULL OR q."displayCode">=p_options->>'rangeStart')
             AND (nullif(p_options->>'rangeEnd','') IS NULL OR q."displayCode"<=p_options->>'rangeEnd')
             AND NOT EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."qrCodeId"=q.id)
           ORDER BY q."displayCode",q.id
           LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,500),1),200000)
        ) q
      ),'[]'::jsonb),
      'qrCount',(SELECT count(*) FROM public."QRCode" q WHERE q."batchId"=batch_row.id),
      'confirmedItemCount',(SELECT count(*) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."batchId"=batch_row.id AND pi."printConfirmedAt" IS NOT NULL),
      'sampleCount',(SELECT count(DISTINCT pa."qrCodeId") FROM public."PrintAuditEvent" pa
        WHERE pa."batchId"=batch_row.id AND pa."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')),
      'sampleRequired',CASE coalesce(batch_row."sampleScanPolicy"->>'type',batch_row."sampleScanPolicy"->>'mode','ONE_PER_PRINT_JOB')
        WHEN 'ONE_PER_PRINT_JOB' THEN 1
        WHEN 'ONE_PER_ROLL' THEN 1
        WHEN 'ONE_PER_N_LABELS' THEN GREATEST(1,ceil(batch_row."totalCodes"::numeric/GREATEST(coalesce((batch_row."sampleScanPolicy"->>'n')::integer,batch_row."totalCodes"),1))::integer)
        WHEN 'PERCENTAGE' THEN GREATEST(
          GREATEST(coalesce((batch_row."sampleScanPolicy"->>'min')::integer,1),1),
          ceil(batch_row."totalCodes"*GREATEST(coalesce((batch_row."sampleScanPolicy"->>'percentage')::numeric,1),0.01)/100)::integer
        )
        ELSE 1 END,
      'latestJob',(SELECT to_jsonb(j) FROM (
        SELECT job.id,job."jobNumber",job."batchId",job."manufacturerId",job."printerId",
          job.status,job."printMode",job."pipelineState",job."payloadType",job."payloadHash",
          job.quantity,job."itemCount",job."rangeStart",job."rangeEnd",job."sentAt",
          job."completedAt",job."failureReason",job."reprintOfJobId",job."approvedByUserId",
          job."reprintReason",job."confirmedAt",job."createdAt",job."updatedAt"
        FROM public."PrintJob" job WHERE job."batchId"=batch_row.id
        ORDER BY job."createdAt" DESC LIMIT 1
      ) j)
    );
  END IF;

  IF p_operation='VALIDATION_EVIDENCE' THEN
    SELECT j.id,j."approvedByUserId",j.status,j."pipelineState",j."itemCount",j.quantity,
      j."payloadHash",j."sentAt",j."confirmedAt",j."printerId" INTO STRICT job_row
      FROM public."PrintJob" j
      WHERE j."batchId"=target_batch_id
        AND (nullif(p_options->>'printJobId','') IS NULL OR j.id=p_options->>'printJobId')
      ORDER BY j."createdAt" DESC,j.id DESC
      LIMIT 1;
    PERFORM set_config('app.printing_job_id',job_row.id,true);
    SELECT b."releasedByUserId" INTO released_user_id
      FROM public."Batch" b WHERE b.id=target_batch_id;
    approved_user_id:=job_row."approvedByUserId";
    PERFORM set_config('app.printing_released_user_id',coalesce(released_user_id,''),true),
            set_config('app.printing_approved_user_id',coalesce(approved_user_id,''),true);
    RETURN (
      WITH selected_sample AS (
        SELECT q.id,q.code,q.status,q."printedAt",q."createdAt",q."batchId",q."printJobId"
        FROM public."QRCode" q
        WHERE q."batchId"=target_batch_id AND q."printJobId"=job_row.id
          AND (
            NOT EXISTS (
              SELECT 1 FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            )
            OR q.id=(
              SELECT pae."qrCodeId" FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
              ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
            )
          )
        ORDER BY q."printedAt" NULLS LAST,q."createdAt",q.id LIMIT 1
      )
      SELECT jsonb_build_object(
        'generatedAt',transaction_timestamp(),
        'batch',jsonb_build_object(
          'id',b.id,'displayCode',coalesce(b.name,b."startCode"),
          'lifecycleState',b."lifecycleState",
          'brand',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix)
        ),
        'printJob',jsonb_build_object('id',job_row.id,'status',job_row.status,'pipelineState',job_row."pipelineState"),
        'printer',jsonb_build_object(
          'id',p.id,'name',p.name,'profileName',p.model,
          'model',p.model,'transport',
            CASE p."connectionType"
              WHEN 'NETWORK_IPP'::public."PrinterConnectionType" THEN 'ipp'
              WHEN 'LOCAL_AGENT'::public."PrinterConnectionType" THEN 'local-agent'
              ELSE 'tcp-raw' END,
          'host',coalesce(p.host,p."ipAddress"),'port',p.port
        ),
        'labelCount',coalesce(job_row."itemCount",job_row.quantity,b."totalCodes"),
        'payloadHash',job_row."payloadHash",'sentAt',job_row."sentAt",
        'physicalPrintConfirmedAt',job_row."confirmedAt",
        'sampleScanVerifiedAt',(
          SELECT pae."createdAt" FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
            AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
          ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
        ),
        'releasedAt',b."releasedAt",
        'releasedBy',CASE WHEN released_by.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',released_by.id,'displayName',coalesce(released_by.name,released_by.email),'role',released_by.role) END,
        'checker',CASE WHEN checker.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',checker.id,'displayName',coalesce(checker.name,checker.email),'role',checker.role) END,
        'sampleQr',jsonb_build_object(
          'id',sample.id,
          'publicCode',CASE WHEN coalesce((p_options->>'includePublicCode')::boolean,false) THEN sample.code END,
          'maskedPublicCode',CASE WHEN sample.code IS NULL THEN NULL
            WHEN length(sample.code)<=12 THEN left(sample.code,3)||'...'||right(sample.code,2)
            ELSE left(sample.code,6)||'...'||right(sample.code,6) END,
          'verifyUrl',NULL
        ),
        'verify',jsonb_build_object(
          'result',CASE
            WHEN sample.id IS NULL THEN 'not_found'
            WHEN sample.status='BLOCKED'::public."QRStatus" THEN 'blocked'
            WHEN b."lifecycleState"='RELEASED'::public."BatchLifecycleState" THEN 'authentic_released'
            WHEN sample.status IN ('PRINTED'::public."QRStatus",'ACTIVATED'::public."QRStatus") THEN 'authentic_not_released'
            ELSE 'not_ready' END,
          'routeUsesExactPublicCode',coalesce(sample.code LIKE 'c\_%' ESCAPE '\',false)
        ),
        'auditEventIds',coalesce((
          SELECT jsonb_agg(pae.id ORDER BY pae."createdAt",pae.id)
          FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id
            AND (pae."printJobId"=job_row.id OR pae."eventType" LIKE 'batch_release%')
        ),'[]'::jsonb),
        'auditEvents',jsonb_build_object(
          'sampleScanVerifiedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'batchReleasedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('BATCH_RELEASED','batch_released')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'approvalGrantedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('RELEASE_APPROVED','batch_release_approval_granted')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1)
        ),
        'legacyRisk',jsonb_build_object(
          'status',CASE
            WHEN legacy.total=0 THEN 'no_legacy_public_codes_in_batch'
            WHEN legacy.unsafe>0 THEN 'legacy_codes_locked'
            ELSE 'legacy_codes_review_required' END,
          'totalLegacyCodes',legacy.total,'unsafeLegacyCodes',legacy.unsafe
        )
      )
      FROM public."Batch" b
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      LEFT JOIN public."Printer" p ON p.id=job_row."printerId"
      LEFT JOIN public."User" released_by ON released_by.id=b."releasedByUserId"
      LEFT JOIN public."User" approved_by ON approved_by.id=job_row."approvedByUserId"
      LEFT JOIN public."User" checker ON checker.id=coalesce(approved_by.id,released_by.id)
      LEFT JOIN selected_sample sample ON true
      CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\') AS total,
          count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\' AND (
            q."printedAt" IS NOT NULL OR q."scannedAt" IS NOT NULL OR q."scanCount">0
            OR q.status IN ('PRINTED'::public."QRStatus",'SCANNED'::public."QRStatus",
              'REDEEMED'::public."QRStatus",'BLOCKED'::public."QRStatus")
          )) AS unsafe
        FROM public."QRCode" q WHERE q."batchId"=b.id
      ) legacy
      WHERE b.id=target_batch_id
    );
  END IF;

  IF p_operation='PRINTER_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(p) ORDER BY p."isDefault" DESC,p.name,p.id)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(printer.metadata,'{}'::jsonb)) e
            WHERE e.key IN ('lastTestLabelConfirmedAt','lastTestLabelFingerprint','lastTestLabelConnectionType'))||CASE WHEN device.test->>'verificationMode' IS DISTINCT FROM 'OPERATOR_CHALLENGE'
            AND device.test->>'status' IN ('CLAIMED','ACKED','FAILED') AND device.test ? 'claimedAt'
          THEN jsonb_build_object('pendingLocalAgentTestLabel',jsonb_build_object(
            'testJobId',device.test->>'testJobId','expiresAt',device.test->>'expiresAt',
            'status',device.test->>'status','claimedAt',device.test->>'claimedAt'))
          ELSE '{}'::jsonb END AS metadata,
          CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',printer.id,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',printer."connectionType",'deliveryMode',printer."deliveryMode",
        'printerRegistrationId',printer."printerRegistrationId",'nativePrinterId',printer."nativePrinterId",
        'deviceFingerprint',printer."deviceFingerprint",'agentId',printer."agentId",'commandLanguage',printer."commandLanguage",
        'capabilitySummary',printer."capabilitySummary",'calibrationProfile',printer."calibrationProfile",
        'ipAddress',printer."ipAddress",'host',printer.host,'port',printer.port,'printerUri',printer."printerUri",
        'resourcePath',printer."resourcePath",'tlsEnabled',printer."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS "diagnosticVerification",printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        CROSS JOIN LATERAL (SELECT printer.metadata->'pendingLocalAgentTestLabel' AS test) device
        WHERE (coalesce((p_options->>'includeInactive')::boolean,false) OR printer."isActive")
        AND (
          actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          OR (actor.role='LICENSEE_ADMIN'
            AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
          OR (actor.role='MANUFACTURER_ADMIN' AND (
            printer."assignedUserId"=actor."userId"
            OR EXISTS (
              SELECT 1 FROM public."PrinterRegistration" pr
              WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
                AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
            )
            OR EXISTS (
              SELECT 1 FROM public."ManufacturerLicenseeLink" ml
              WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer."licenseeId"
            )
          ))
        )
      ) p
    ),'[]'::jsonb);
  END IF;

  IF p_operation='PRINTER' THEN
    RETURN (
      SELECT to_jsonb(p)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(printer.metadata,'{}'::jsonb)) e
            WHERE e.key IN ('lastTestLabelConfirmedAt','lastTestLabelFingerprint','lastTestLabelConnectionType'))||CASE WHEN device.test->>'verificationMode' IS DISTINCT FROM 'OPERATOR_CHALLENGE'
            AND device.test->>'status' IN ('CLAIMED','ACKED','FAILED') AND device.test ? 'claimedAt'
          THEN jsonb_build_object('pendingLocalAgentTestLabel',jsonb_build_object(
            'testJobId',device.test->>'testJobId','expiresAt',device.test->>'expiresAt',
            'status',device.test->>'status','claimedAt',device.test->>'claimedAt'))
          ELSE '{}'::jsonb END AS metadata,
          CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',printer.id,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',printer."connectionType",'deliveryMode',printer."deliveryMode",
        'printerRegistrationId',printer."printerRegistrationId",'nativePrinterId',printer."nativePrinterId",
        'deviceFingerprint',printer."deviceFingerprint",'agentId',printer."agentId",'commandLanguage',printer."commandLanguage",
        'capabilitySummary',printer."capabilitySummary",'calibrationProfile',printer."calibrationProfile",
        'ipAddress',printer."ipAddress",'host',printer.host,'port',printer.port,'printerUri',printer."printerUri",
        'resourcePath',printer."resourcePath",'tlsEnabled',printer."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS "diagnosticVerification",printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        CROSS JOIN LATERAL (SELECT printer.metadata->'pendingLocalAgentTestLabel' AS test) device
        WHERE printer.id=p_subject_id AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN'
          AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
        OR printer."assignedUserId"=actor."userId"
        OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        )
      )
      ) p
    );
  END IF;

  IF p_operation='PRINTER_STATUS' THEN
    IF p_subject_id IS DISTINCT FROM actor."userId" THEN
      RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    SELECT pr.id INTO target_registration_id
      FROM public."PrinterRegistration" pr
      WHERE pr."userId"=actor."userId" AND pr."revokedAt" IS NULL
        AND pr."trustStatus"<>'REVOKED'::public."PrinterTrustStatus"
      ORDER BY pr."approvedAt" DESC NULLS LAST,pr."lastSeenAt" DESC NULLS LAST,pr."updatedAt" DESC
      LIMIT 1;
    PERFORM set_config('app.printing_registration_id',coalesce(target_registration_id,''),true);
    RETURN (
      WITH registration AS (
        SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId",
          pr."agentId",pr."deviceFingerprint",pr."trustStatus",pr."trustReason",
          pr."approvedAt",pr."lastSeenAt",pr."updatedAt"
        FROM public."PrinterRegistration" pr
        WHERE pr.id=target_registration_id
      ), attestation AS (
        SELECT pa.id,pa."printerRegistrationId",pa.metadata,pa."expiresAt",pa."trustValid",
          pa."signatureValid",pa."attestedAt",pa."rejectionReason",pa."createdAt",
          coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp(),false) AS session_connected,
          ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior WHERE prior."registrationId"=pa."printerRegistrationId"
          )) OR coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp()
            AND active_session."lastSignedHeartbeatAt">transaction_timestamp()-interval '35 seconds',false)) AS session_authorized
        FROM public."PrinterAttestation" pa
        JOIN registration pr ON pr.id=pa."printerRegistrationId"
        LEFT JOIN LATERAL (
            SELECT s."connectionState",s."revokedAt",s."expiresAt",s."lastSignedHeartbeatAt"
            FROM public."PrinterAgentSession" s
            WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
              AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
              AND s.metadata->>'printerId'=pa.metadata->>'printerId'
              AND s.metadata->>'manufacturerId'=pr."userId"
              AND s.metadata->>'orgId' IS NOT DISTINCT FROM pr."orgId"
              AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM pr."licenseeId"
        ) active_session ON true
        WHERE NOT (pa.metadata ? 'operation')
          AND (pa.metadata->>'source'='PERSISTENT_SESSION' OR NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior
            WHERE prior."registrationId"=pa."printerRegistrationId"
          ))
        ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
      )
      SELECT CASE WHEN pr.id IS NULL THEN jsonb_build_object(
        'connected',false,'trusted',false,'compatibilityMode',false,
        'eligibleForPrinting',false,'requiredForPrinting',true,
        'connectionClass','BLOCKED','stale',true,
        'securePrinterSession',false,'freshHelperHeartbeat',false,
        'helperConnection',false,'eligiblePrinter',false,
        'missingFields',jsonb_build_array('printerRegistration','freshHelperHeartbeat',
          'helperConnection','eligiblePrinter','securePrinterSession','selectedPrinter'),
        'registrationId',NULL,'lastHeartbeatAt',NULL,'ageSeconds',NULL,
        'error','No printer registration'
      ) ELSE (
        coalesce(pa.metadata,'{}'::jsonb)
        ||jsonb_build_object(
          'connected',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized END,
          'printerAvailable',coalesce((pa.metadata->>'connected')::boolean,false) AND pa."expiresAt">transaction_timestamp(),
          'trusted',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'compatibilityMode',false,
          'requiredForPrinting',true,
          'diagnosticRecoveryRequired',coalesce(diagnostic.pending,false),
          'diagnosticRecoveryId',diagnostic.id,
          'diagnosticRecoveryRequested',coalesce(diagnostic.requested,false),
          'diagnosticVerification',diagnostic.verification,
          'eligibleForDiagnostic',coalesce(diagnostic_transport.ready,false),
          'eligibleForPrinting',coalesce(diagnostic_transport.ready,false)
            AND coalesce(diagnostic.configuration_verified,false),
          'connectionClass',CASE WHEN pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            THEN 'TRUSTED' ELSE 'BLOCKED' END,
          'stale',pa."expiresAt"<=transaction_timestamp() OR NOT pa.session_authorized,
          'securePrinterSession',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'freshHelperHeartbeat',pa."expiresAt">transaction_timestamp() AND pa.session_authorized,
          'helperConnection',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized END,
          'eligiblePrinter',coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'',
          'missingFields','[]'::jsonb,
          'registrationId',pr.id,'agentId',pr."agentId",
          'deviceFingerprint',pr."deviceFingerprint",'trustStatus',pr."trustStatus",
          'persistentSessionRequired',true,
          'persistentSessionCapable',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION',false),
          'persistentSessionDisconnected',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected,false),
          'trustReason',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale' ELSE pr."trustReason" END,'lastHeartbeatAt',pa."attestedAt",
          'ageSeconds',greatest(0,extract(epoch FROM transaction_timestamp()-pa."attestedAt")::integer),
          'signedAttestation',jsonb_build_object(
            'required',true,'present',true,'signatureValid',pa."signatureValid",
            'fresh',pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized,
            'issuedAt',pa.metadata->>'heartbeatIssuedAt','rejectReason',pa."rejectionReason"
          ),
          'error',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale'
            WHEN pa."trustValid" AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized
            THEN NULL ELSE coalesce(pa."rejectionReason",pr."trustReason",'Printer attestation stale') END
        )
      ) END
      FROM (SELECT 1) seed
      LEFT JOIN registration pr ON true
      LEFT JOIN attestation pa ON true
      LEFT JOIN LATERAL (
          SELECT coalesce(device.test->>'status','') NOT IN ('CONFIRMED','UNKNOWN')
                 AND (device.test ? 'claimedAt' OR device.test->>'status' IN ('CLAIMED','ACKED')) AS pending,
            device.test->>'testJobId' AS id, (device.test ? 'recoveryRequestId') AS requested,
            NOT (coalesce(p.metadata->>'operatorVerificationRequired','')='true' OR coalesce(p.metadata ? 'lastOperatorVerifiedDiagnostic',false)) OR coalesce((p.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=p.id
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND p.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled"),false) AS configuration_verified,
            CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',p.id,
            'settledIntentId',CASE WHEN device.test->>'status' IN ('CONFIRMED','UNKNOWN')
              OR (NOT (device.test ? 'claimedAt') AND (
                device.test->>'status'='EXPIRED'
                OR (device.test->>'status'='PENDING' AND nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp())
              ))
              THEN device.test->>'intentId' END,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',p."connectionType",'deliveryMode',p."deliveryMode",
        'printerRegistrationId',p."printerRegistrationId",'nativePrinterId',p."nativePrinterId",
        'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",'commandLanguage',p."commandLanguage",
        'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
        'ipAddress',p."ipAddress",'host',p.host,'port',p.port,'printerUri',p."printerUri",
        'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS verification FROM public."Printer" p
          CROSS JOIN LATERAL (SELECT p.metadata->'pendingLocalAgentTestLabel' AS test) device
          WHERE (p.id=pa.metadata->>'printerId' OR (
            pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
            AND p."nativePrinterId"=coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId')
          ))
            AND p."printerRegistrationId"=pr.id AND p."assignedUserId"=pr."userId"
            AND p."licenseeId" IS NOT DISTINCT FROM pr."licenseeId"
            AND p."orgId" IS NOT DISTINCT FROM pr."orgId"
            AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
          ORDER BY (p.id=pa.metadata->>'printerId') DESC NULLS LAST
          LIMIT 1
      ) diagnostic ON true
      CROSS JOIN LATERAL (SELECT pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
            AND NOT coalesce(diagnostic.pending,false)
            AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'' AS ready) diagnostic_transport
    );
  END IF;

  IF p_operation IN ('JOB','REISSUE') THEN
    SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",j.status,
      j."printMode",j."pipelineState",j."payloadType",j."payloadHash",j.quantity,j."itemCount",
      j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
      j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
      j."createdAt",j."updatedAt" INTO STRICT job_row
      FROM public."PrintJob" j WHERE j.id=target_job_id;
    RETURN jsonb_build_object(
      'job',to_jsonb(job_row),
      'session',(SELECT to_jsonb(ps) FROM (
        SELECT session.id,session."printJobId",session."batchId",session."manufacturerId",
          session."printerRegistrationId",session."printerId",session.status,session."totalItems",
          session."issuedItems",session."confirmedItems",session."frozenItems",session."failedReason",
          session."startedAt",session."completedAt",session."createdAt",session."updatedAt"
        FROM public."PrintSession" session WHERE session."printJobId"=job_row.id
      ) ps),
      'items',coalesce((SELECT jsonb_agg(
        jsonb_build_object(
          'id',pi.id,'printSessionId',pi."printSessionId",'qrCodeId',pi."qrCodeId",'code',pi.code,
          'state',pi.state,'pipelineState',pi."pipelineState",'issueSequence',pi."issueSequence",
          'attemptCount',pi."attemptCount",'deviceJobRef',pi."deviceJobRef",
          'dispatchMetadata',pi."dispatchMetadata",'confirmationEvidence',pi."confirmationEvidence",
          'issuedAt',pi."issuedAt",'dispatchedAt',pi."dispatchedAt",'agentAckedAt',pi."agentAckedAt",
          'confirmationDeadlineAt',pi."confirmationDeadlineAt",'printConfirmedAt',pi."printConfirmedAt",
          'closedAt',pi."closedAt",'frozenAt',pi."frozenAt",'failedAt',pi."failedAt",
          'failureReason',pi."failureReason",'deadLetterReason',pi."deadLetterReason",
          'createdAt',pi."createdAt",'updatedAt',pi."updatedAt",
          'qrCode',jsonb_build_object('id',q.id,'code',q.code,'displayCode',q."displayCode",'status',q.status)
        ) ORDER BY pi."issueSequence" NULLS LAST,pi.id
      ) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        JOIN public."QRCode" q ON q.id=pi."qrCodeId"
        WHERE ps."printJobId"=job_row.id),'[]'::jsonb)
    );
  END IF;

  IF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    RETURN (
      SELECT to_jsonb(r)||jsonb_build_object(
        'originalPrintJob',jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'printMode',j."printMode",'pipelineState',j."pipelineState",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        )
      )
      FROM (
        SELECT request.id,request."originalPrintJobId",request."replacementPrintJobId",
          request."requestedByUserId",request."approvedByUserId",request."licenseeId",
          request."manufacturerId",request."batchId",request."requestedByRole",
          request."targetApproverRole",request.quantity,request."affectedRangeStart",
          request."affectedRangeEnd",request."decisionNote",request."approvalReferenceId",
          request.status,request.reason,request."rejectionReason",request."approvedAt",
          request."rejectedAt",request."executedAt",request."createdAt",request."updatedAt"
        FROM public."PrintReissueRequest" request WHERE request.id=p_subject_id
      ) r
      JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
      JOIN public."Batch" b ON b.id=j."batchId"
      JOIN public."Printer" p ON p.id=j."printerId"
    );
  END IF;

  IF p_operation='REISSUE_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
      FROM (
        SELECT r.id,r."originalPrintJobId",r."replacementPrintJobId",r."requestedByUserId",
          r."approvedByUserId",r."licenseeId",r."manufacturerId",r."batchId",r."requestedByRole",
          r."targetApproverRole",r.quantity,r."affectedRangeStart",r."affectedRangeEnd",
          r."decisionNote",r."approvalReferenceId",r.status,r.reason,r."rejectionReason",
          r."approvedAt",r."rejectedAt",r."executedAt",r."createdAt",r."updatedAt",
          jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        ) AS "originalPrintJob"
        FROM public."PrintReissueRequest" r
        JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
        JOIN public."Batch" b ON b.id=j."batchId" AND b.id=r."batchId" AND b."licenseeId"=r."licenseeId"
        JOIN public."Licensee" l ON l.id=b."licenseeId" AND l."isActive" AND l."suspendedAt" IS NULL
        JOIN public."Organization" o ON o.id=l."orgId" AND o."isActive"
        JOIN public."Printer" p ON p.id=j."printerId"
        WHERE (nullif(p_options->>'status','') IS NULL OR r.status::text=p_options->>'status')
          AND (
            actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            OR (actor.role='LICENSEE_ADMIN' AND r."licenseeId"=actor."licenseeId" AND l."orgId"=actor."organizationId")
            OR (actor.role='MANUFACTURER_ADMIN' AND r."requestedByUserId"=actor."userId"
              AND b."manufacturerId"=actor."userId" AND EXISTS (
                SELECT 1 FROM public."ManufacturerLicenseeLink" ml
                WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
              ))
          )
        ORDER BY r."createdAt" DESC,r.id DESC
        LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,50),1),200)
      ) x
    ),'[]'::jsonb);
  END IF;

  IF p_operation='ATTENTION_QUEUE' THEN
    RETURN (
      WITH scoped AS (
        SELECT j.id,j."jobNumber",j.status,j."pipelineState",j."updatedAt"
        FROM public."PrintJob" j
        JOIN public."Batch" b ON b.id=j."batchId"
        WHERE (
          j.status IN ('PENDING'::public."PrintJobStatus",'SENT'::public."PrintJobStatus")
          OR j."pipelineState" IN (
            'QUEUED'::public."PrintPipelineState",'PREFLIGHT_OK'::public."PrintPipelineState",
            'SENT_TO_PRINTER'::public."PrintPipelineState",'PRINTER_ACKNOWLEDGED'::public."PrintPipelineState",
            'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState"
          )
        )
        AND (
          (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            AND (nullif(p_options->>'licenseeId','') IS NULL OR b."licenseeId"=p_options->>'licenseeId'))
          OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
          OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
            SELECT 1 FROM public."ManufacturerLicenseeLink" ml
            WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
          ))
        )
      )
      SELECT jsonb_build_object(
        'count',(SELECT count(*) FROM scoped),
        'latest',(SELECT to_jsonb(x) FROM scoped x ORDER BY x."updatedAt" DESC,x.id DESC LIMIT 1)
      )
    );
  END IF;

  page_limit:=LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,100),1),500);
  RETURN coalesce((
    SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
    FROM (
      SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",
        j.status,j."printMode",j."pipelineState",j.quantity,j."itemCount",
        j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
        j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
        j."createdAt",j."updatedAt"
      FROM public."PrintJob" j
      JOIN public."Batch" b ON b.id=j."batchId"
      WHERE (nullif(p_options->>'batchId','') IS NULL OR j."batchId"=p_options->>'batchId')
        AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
        OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
        ))
      )
      ORDER BY j."createdAt" DESC,j.id DESC LIMIT page_limit
    ) x
  ),'[]'::jsonb);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_printer_administration(p_capability text, p_purpose text, p_request_id text, p_operation text, p_printer_id text, p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  printer_row record;
  scope_licensee text;
  scope_org text;
  now_at timestamp without time zone:=transaction_timestamp();
  new_id text:=coalesce(nullif(p_printer_id,''),gen_random_uuid()::text);
  audit_action text;
  maintenance_scope text;
  maintenance_printers text[];
  maintenance_inventory jsonb;
  maintenance_snapshot jsonb;
  maintenance_binding jsonb;
  maintenance_registration record;
  retirement_in_flight boolean;
BEGIN
  IF p_purpose<>'printing-printer-admin'
     OR p_operation NOT IN (
       'CREATE','UPDATE','DELETE','RELINK','RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE',
       'AUDIT_TEST','AUDIT_TEST_LABEL_ATTENTION','AUDIT_TEST_LABEL_CONFIRMED',
       'AUDIT_TEST_LABEL_QUEUED','AUDIT_DISCOVERY'
     )
     OR (p_operation<>'CREATE' AND p_printer_id !~* '^[0-9a-f-]{36}$')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  PERFORM set_config('app.printing_operation', 'printing-printer-admin-'||lower(CASE WHEN p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')
      THEN 'MAINTENANCE_INVENTORY' WHEN p_operation='MAINTENANCE_HOLD_REQUEST' THEN 'MAINTENANCE_REQUEST' ELSE p_operation END),true),
          set_config('app.printing_printer_id',new_id,true);

  IF p_operation='CREATE' THEN
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId"
      ELSE nullif(p_payload->>'licenseeId','') END;
    SELECT l."orgId" INTO STRICT scope_org FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=scope_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."organizationId" IS DISTINCT FROM scope_org
      OR actor."licenseeId" IS DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  ELSE
    SELECT p.id,p.name,p.vendor,p.model,p."connectionType",p."commandLanguage",p."ipAddress",p.host,p.port,
      p."resourcePath",p."tlsEnabled",p."printerUri",p."deliveryMode",p."gatewayId",p."gatewayLastSeenAt",
      p."gatewayStatus",p."gatewayLastError",p."nativePrinterId",p."agentId",p."deviceFingerprint",
      p."printerRegistrationId",p."orgId",p."licenseeId",p."assignedUserId",p."createdByUserId",
      p."isActive",p."isDefault",p."lastSeenAt",p."lastValidatedAt",p."lastValidationStatus",
      p."lastValidationMessage",p."capabilitySummary",p."calibrationProfile",p.metadata,p."createdAt",p."updatedAt"
      INTO printer_row FROM public."Printer" p WHERE p.id=p_printer_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=printer_row."licenseeId";
    scope_org:=printer_row."orgId";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."licenseeId" IS DISTINCT FROM scope_licensee
      OR actor."organizationId" IS DISTINCT FROM scope_org
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT (
      (
        p_operation='RELINK' AND printer_row."connectionType"='LOCAL_AGENT'
        AND (printer_row."assignedUserId"=actor."userId" OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        ))
      )
      OR (
        (p_operation LIKE 'AUDIT_%' OR p_operation IN ('RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')) AND printer_row."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer_row."licenseeId"
        )
      )
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;

  PERFORM set_config('app.printing_licensee_id',coalesce(scope_licensee,''),true),
          set_config('app.printing_organization_id',coalesce(scope_org,''),true);
  IF p_operation IN ('MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
    IF printer_row."printerRegistrationId" IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr WHERE pr.id=printer_row."printerRegistrationId"
        AND pr."userId" IS NOT DISTINCT FROM printer_row."assignedUserId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF p_operation IN ('MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      maintenance_binding:=p_payload->'binding';
      IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
         OR printer_row."printerRegistrationId" IS NULL
         OR NOT EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id AND p."isActive")
         OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id<>printer_row.id AND p."isActive"
           AND p."printerRegistrationId"=printer_row."printerRegistrationId")
         OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
         OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
         OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM actor."userId"
         OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
         OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
         OR coalesce(maintenance_binding->>'tokenHash','') !~ '^[a-f0-9]{64}$'
         OR coalesce(maintenance_binding->>'runtimeSha256','') !~ '^[a-f0-9]{64}$'
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
             AND pr."agentId"=maintenance_binding->>'agentId' AND pr."deviceFingerprint"=maintenance_binding->>'deviceFingerprint')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='MAINTENANCE_HOLD_REQUEST' THEN
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'HOLD_REQUEST',actor."userId",
          jsonb_build_object('binding',maintenance_binding,'requestId',p_request_id));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            'CONNECTOR_MAINTENANCE_HOLD_REQUESTED','Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
    END IF;
    IF p_operation IN ('MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
        WHERE CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN p."printerRegistrationId"=printer_row."printerRegistrationId"
          WHEN printer_row."gatewayId" IS NOT NULL THEN p."gatewayId"=printer_row."gatewayId"
            AND p."orgId" IS NOT DISTINCT FROM scope_org AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee
            AND p."assignedUserId" IS NOT DISTINCT FROM printer_row."assignedUserId"
          ELSE p.id=printer_row.id END;
      PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true);
      -- Only PRINT_CONFIRMED/CLOSED with a durable confirmation timestamp are
      -- settled. Legacy backfill also writes that timestamp (without JSON
      -- evidence). FAILED/FROZEN/CANCELLED remain governably reissuable; even a
      -- never-issued RESERVED item is pending work and must be reconciled.
      -- One bounded workset feeds inventory, authorization and consumption.
      WITH unresolved AS MATERIALIZED (
        SELECT pi.id,pi.state,pi."attemptCount",pi."printSessionId",pi."deviceJobRef",pi."failureReason",
          pi."pipelineState",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."confirmationDeadlineAt",
          pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",ps."printJobId"
        FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=ANY(maintenance_printers)
          AND NOT (pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)
        ORDER BY pi.id LIMIT 513
      )
      SELECT jsonb_build_object(
        'jobs',coalesce((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM (
          SELECT id,status,"printerId","pipelineState" FROM public."PrintJob"
          WHERE id IN (SELECT "printJobId" FROM unresolved)) j),'[]'::jsonb),
        'items',coalesce((SELECT jsonb_agg(to_jsonb(i)-'printJobId' ORDER BY i.id) FROM unresolved i),'[]'::jsonb),
        'settledHistory',jsonb_build_object('items',(SELECT count(*) FROM public."PrintItem" pi
          JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
          WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)))
        INTO maintenance_inventory;
      -- Completed diagnostic leases remain in the checkpoint audit history;
      -- only ambiguous leases require per-operation reconciliation evidence.
      maintenance_inventory:=maintenance_inventory||jsonb_build_object(
        'diagnostics',(SELECT coalesce(jsonb_object_agg(lease.key,lease.value),'{}'::jsonb)
          FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IS DISTINCT FROM 'CONFIRMED' AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'),
        'settledDiagnostics',(SELECT count(*) FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IN ('CONFIRMED','REJECTED_PRE_DISPATCH')),
        'localDiagnostics',coalesce((SELECT jsonb_agg(jsonb_build_object('printerId',p.id,'job',CASE WHEN p.metadata->'pendingLocalAgentTestLabel'->>'verificationMode'='OPERATOR_CHALLENGE'
          THEN jsonb_build_object('testJobId',p.metadata->'pendingLocalAgentTestLabel'->>'testJobId',
            'status',p.metadata->'pendingLocalAgentTestLabel'->>'status',
            'expiresAt',p.metadata->'pendingLocalAgentTestLabel'->>'expiresAt',
            'claimedAt',p.metadata->'pendingLocalAgentTestLabel'->>'claimedAt',
            'ackedAt',p.metadata->'pendingLocalAgentTestLabel'->>'ackedAt',
            'deviceJobRef',p.metadata->'pendingLocalAgentTestLabel'->'ackMetadata'->>'deviceJobRef')
          ELSE p.metadata->'pendingLocalAgentTestLabel' END) ORDER BY p.id)
          FROM public."Printer" p WHERE p.id=ANY(maintenance_printers) AND p.metadata ? 'pendingLocalAgentTestLabel'
            AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')),'[]'::jsonb));
      -- LIMIT is a detection bound, never a truncated authorizable inventory.
      IF jsonb_array_length(maintenance_inventory->'items')>512 OR octet_length(maintenance_inventory::text)>1000000
      THEN RAISE EXCEPTION 'MAINTENANCE_WORKSET_TOO_LARGE' USING ERRCODE='54000',
        HINT='Keep dispatch fenced. Reconcile accepted work through its authenticated confirmation lifecycle. Do not split evidence, discard records or reset uncertain items; larger unresolved sets require a separately governed bounded reconciliation protocol.';
      END IF;
      IF p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        IF p_payload->'windowsDrain'->>'localWorkIdle' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'socketClosed' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'deviceIdle' IS DISTINCT FROM 'true'
           OR coalesce(p_payload->'windowsDrain'->>'journalSha256','') !~ '^[a-f0-9]{64}$'
           OR maintenance_inventory->'diagnostics'<>'{}'::jsonb
           OR maintenance_inventory->'localDiagnostics'<>'[]'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
             WHERE NOT coalesce((item->>'state'='RESERVED' AND item->>'attemptCount'='0'
                 AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL
                 AND item->>'agentAckedAt' IS NULL AND item->>'deviceJobRef' IS NULL)
               OR (item->>'state'='FROZEN' AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
                 AND item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256'=p_payload->'windowsDrain'->>'journalSha256'),false))
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'HOLD_READY' ELSE 'HOLD_RELEASE' END,
          actor."userId",jsonb_build_object('binding',maintenance_binding,
            'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
            'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'CONNECTOR_MAINTENANCE_HOLD_READY'
              ELSE 'CONNECTOR_MAINTENANCE_HOLD_RELEASED' END,'Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
      IF p_operation='MAINTENANCE_INVENTORY' THEN
        RETURN maintenance_snapshot||jsonb_build_object('inventory',maintenance_inventory,
          'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'));
      END IF;
      IF p_operation IN ('MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE') THEN
        IF p_operation='MAINTENANCE_RELEASE' THEN p_payload:=p_payload||jsonb_build_object('binding',p_payload->'evidence'->'binding'); END IF;
        RETURN app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_CONSUME' THEN 'CONSUME' WHEN 'MAINTENANCE_RELEASE' THEN 'RELEASE' ELSE 'VERIFY' END,actor."userId",
          p_payload||jsonb_build_object('workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
      END IF;
      maintenance_binding:=p_payload->'evidence'->'binding';
      IF jsonb_typeof(maintenance_binding) IS DISTINCT FROM 'object' OR
        jsonb_typeof(p_payload->'evidence'->'reconciliations') IS DISTINCT FROM 'array' OR
        printer_row."printerRegistrationId" IS NULL OR maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
        OR p_payload->'evidence'->>'workDigest' IS DISTINCT FROM encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')
        OR coalesce(p_payload->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$'
        OR coalesce((p_payload->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp()
        OR coalesce((p_payload->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<(maintenance_snapshot->>'requestedAt')::timestamptz
        OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
        OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
        OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
        OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM printer_row."assignedUserId"
        OR maintenance_binding->>'fenceRequestId' IS DISTINCT FROM maintenance_snapshot->>'requestId'
        OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
        OR coalesce(maintenance_binding->>'sourceVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR coalesce(maintenance_binding->>'targetVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR maintenance_binding->>'sourceVersion'=maintenance_binding->>'targetVersion'
        OR string_to_array(maintenance_binding->>'targetVersion','.')::integer[]<=string_to_array(maintenance_binding->>'sourceVersion','.')::integer[]
        OR coalesce(maintenance_binding->>'statePath','')=''
        OR EXISTS(SELECT 1 FROM unnest(ARRAY['sourceSha256','targetSha256','installerSha256','stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256']) field
          WHERE coalesce(maintenance_binding->>field,'') !~ '^[a-f0-9]{64}$')
      THEN RAISE EXCEPTION 'MAINTENANCE_EVIDENCE_MISMATCH' USING ERRCODE='42501'; END IF;
      SELECT pr."agentId",pr."deviceFingerprint",pr."publicKeyPem" INTO STRICT maintenance_registration FROM public."PrinterRegistration" pr
        WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=printer_row."assignedUserId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL;
      IF maintenance_binding->>'publicKeySha256' IS DISTINCT FROM encode(sha256(convert_to(maintenance_registration."publicKeyPem",'UTF8')),'hex') OR
        maintenance_binding->>'agentId' IS DISTINCT FROM maintenance_registration."agentId" OR
        maintenance_binding->>'deviceFingerprint' IS DISTINCT FROM maintenance_registration."deviceFingerprint"
      THEN RAISE EXCEPTION 'MAINTENANCE_IDENTITY_MISMATCH' USING ERRCODE='42501'; END IF;
      -- Reconciliation is an audit record, never a retry/reset instruction or
      -- a claim that the legacy binary supports native drain acknowledgement.
      IF EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
        WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
          WHERE r->>'itemId'=item->>'id' AND (r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY')
            OR (r->>'outcome'='PROTECTED_UNKNOWN' AND item->>'state'='FROZEN'
              AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
              AND item->'dispatchMetadata'->'upgradeNoReplay'->>'entrySha256'=r->>'reference'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'isolationEvidence') proof
                WHERE proof->>'kind'='connector-work-inventory' AND proof->>'sha256'=
                  item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256')))
            AND length(coalesce(r->>'reference',''))>0))
        OR EXISTS(SELECT 1 FROM jsonb_each(maintenance_inventory->'diagnostics') lease
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=lease.key AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'localDiagnostics') diagnostic
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=diagnostic->'job'->>'testJobId' AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      THEN RAISE EXCEPTION 'MAINTENANCE_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      RETURN app_rls.printing_maintenance_gate(maintenance_scope,'AUTHORIZE',actor."userId",
        jsonb_build_object('binding',maintenance_binding,'tokenHash',p_payload->>'tokenHash',
          'expiresAt',p_payload->'evidence'->>'expiresAt','evidence',p_payload->'evidence'));
    END IF;
    RETURN app_rls.printing_maintenance_gate(maintenance_scope,
      CASE p_operation WHEN 'MAINTENANCE_REQUEST' THEN 'REQUEST' WHEN 'DIAGNOSTIC_LEASE' THEN 'LEASE' WHEN 'DIAGNOSTIC_COMPLETE' THEN 'COMPLETE' WHEN 'DIAGNOSTIC_ABORT' THEN 'ABORT' ELSE 'STATUS' END,
      actor."userId",p_payload||jsonb_build_object('requestId',p_request_id,'printerId',printer_row.id));
  END IF;
  IF p_operation IN ('UPDATE','DELETE','RELINK') THEN
    PERFORM app_rls.printing_maintenance_gate(CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;

  IF p_operation='CREATE' THEN
    IF p_payload->>'connectionType' NOT IN ('NETWORK_DIRECT','NETWORK_IPP')
       OR length(btrim(coalesce(p_payload->>'name',''))) NOT BETWEEN 2 AND 180
       OR nullif(p_payload->>'gatewaySecretHash','') IS NOT NULL
          AND p_payload->>'gatewaySecretHash' !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    INSERT INTO public."Printer"(
      id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewaySecretHash",
      "gatewayStatus","gatewayLastError","orgId","licenseeId","createdByUserId","isActive",
      "isDefault","capabilitySummary","calibrationProfile","createdAt","updatedAt"
    ) VALUES (
      new_id,btrim(p_payload->>'name'),nullif(btrim(p_payload->>'vendor'),''),
      nullif(btrim(p_payload->>'model'),''),
      (p_payload->>'connectionType')::public."PrinterConnectionType",
      coalesce(nullif(p_payload->>'commandLanguage',''),'AUTO')::public."PrinterCommandLanguage",
      nullif(btrim(p_payload->>'ipAddress'),''),nullif(btrim(p_payload->>'host'),''),
      coalesce((p_payload->>'port')::integer,
        CASE WHEN p_payload->>'connectionType'='NETWORK_IPP' THEN 631 ELSE 9100 END),
      nullif(btrim(p_payload->>'resourcePath'),''),
      coalesce((p_payload->>'tlsEnabled')::boolean,false),nullif(btrim(p_payload->>'printerUri'),''),
      coalesce(nullif(p_payload->>'deliveryMode',''),'DIRECT')::public."PrinterDeliveryMode",
      nullif(p_payload->>'gatewayId',''),nullif(p_payload->>'gatewaySecretHash',''),
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'PENDING' END,
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'Gateway has not checked in yet.' END,
      scope_org,scope_licensee,actor."userId",coalesce((p_payload->>'isActive')::boolean,true),
      coalesce((p_payload->>'isDefault')::boolean,false),p_payload->'capabilitySummary',
      p_payload->'calibrationProfile',now_at,now_at
    ) RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='UPDATE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       AND p_payload - ARRAY['lastValidationStatus','lastValidationMessage','metadata']::text[] <> '{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."Printer" SET
      name=coalesce(nullif(btrim(p_payload->>'name'),''),name),
      vendor=CASE WHEN p_payload ? 'vendor' THEN nullif(btrim(p_payload->>'vendor'),'') ELSE vendor END,
      model=CASE WHEN p_payload ? 'model' THEN nullif(btrim(p_payload->>'model'),'') ELSE model END,
      "commandLanguage"=coalesce(nullif(p_payload->>'commandLanguage','')::public."PrinterCommandLanguage","commandLanguage"),
      "ipAddress"=CASE WHEN p_payload ? 'ipAddress' THEN nullif(btrim(p_payload->>'ipAddress'),'') ELSE "ipAddress" END,
      host=CASE WHEN p_payload ? 'host' THEN nullif(btrim(p_payload->>'host'),'') ELSE host END,
      port=coalesce((p_payload->>'port')::integer,port),
      "resourcePath"=CASE WHEN p_payload ? 'resourcePath' THEN nullif(btrim(p_payload->>'resourcePath'),'') ELSE "resourcePath" END,
      "tlsEnabled"=coalesce((p_payload->>'tlsEnabled')::boolean,"tlsEnabled"),
      "printerUri"=CASE WHEN p_payload ? 'printerUri' THEN nullif(btrim(p_payload->>'printerUri'),'') ELSE "printerUri" END,
      "deliveryMode"=coalesce(nullif(p_payload->>'deliveryMode','')::public."PrinterDeliveryMode","deliveryMode"),
      "gatewayId"=coalesce(nullif(p_payload->>'gatewayId',''),"gatewayId"),
      "gatewaySecretHash"=coalesce(nullif(p_payload->>'gatewaySecretHash',''),"gatewaySecretHash"),
      "gatewayStatus"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'PENDING' ELSE "gatewayStatus" END,
      "gatewayLastError"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'Gateway has not checked in yet.' ELSE "gatewayLastError" END,
      "isActive"=coalesce((p_payload->>'isActive')::boolean,"isActive"),
      "isDefault"=coalesce((p_payload->>'isDefault')::boolean,"isDefault"),
      "capabilitySummary"=coalesce(p_payload->'capabilitySummary',"capabilitySummary"),
      "calibrationProfile"=coalesce(p_payload->'calibrationProfile',"calibrationProfile"),
      metadata=CASE WHEN printer_row."connectionType"='LOCAL_AGENT' AND p_payload ? 'metadata' THEN
        (p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'])
        || (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(metadata,'{}'::jsonb)) e
            WHERE e.key IN ('pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'))
        ELSE coalesce(p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement',
          'diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'],metadata) END,
      "lastValidatedAt"=CASE WHEN p_payload ? 'lastValidationStatus' THEN now_at ELSE "lastValidatedAt" END,
      "lastValidationStatus"=coalesce(nullif(left(p_payload->>'lastValidationStatus',80),''),"lastValidationStatus"),
      "lastValidationMessage"=CASE WHEN p_payload ? 'lastValidationMessage'
        THEN nullif(left(p_payload->>'lastValidationMessage',500),'') ELSE "lastValidationMessage" END,
      "updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
	  ELSIF p_operation='RELINK' THEN
	    PERFORM set_config(
	      'app.printing_registration_id',
	      coalesce(nullif(p_payload->>'printerRegistrationId',''),''),
	      true
	    );
	    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=nullif(p_payload->>'printerRegistrationId','')
        AND pr."userId"=actor."userId" AND pr."trustStatus"='TRUSTED'
        AND pr."revokedAt" IS NULL
    ) OR NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND pa."trustValid" AND pa."signatureValid" AND pa."expiresAt">now_at
        AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(coalesce(pa.metadata->'printers','[]'::jsonb)) inventory
          WHERE coalesce(inventory->>'printerId',inventory->>'id')=nullif(p_payload->>'nativePrinterId','')
        )
    ) THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_payload->>'printerRegistrationId')::text,'CHECK',NULL,'{}'::jsonb);
    UPDATE public."Printer" SET "isDefault"=false,"updatedAt"=now_at
      WHERE "assignedUserId"=actor."userId" AND "connectionType"='LOCAL_AGENT'
        AND id<>p_printer_id;
    UPDATE public."Printer" SET
      "printerRegistrationId"=NULL,"nativePrinterId"=NULL,
      "agentId"=NULL,"deviceFingerprint"=NULL,
      "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RELINKED',
      "lastValidationMessage"='Superseded by an explicit printer relink',
      "updatedAt"=now_at
      WHERE id<>p_printer_id
        AND "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND "nativePrinterId"=nullif(p_payload->>'nativePrinterId','')
        AND "assignedUserId"=actor."userId"
        AND "orgId" IS NOT DISTINCT FROM scope_org
        AND "licenseeId" IS NOT DISTINCT FROM scope_licensee
        AND "connectionType"='LOCAL_AGENT';
    UPDATE public."Printer" SET
      "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId',''),
      "nativePrinterId"=nullif(p_payload->>'nativePrinterId',''),
      "agentId"=nullif(p_payload->>'agentId',''),
      "deviceFingerprint"=nullif(p_payload->>'deviceFingerprint',''),
      "assignedUserId"=actor."userId","isActive"=true,"isDefault"=true,
      "lastSeenAt"=now_at,"lastValidatedAt"=now_at,"lastValidationStatus"='READY',
      "lastValidationMessage"=NULL,"updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='RETIRE' THEN
    IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR printer_row."printerRegistrationId" IS NULL OR coalesce(p_payload,'{}'::jsonb)<>'{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    SELECT pr.id,pr."trustStatus",pr."revokedAt" INTO maintenance_registration
      FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org
        AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=jsonb_build_array('local',maintenance_registration.id)::text;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF maintenance_snapshot->>'state'='DISPATCH_FENCED'
       AND maintenance_registration."trustStatus"='REVOKED'
       AND maintenance_registration."revokedAt" IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public."Printer" p
         WHERE p."printerRegistrationId"=maintenance_registration.id AND p."isActive")
    THEN RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',true,'dispatchFenced',true); END IF;
    IF maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
       OR maintenance_snapshot->>'requestedBy' IS DISTINCT FROM actor."userId"
       OR coalesce((maintenance_snapshot->>'upgradeInProgress')::boolean,true)
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_FENCE_REQUIRED' USING ERRCODE='55000'; END IF;
    SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
      WHERE p."printerRegistrationId"=maintenance_registration.id
        AND p."assignedUserId"=actor."userId"
        AND p."orgId" IS NOT DISTINCT FROM scope_org
        AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee;
    IF maintenance_printers IS NULL OR NOT printer_row.id=ANY(maintenance_printers)
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true),
            set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true);
    SELECT EXISTS (SELECT 1 FROM public."PrintItem" pi
      JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('ISSUED','AGENT_ACKED'))
      INTO retirement_in_flight;
    PERFORM set_config('app.printing_operation','printing-printer-admin-retire',true);
    IF retirement_in_flight OR EXISTS (
      SELECT 1 FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
      WHERE lease.value->>'state'='ACCEPTED') OR EXISTS (
      SELECT 1 FROM public."Printer" p WHERE p.id=ANY(maintenance_printers)
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED',"revokedAt"=coalesce("revokedAt",now_at),
      "trustReason"='Manufacturer retired connector',"updatedAt"=now_at
      WHERE id=maintenance_registration.id;
    UPDATE public."Printer" SET "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RETIRED',"lastValidationMessage"='Connector registration retired',
      "updatedAt"=now_at WHERE "printerRegistrationId"=maintenance_registration.id
      AND "assignedUserId"=actor."userId" AND "orgId" IS NOT DISTINCT FROM scope_org
      AND "licenseeId" IS NOT DISTINCT FROM scope_licensee;
    PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
      'PRINTER_RETIRED','Printer',printer_row.id,jsonb_build_object('registrationId',maintenance_registration.id));
    RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',false,'dispatchFenced',true);
  ELSIF p_operation='DELETE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       OR EXISTS (SELECT 1 FROM public."PrintJob" j
         WHERE j."printerId"=printer_row.id AND j.status IN ('PENDING','SENT','PAUSED'))
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    DELETE FROM public."Printer" p WHERE p.id=p_printer_id
    RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  END IF;

  audit_action:=CASE p_operation
    WHEN 'AUDIT_TEST' THEN 'PRINTER_TESTED'
    WHEN 'AUDIT_TEST_LABEL_ATTENTION' THEN 'PRINTER_TEST_LABEL_ATTENTION'
    WHEN 'AUDIT_TEST_LABEL_CONFIRMED' THEN 'PRINTER_TEST_LABEL_CONFIRMED'
    WHEN 'AUDIT_TEST_LABEL_QUEUED' THEN 'PRINTER_TEST_LABEL_QUEUED'
    WHEN 'AUDIT_DISCOVERY' THEN 'PRINTER_DISCOVERED'
    ELSE 'PRINTER_'||p_operation END;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,scope_org,scope_licensee,
    audit_action,'Printer',printer_row.id,
    jsonb_build_object('connectionType',printer_row."connectionType",
      'deliveryMode',printer_row."deliveryMode",
      'evidence',coalesce(p_payload->'evidence','{}'::jsonb))
  );
  RETURN (to_jsonb(printer_row)-'metadata')||jsonb_build_object('removed',p_operation='DELETE');
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_test_label_job(p_capability text, p_request_id text, p_operation text, p_printer_id text, p_connector jsonb, p_job jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  connector_actor record;
  registration record;
  printer_row record;
  current_job jsonb;
  next_job jsonb;
  now_at timestamp without time zone:=transaction_timestamp();
  issued_at timestamp without time zone;
  expires_at timestamp without time zone;
  fingerprint jsonb;
  execution_state jsonb;
  server_claim jsonb;
  acknowledgement jsonb;
  reply jsonb;
  attempts jsonb;
  prior_attempt jsonb;
  differences integer;
  attempt_count integer;
  i integer;
  candidate_bytes bytea;
  verifier_bytes bytea;
  verification_deadline timestamptz;
  verification_now timestamptz;

BEGIN
  IF p_operation NOT IN ('QUEUE','CLAIM','ACK','CONFIRM','FAIL','REQUEST_UNKNOWN','SETTLE_UNKNOWN','COMPLETION_UNAVAILABLE','OPERATOR_CONTEXT','OPERATOR_VERIFY')
     OR p_request_id !~* '^[0-9a-f-]{36}$'
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR jsonb_typeof(coalesce(p_connector,'{}'::jsonb))<>'object'
     OR jsonb_typeof(coalesce(p_job,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;

  IF p_operation IN ('QUEUE','REQUEST_UNKNOWN','OPERATOR_CONTEXT','OPERATOR_VERIFY') THEN
    SELECT * INTO STRICT actor
      FROM app_rls.printing_bind_actor(p_capability,'printing-test-label',p_request_id,NULL);
    IF actor.role<>'MANUFACTURER_ADMIN'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_operation','printing-test-label-queue',true),
            set_config('app.printing_printer_id',p_printer_id,true);
    SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
      p."nativePrinterId",p."ipAddress",p.host,p.port,
      jsonb_build_object('connectionType',p."connectionType",'deliveryMode',p."deliveryMode",
        'printerRegistrationId',p."printerRegistrationId",'nativePrinterId',p."nativePrinterId",
        'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",'commandLanguage',p."commandLanguage",
        'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
        'ipAddress',p."ipAddress",'host',p.host,'port',p.port,'printerUri',p."printerUri",
        'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") AS configuration
      INTO STRICT printer_row FROM public."Printer" p
      WHERE p.id=p_printer_id AND p."connectionType"='LOCAL_AGENT' AND p."isActive"
        AND p."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          JOIN public."Licensee" l ON l.id=ml."licenseeId"
          JOIN public."Organization" o ON o.id=l."orgId"
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=p."licenseeId"
            AND p."orgId"=l."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
        )
      FOR UPDATE;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',printer_row."printerRegistrationId")::text,'CHECK',NULL,'{}'::jsonb);
    current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
    verification_now:=clock_timestamp();
    IF p_operation IN ('OPERATOR_CONTEXT','OPERATOR_VERIFY') THEN
      IF current_job->>'verificationMode' IS DISTINCT FROM 'OPERATOR_CHALLENGE'
         OR current_job->>'testJobId' IS DISTINCT FROM p_job->>'testJobId'
         OR current_job->'configuration' IS DISTINCT FROM printer_row.configuration
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED'
             AND pr."revokedAt" IS NULL AND pr."userId"=actor."userId"
             AND pr."orgId"=printer_row."orgId" AND pr."licenseeId"=printer_row."licenseeId")
      THEN RETURN jsonb_build_object('status','DIAGNOSTIC_STATE_CHANGED'); END IF;
      IF p_operation='OPERATOR_CONTEXT' THEN
        RETURN jsonb_build_object('binding',current_job->>'verificationBinding','keyId',current_job->>'verificationKeyId');
      END IF;
      IF coalesce(p_job->>'attemptKey','') !~ '^[a-f0-9]{64}$'
         OR coalesce(p_job->>'attemptFingerprint','') !~ '^[a-f0-9]{64}$'
         OR coalesce(p_job->>'candidate','') !~ '^[a-f0-9]{64}$'
         OR p_job->>'binding' IS DISTINCT FROM current_job->>'verificationBinding'
      THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
      attempts:=coalesce(current_job->'verificationAttempts','[]'::jsonb);
      SELECT entry INTO prior_attempt FROM jsonb_array_elements(attempts) entry
        WHERE entry->>'key'=p_job->>'attemptKey';
      IF prior_attempt IS NOT NULL THEN
        IF prior_attempt->>'fingerprint' IS DISTINCT FROM p_job->>'attemptFingerprint'
        THEN RETURN jsonb_build_object('status','IDEMPOTENCY_CONFLICT'); END IF;
        RETURN prior_attempt->'result';
      END IF;
      IF current_job->>'status' IN ('PENDING','CLAIMED')
      THEN RETURN jsonb_build_object('status','DIAGNOSTIC_NOT_ACKNOWLEDGED'); END IF;
      IF current_job->>'status' IS DISTINCT FROM 'ACKED' OR current_job ? 'recoveryRequestId'
         OR NOT (current_job ? 'serverBoundAck') OR NOT (current_job ? 'serverClaim')
      THEN RETURN jsonb_build_object('status','DIAGNOSTIC_STATE_CHANGED'); END IF;
      verification_deadline:=nullif(current_job->>'verificationExpiresAt','')::timestamptz;
      IF verification_deadline IS NULL OR verification_now>=verification_deadline
      THEN RETURN jsonb_build_object('status','DIAGNOSTIC_VERIFICATION_EXPIRED',
        'recoveryEligibleAt',coalesce(current_job->>'recoveryEligibleAt',current_job->>'expiresAt')); END IF;
      attempt_count:=jsonb_array_length(attempts);
      IF attempt_count>=5 THEN RETURN jsonb_build_object('status','DIAGNOSTIC_VERIFICATION_ATTEMPTS_EXHAUSTED',
        'attemptsRemaining',0,'recoveryEligibleAt',current_job->>'recoveryEligibleAt'); END IF;
      IF coalesce(current_job->>'verifier','') !~ '^[a-f0-9]{64}$'
      THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
      candidate_bytes:=decode(p_job->>'candidate','hex');
      verifier_bytes:=decode(current_job->>'verifier','hex');
      differences:=0;
      FOR i IN 0..31 LOOP
        differences:=differences | (get_byte(candidate_bytes,i) # get_byte(verifier_bytes,i));
      END LOOP;
      IF differences=0 THEN
        reply:=jsonb_build_object('status','OPERATOR_VERIFIED','diagnosticId',current_job->>'testJobId',
          'evidenceType','OPERATOR_ATTESTED','verifiedAt',verification_now);
        next_job:=(current_job-'verifier'-'sealedPayload')||jsonb_build_object(
          'status','CONFIRMED','settlementKind','OPERATOR_ATTESTED','operatorVerifiedAt',verification_now,
          'verifiedBy',actor."userId");
        PERFORM app_rls.printing_write_audit(actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
          'PRINTER_TEST_LABEL_OPERATOR_VERIFIED','Printer',printer_row.id,
          jsonb_build_object('testJobId',current_job->>'testJobId','evidenceType','OPERATOR_ATTESTED',
            'deviceJobRef',current_job->'ackMetadata'->>'deviceJobRef'));
      ELSE
        attempt_count:=attempt_count+1;
        reply:=jsonb_build_object('status',CASE WHEN attempt_count=5 THEN 'DIAGNOSTIC_VERIFICATION_ATTEMPTS_EXHAUSTED'
          ELSE 'DIAGNOSTIC_VERIFICATION_INCORRECT' END,'attemptsRemaining',5-attempt_count,
          'recoveryEligibleAt',current_job->>'recoveryEligibleAt');
        next_job:=CASE WHEN attempt_count=5 THEN current_job-'verifier' ELSE current_job END;
      END IF;
      next_job:=next_job||jsonb_build_object('verificationAttempts',attempts||jsonb_build_array(jsonb_build_object(
        'key',p_job->>'attemptKey','fingerprint',p_job->>'attemptFingerprint','result',reply)));
      UPDATE public."Printer" SET metadata=jsonb_set(metadata,'{pendingLocalAgentTestLabel}',next_job,true)
        ||CASE WHEN differences=0 THEN jsonb_build_object('lastOperatorVerifiedDiagnostic',jsonb_build_object(
          'diagnosticId',current_job->>'testJobId','printerId',printer_row.id,'verificationAt',verification_now,'actorId',actor."userId",
          'configuration',printer_row.configuration)) ELSE '{}'::jsonb END,
        "updatedAt"=now_at WHERE id=printer_row.id;
      RETURN reply;
    END IF;
    IF p_operation='REQUEST_UNKNOWN' THEN
      IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId' OR current_job IS NULL
      THEN
        IF p_job->>'testJobId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'testJobId'
        THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
        RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
      END IF;
      IF current_job->>'status'='UNKNOWN' THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
      IF current_job->>'status' NOT IN ('CLAIMED','ACKED','FAILED')
         OR NOT (current_job ? 'claimedAt')
         OR coalesce(nullif(coalesce(current_job->>'recoveryEligibleAt',current_job->>'expiresAt'),'')::timestamptz,'infinity'::timestamptz)>verification_now
      THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      IF current_job ? 'recoveryRequestId'
      THEN RETURN jsonb_build_object('status','WAITING_FOR_CONNECTOR','idempotent',true); END IF;
      UPDATE public."Printer" SET metadata=jsonb_set(metadata,'{pendingLocalAgentTestLabel}',
        current_job||jsonb_build_object('recoveryRequestId',p_request_id),true),"updatedAt"=now_at
        WHERE id=printer_row.id;
      PERFORM app_rls.printing_write_audit(actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
        'PRINTER_TEST_LABEL_UNKNOWN_REQUESTED','Printer',printer_row.id,
        jsonb_build_object('testJobId',p_job->>'testJobId','recoveryRequestId',p_request_id));
      RETURN jsonb_build_object('status','WAITING_FOR_CONNECTOR','idempotent',false);
    END IF;
    IF coalesce(current_job->>'status','') NOT IN ('CONFIRMED','UNKNOWN') AND
       (current_job ? 'claimedAt' OR current_job->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    IF current_job IS NOT NULL
       AND coalesce(current_job->>'status','') NOT IN ('CONFIRMED','FAILED','EXPIRED','UNKNOWN')
       AND nullif(current_job->>'expiresAt','')::timestamp without time zone>now_at
    THEN RETURN jsonb_build_object('testJobId',current_job->>'testJobId','verificationMode',current_job->>'verificationMode',
      'expiresAt',current_job->>'expiresAt','createdAt',current_job->>'createdAt','status',current_job->>'status','payloadType',current_job->>'payloadType','idempotent',true); END IF;
    expires_at:=nullif(p_job->>'expiresAt','')::timestamp without time zone;
    IF p_job->>'testJobId' !~* '^[0-9a-f-]{36}$'
       OR p_job->>'status'<>'PENDING'
       OR p_job->>'payloadHash' !~ '^[0-9a-f]{64}$'
       OR (coalesce(p_job->>'verificationMode','')<>'OPERATOR_CHALLENGE'
           AND length(coalesce(p_job->>'payloadContent','')) NOT BETWEEN 1 AND 65536)
       OR (p_job->>'verificationMode'='OPERATOR_CHALLENGE' AND
           (p_job ? 'payloadContent' OR length(coalesce(p_job->>'sealedPayload','')) NOT BETWEEN 1 AND 90000
            OR coalesce(p_job->>'verifier','') !~ '^[a-f0-9]{64}$'
            OR coalesce(p_job->>'verificationKeyId','') !~ '^[a-f0-9]{12}$'
            OR coalesce(p_job->>'verificationBinding','')=''
            OR p_job->>'printerRegistrationId' IS DISTINCT FROM printer_row."printerRegistrationId"))
       OR length(coalesce(p_job->>'code','')) NOT BETWEEN 1 AND 80
       OR expires_at<=now_at OR expires_at>now_at+interval '5 minutes'
    THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
    IF p_job->>'verificationMode'='OPERATOR_CHALLENGE' THEN
      p_job:=(p_job-ARRAY['configuration','serverClaim','serverBoundAck','verificationAttempts','verificationExpiresAt',
        'recoveryEligibleAt','settlementKind','operatorVerifiedAt','verifiedBy','recoveryRequestId','claimedAt',
        'ackedAt','ackMetadata'])||jsonb_build_object('configuration',printer_row.configuration);
    END IF;
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',p_job,true)
        || CASE WHEN p_job->>'verificationMode'='OPERATOR_CHALLENGE'
          THEN jsonb_build_object('operatorVerificationRequired',true) ELSE '{}'::jsonb END,
      "updatedAt"=now_at
      WHERE id=printer_row.id
      RETURNING id,metadata,"orgId","licenseeId","connectionType","deliveryMode",
        "nativePrinterId","ipAddress",host,port INTO printer_row;
    PERFORM app_rls.printing_write_audit(
      actor."userId",actor.role,printer_row."orgId",printer_row."licenseeId",
      'PRINTER_TEST_LABEL_QUEUED','Printer',printer_row.id,
      jsonb_build_object('testJobId',p_job->>'testJobId')
    );
    RETURN jsonb_build_object('testJobId',p_job->>'testJobId','verificationMode',p_job->>'verificationMode',
      'expiresAt',p_job->>'expiresAt','createdAt',p_job->>'createdAt','status',p_job->>'status','payloadType',p_job->>'payloadType','idempotent',false);
  END IF;

  IF session_user<>'mscqr_rls_cert_app'
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  issued_at:=nullif(p_connector->>'issuedAt','')::timestamp without time zone;
  IF p_connector->>'registrationId' !~* '^[0-9a-f-]{36}$'
     OR length(btrim(coalesce(p_connector->>'agentId',''))) NOT BETWEEN 1 AND 180
     OR length(btrim(coalesce(p_connector->>'deviceFingerprint',''))) NOT BETWEEN 8 AND 256
     OR p_connector->>'nonce' !~ '^[A-Za-z0-9_-]{16,160}$'
     OR issued_at IS NULL OR abs(extract(epoch FROM (now_at-issued_at)))>120
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-connector-test-label-'||lower(CASE p_operation WHEN 'SETTLE_UNKNOWN' THEN 'CONFIRM' WHEN 'COMPLETION_UNAVAILABLE' THEN 'FAIL' ELSE p_operation END),true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_connector->>'registrationId',true),
          set_config('app.printing_printer_id',p_printer_id,true);
  SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration
    FROM public."PrinterRegistration" pr
    WHERE pr.id=p_connector->>'registrationId'
      AND pr."agentId"=p_connector->>'agentId'
      AND pr."deviceFingerprint"=p_connector->>'deviceFingerprint'
      AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  PERFORM set_config('app.printing_user_id',registration."userId",true),
          set_config('app.printing_organization_id',coalesce(registration."orgId",''),true),
          set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true);
  SELECT u.id,u.role::text AS role INTO STRICT connector_actor
    FROM public."User" u
    WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL;
  IF NOT EXISTS (
    SELECT 1 FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=registration.id
      AND pa."signatureValid" AND pa."trustValid"
      AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
  ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  SELECT p.id,p.metadata,p."printerRegistrationId",p."orgId",p."licenseeId",p."connectionType",p."deliveryMode",
    p."nativePrinterId",p."ipAddress",p.host,p.port,p."printerUri",p."commandLanguage",p."assignedUserId"
    ,jsonb_build_object('connectionType',p."connectionType",'deliveryMode',p."deliveryMode",
        'printerRegistrationId',p."printerRegistrationId",'nativePrinterId',p."nativePrinterId",
        'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",'commandLanguage',p."commandLanguage",
        'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
        'ipAddress',p."ipAddress",'host',p.host,'port',p.port,'printerUri',p."printerUri",
        'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") AS configuration
    INTO STRICT printer_row FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."printerRegistrationId"=registration.id
      AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
    FOR UPDATE;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'PRINTING_TEST_LABEL_DENIED' USING ERRCODE='42501'; END IF;
  IF nullif(p_connector->>'sessionId','') IS NOT NULL THEN
    PERFORM set_config('app.printing_agent_session_id',p_connector->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_connector->>'sessionId'
        AND agent_session."registrationId"=registration.id
        AND agent_session."agentId"=p_connector->>'agentId'
        AND agent_session."deviceFingerprint"=p_connector->>'deviceFingerprint'
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  current_job:=printer_row.metadata->'pendingLocalAgentTestLabel';
  IF p_operation='CLAIM' AND nullif(p_connector->>'sessionId','') IS NOT NULL AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_connector->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=registration.id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('CLAIM','SETTLE_UNKNOWN') THEN
    IF p_operation='SETTLE_UNKNOWN' THEN
      PERFORM set_config('app.printing_operation','printing-connector-test-label-claim',true);
    END IF;
    PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||registration.id;
    IF p_operation='SETTLE_UNKNOWN' THEN
      PERFORM set_config('app.printing_operation','printing-connector-test-label-confirm',true);
    END IF;
    IF current_job ? 'recoveryRequestId' AND current_job->>'status' IN ('CLAIMED','ACKED','FAILED')
       AND nullif(p_connector->>'sessionId','') IS NOT NULL
       AND p_connector->>'diagnosticRecoveryVersion'='1'
       AND coalesce(p_connector->>'diagnosticRecoveryGeneration','0')=coalesce(execution_state->>'generation','0')
    THEN
      PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',registration.id)::text,'CHECK',NULL,'{}'::jsonb);
      IF p_operation='CLAIM' THEN
        RETURN jsonb_build_object('available',true,'recovery',true,'testJobId',current_job->>'testJobId',
          'recoveryRequestId',current_job->>'recoveryRequestId','payloadHash',current_job->>'payloadHash',
          'recoveryGeneration',coalesce(execution_state->>'generation','0'));
      END IF;
      IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId'
         OR p_job->>'recoveryRequestId' IS DISTINCT FROM current_job->>'recoveryRequestId'
         OR p_job->>'payloadHash' IS DISTINCT FROM current_job->>'payloadHash'
         OR p_connector->>'diagnosticRecoveryGeneration' IS DISTINCT FROM coalesce(execution_state->>'generation','0')
      THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      next_job:=(current_job-'verifier'-'sealedPayload')||jsonb_build_object('status','UNKNOWN','settledAt',now_at);
      UPDATE public."Printer" SET metadata=metadata||jsonb_build_object(
        'pendingLocalAgentTestLabel',next_job,'lastLocalDiagnosticSettlement',next_job-'scanUrl'-'payloadContent',
        'diagnosticRecoveryProductionCutoff',clock_timestamp() AT TIME ZONE 'UTC'),"updatedAt"=now_at
        WHERE id=printer_row.id;
      PERFORM app_rls.printing_write_audit(connector_actor.id,connector_actor.role,registration."orgId",registration."licenseeId",
        'PRINTER_TEST_LABEL_UNKNOWN_SETTLED','Printer',printer_row.id,
        (CASE WHEN next_job->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'testJobId',next_job->>'testJobId','ackMetadata',jsonb_build_object('deviceJobRef',next_job->'ackMetadata'->>'deviceJobRef'))
            ELSE next_job-'scanUrl'-'payloadContent'-'printer'-'calibrationProfile' END)||jsonb_build_object(
          'connectorSessionId',p_connector->>'sessionId','generation',p_connector->>'diagnosticRecoveryGeneration'));
      RETURN jsonb_build_object('status','UNKNOWN','idempotent',false);
    END IF;
    IF p_operation='SETTLE_UNKNOWN' THEN
      IF p_job->>'testJobId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'testJobId'
         AND p_job->>'recoveryRequestId'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'recoveryRequestId'
         AND p_job->>'payloadHash'=printer_row.metadata->'lastLocalDiagnosticSettlement'->>'payloadHash'
         AND p_connector->>'diagnosticRecoveryGeneration'=coalesce(execution_state->>'generation','0')
      THEN RETURN jsonb_build_object('status','UNKNOWN','idempotent',true); END IF;
      RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
    END IF;
  END IF;
  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',registration.id)::text,'CHECK',NULL,'{}'::jsonb);
    PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||registration.id;
    IF execution_state IS NOT NULL AND (execution_state->>'state' IS DISTINCT FROM 'RELEASED'
      OR execution_state->>'activatedAt' IS NULL OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
      OR nullif(p_connector->>'sessionId','') IS NULL
      OR (execution_state ? 'legacyProfileHash'
        AND execution_state->>'legacyActivatedSession' IS DISTINCT FROM p_connector->>'sessionId')
      OR p_connector->>'executionGeneration' IS DISTINCT FROM execution_state->>'generation')
    THEN RETURN jsonb_build_object('available',false); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=printer_row.id AND (pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
        (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
          pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF current_job IS NULL THEN RETURN jsonb_build_object('available',false); END IF;
  expires_at:=nullif(current_job->>'expiresAt','')::timestamp without time zone;
  IF p_operation='CLAIM' AND (expires_at IS NULL OR expires_at<=now_at) THEN
    IF current_job->>'status' IS DISTINCT FROM 'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=(current_job-'sealedPayload'-'verifier')||jsonb_build_object(
      'status','EXPIRED','failedAt',now_at,
      'failedReason','The connector did not complete the printer test before expiry'
    );
    UPDATE public."Printer" SET
      metadata=jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
      "updatedAt"=now_at WHERE id=printer_row.id;
    RETURN jsonb_build_object('available',false);
  END IF;

  IF p_operation='CLAIM' THEN
    IF current_job->>'status'<>'PENDING' THEN RETURN jsonb_build_object('available',false); END IF;
    next_job:=current_job||jsonb_build_object('status','CLAIMED','claimedAt',now_at);
    IF current_job->>'verificationMode'='OPERATOR_CHALLENGE' THEN
      IF p_connector->>'diagnosticRecoveryVersion' IS DISTINCT FROM '1'
         OR nullif(p_connector->>'sessionId','') IS NULL OR NOT (current_job ? 'sealedPayload')
         OR current_job->'configuration' IS DISTINCT FROM printer_row.configuration
         OR (clock_timestamp()>=nullif(current_job->>'expiresAt','')::timestamptz)
      THEN RETURN jsonb_build_object('available',false); END IF;
      next_job:=(next_job-'sealedPayload')||jsonb_build_object('serverClaim',jsonb_build_object(
        'sessionId',p_connector->>'sessionId','registrationId',registration.id,
        'generation',coalesce(p_connector->>'executionGeneration','0'),'payloadHash',current_job->>'payloadHash'));
      UPDATE public."Printer" SET metadata=jsonb_set(metadata,'{pendingLocalAgentTestLabel}',next_job,true),"updatedAt"=now_at
        WHERE id=printer_row.id;
      RETURN (current_job-ARRAY['verifier','configuration','verificationAttempts','verificationMode'])||
        jsonb_build_object('available',true,'executionGeneration',execution_state->>'generation');
    END IF;
  ELSE
    IF p_job->>'testJobId' IS DISTINCT FROM current_job->>'testJobId'
    THEN RETURN jsonb_build_object('matched',false); END IF;
    IF current_job->>'status'='UNKNOWN' THEN
      RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000';
    END IF;
    IF current_job->>'verificationMode'='OPERATOR_CHALLENGE' THEN
      IF p_operation='CONFIRM' THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      IF p_operation='COMPLETION_UNAVAILABLE' AND current_job->>'settlementKind'='OPERATOR_ATTESTED'
      THEN RETURN jsonb_build_object('matched',true,'idempotent',true,'status','CONFIRMED'); END IF;
      IF p_operation='ACK' THEN
        server_claim:=current_job->'serverClaim';
        acknowledgement:=p_job->'serverBound';
        PERFORM set_config('app.printing_execution_key','connector-execution:'||registration.id,true),
                set_config('app.printing_operation','printing-connector-test-label-claim',true);
        SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
          WHERE sc.key='connector-execution:'||registration.id;
        PERFORM set_config('app.printing_operation','printing-connector-test-label-ack',true);
        IF server_claim IS NULL OR nullif(p_connector->>'sessionId','') IS NULL
           OR p_connector->>'sessionId' IS DISTINCT FROM server_claim->>'sessionId'
           OR registration.id IS DISTINCT FROM server_claim->>'registrationId'
           OR coalesce(p_connector->>'executionGeneration','0') IS DISTINCT FROM server_claim->>'generation'
           OR (execution_state IS NOT NULL AND (execution_state->>'generation' IS DISTINCT FROM server_claim->>'generation'
             OR execution_state->>'state' IS DISTINCT FROM 'RELEASED'
             OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
             OR execution_state->>'activatedAt' IS NULL))
           OR acknowledgement->>'payloadHash' IS DISTINCT FROM server_claim->>'payloadHash'
           OR acknowledgement->>'queue' IS DISTINCT FROM printer_row."nativePrinterId"
           OR acknowledgement->>'printPath' IS DISTINCT FROM 'windows-raw-zpl'
           OR split_part(coalesce(p_job->'metadata'->>'deviceJobRef',''),':',1) <> 'winspool-id'
           OR coalesce(p_job->'metadata'->>'deviceJobRef','') !~ ':[1-9][0-9]{0,9}$'
           OR regexp_replace(p_job->'metadata'->>'deviceJobRef',':[0-9]+$','') IS DISTINCT FROM
             'winspool-id:'||printer_row."nativePrinterId"
           OR coalesce(p_job->'metadata'->>'signedMessageDigest','') !~ '^[a-f0-9]{64}$'
           OR current_job->'configuration' IS DISTINCT FROM printer_row.configuration
           OR current_job ? 'recoveryRequestId'
        THEN RAISE EXCEPTION 'DIAGNOSTIC_STATE_CHANGED' USING ERRCODE='55000'; END IF;
      END IF;
    END IF;
    IF p_operation='COMPLETION_UNAVAILABLE' THEN
      IF current_job->>'status'<>'ACKED'  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object('completionUnavailableAt',now_at);
    ELSIF p_operation='ACK' THEN
      IF current_job->>'status'='ACKED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status'<>'CLAIMED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      verification_now:=clock_timestamp();
      next_job:=current_job||jsonb_build_object('status','ACKED','ackedAt',verification_now,'ackMetadata',coalesce(p_job->'metadata','{}'::jsonb));
      IF current_job->>'verificationMode'='OPERATOR_CHALLENGE' THEN
        next_job:=next_job||jsonb_build_object('serverBoundAck',server_claim||acknowledgement||
          jsonb_build_object('deviceJobRef',p_job->'metadata'->>'deviceJobRef'));
        IF verification_now<nullif(current_job->>'expiresAt','')::timestamptz THEN
          verification_deadline:=verification_now+interval '120 seconds';
          next_job:=next_job||jsonb_build_object('verificationExpiresAt',verification_deadline,
            'recoveryEligibleAt',greatest(nullif(current_job->>'expiresAt','')::timestamptz,verification_deadline));
        END IF;
      END IF;
    ELSIF p_operation='CONFIRM' THEN
      IF current_job->>'status'='CONFIRMED' THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      IF current_job->>'status' NOT IN ('CLAIMED','ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      next_job:=current_job||jsonb_build_object(
        'status','CONFIRMED','confirmedAt',now_at,
        'payloadType',p_job->>'payloadType','deviceJobRef',p_job->>'deviceJobRef',
        'confirmationMode',coalesce(p_job->>'confirmationMode','LOCAL_QUEUE'),
        'confirmMetadata',coalesce(p_job->'metadata','{}'::jsonb)
      );
    ELSE
      IF current_job->>'status' IN ('CONFIRMED','FAILED','EXPIRED')
      THEN RETURN jsonb_build_object('matched',true,'idempotent',true); END IF;
      next_job:=current_job||jsonb_build_object(
        'status','FAILED','failedAt',now_at,
        'failedReason',left(coalesce(p_job->>'reason','Connector reported test-label failure'),500)
      );
    END IF;
  END IF;

  fingerprint:=jsonb_build_object(
    'connectionType',printer_row."connectionType",
    'deliveryMode',coalesce(printer_row."deliveryMode",'DIRECT'),
    'nativePrinterId',printer_row."nativePrinterId",
    'ipAddress',printer_row."ipAddress",'host',printer_row.host,'port',printer_row.port,
    'printerUri',printer_row."printerUri",'commandLanguage',printer_row."commandLanguage"
  );
  UPDATE public."Printer" SET metadata=
    CASE WHEN p_operation='CONFIRM' THEN
      jsonb_set(
        jsonb_set(
          jsonb_set(
            jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true),
            '{lastTestLabelConfirmedAt}',to_jsonb(now_at),true
          ),
          '{lastTestLabelConnectionType}',to_jsonb('LOCAL_AGENT'::text),true
        ),
        '{lastTestLabelFingerprint}',fingerprint,true
      )||jsonb_build_object('lastTestLabelDeviceJobRef',p_job->>'deviceJobRef')
    ELSE jsonb_set(coalesce(metadata,'{}'::jsonb),'{pendingLocalAgentTestLabel}',next_job,true) END,
    "updatedAt"=now_at
    WHERE id=printer_row.id;
  IF p_operation IN ('ACK','CONFIRM','FAIL','COMPLETION_UNAVAILABLE') THEN
    PERFORM app_rls.printing_write_audit(
      connector_actor.id,connector_actor.role,registration."orgId",registration."licenseeId",
      'PRINTER_TEST_LABEL_'||p_operation,'Printer',printer_row.id,
      jsonb_build_object(
        'testJobId',current_job->>'testJobId',
        'deviceJobRef',nullif(p_job->>'deviceJobRef','')
      )
    );
  END IF;
  RETURN CASE WHEN p_operation='CLAIM'
    THEN (next_job-'intentId')||jsonb_build_object('available',true,'executionGeneration',execution_state->>'generation')
    ELSE jsonb_build_object('matched',true,'idempotent',false,'status',next_job->>'status') END;
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_create_job(p_capability text, p_purpose text, p_request_id text, p_batch_id text, p_printer_id text, p_quantity integer, p_range_start text, p_range_end text, p_print_mode text, p_payload_type text, p_print_lock_token_hash text, p_items jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  printer_row record;
  job_id text:=gen_random_uuid()::text;
  session_id text:=gen_random_uuid()::text;
  now_at timestamp without time zone:=transaction_timestamp();
  validation_at timestamp without time zone;
  item record;
  affected integer;
BEGIN
  IF p_purpose<>'printing-create-job'
     OR p_quantity NOT BETWEEN 1 AND 200000
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR p_print_mode NOT IN ('LOCAL_AGENT','NETWORK_DIRECT','NETWORK_IPP')
     OR p_payload_type NOT IN ('PDF','ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT','IPL','CPCL','ESC_POS','JSON','OTHER')
     OR jsonb_typeof(p_items)<>'array' OR jsonb_array_length(p_items)<>p_quantity
     OR (p_print_lock_token_hash IS NOT NULL AND p_print_lock_token_hash !~ '^[0-9a-f]{64}$')
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR actor."batchManufacturerId" IS DISTINCT FROM actor."userId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||p_batch_id,0));
  SELECT b.id,b."licenseeId",b."lifecycleState",b."releasedAt",b."suspendedAt"
    INTO STRICT batch_row FROM public."Batch" b WHERE b.id=p_batch_id FOR UPDATE;
  IF batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
     OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF EXISTS (
    SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
     WHERE j."batchId"=p_batch_id AND j."manufacturerId"=actor."userId"
       AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
  ) THEN RAISE EXCEPTION 'ACTIVE_PRINT_JOB_EXISTS'; END IF;

  SELECT p.id,p."connectionType",p."commandLanguage",p."printerRegistrationId",p."nativePrinterId",
    p."assignedUserId",p."orgId",p."licenseeId"
    INTO printer_row FROM public."Printer" p
   WHERE p.id=p_printer_id AND p."isActive"
     AND p."licenseeId"=batch_row."licenseeId"
     AND (
       p."assignedUserId"=actor."userId"
       OR EXISTS (
         SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=p."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus" AND pr."revokedAt" IS NULL
       )
     );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF printer_row."connectionType"='LOCAL_AGENT' AND EXISTS (
    SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id
      AND concat_ws(' ',p."nativePrinterId",p.name,p.model) ~* 'fax|pdf|onenote|xps|document writer'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF printer_row."connectionType"::text<>p_print_mode AND NOT (
    printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" AND p_print_mode='LOCAL_AGENT'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF (
    printer_row."connectionType"='NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>'PDF'
  ) OR (
    printer_row."connectionType"<>'NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>CASE
      WHEN printer_row."commandLanguage"::text IN (
        'ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT',
        'IPL','CPCL'
      ) THEN printer_row."commandLanguage"::text
      ELSE 'ZPL' END
  ) THEN RAISE EXCEPTION 'PRINTER_PAYLOAD_MISMATCH'; END IF;
  IF printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" THEN
    IF printer_row."printerRegistrationId" IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=printer_row."printerRegistrationId"
        AND pa."signatureValid" AND pa."trustValid"
        AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
        AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
          IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" prior
          WHERE prior."registrationId"=pa."printerRegistrationId"
        )) OR EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" s
          WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
            AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
            AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
            AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
            AND s.metadata->>'printerId'=printer_row.id
            AND s.metadata->>'manufacturerId'=printer_row."assignedUserId"
            AND s.metadata->>'orgId' IS NOT DISTINCT FROM printer_row."orgId"
            AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM printer_row."licenseeId"
        ))
    ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  -- Lock registration before the printer FK, including non-key trust updates.
  IF printer_row."printerRegistrationId" IS NOT NULL THEN
    PERFORM 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND pr."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  IF p_print_mode='LOCAL_AGENT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||p_printer_id,0));
    IF printer_row."assignedUserId"=actor."userId" THEN
      -- Use the existing exact-printer actor scope for a shared row lock, after registration.
      PERFORM set_config('app.printing_printer_id',p_printer_id,true),
              set_config('app.printing_operation','printing-test-label-queue',true);
      PERFORM 1 FROM public."Printer" p WHERE p.id=p_printer_id AND p."isActive"
        AND p."assignedUserId"=actor."userId" AND p."printerRegistrationId"=printer_row."printerRegistrationId"
        AND p."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND p."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND (NOT (coalesce(p.metadata->>'operatorVerificationRequired','')='true' OR coalesce(p.metadata ? 'lastOperatorVerifiedDiagnostic',false))
          OR coalesce((p.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=p.id
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND p.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled"),false))
        FOR SHARE OF p;
      IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_TEST_LABEL_REQUIRED'; END IF;
      PERFORM set_config('app.printing_operation','printing-create-job',true);
    END IF;
    PERFORM set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true);
    IF EXISTS (SELECT 1 FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||printer_row."printerRegistrationId"
        AND (sc.value->>'state' IS DISTINCT FROM 'RELEASED' OR sc.value->>'activatedAt' IS NULL
          OR sc.value->>'printerId' IS DISTINCT FROM p_printer_id))
    THEN RAISE EXCEPTION 'RECOVERY_REQUIRED_BEFORE_NEW_PRINT'; END IF;
  END IF;

  PERFORM set_config('app.printing_job_id',job_id,true),
          set_config('app.printing_session_row_id',session_id,true),
          set_config('app.printing_printer_id',p_printer_id,true);
  INSERT INTO public."PrintJob"(
    id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
    "payloadType",quantity,"itemCount","rangeStart","rangeEnd","printLockTokenHash","createdAt","updatedAt"
  ) VALUES (
    job_id,'PJ-'||to_char(now_at,'YYYYMMDD')||'-'||upper(substr(replace(job_id,'-',''),1,8)),
    p_batch_id,actor."userId",p_printer_id,'PENDING',p_print_mode::public."PrintDispatchMode",
    CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END::public."PrintPipelineState",
    p_payload_type::public."PrintPayloadType",p_quantity,p_quantity,p_range_start,p_range_end,
    p_print_lock_token_hash,now_at,now_at
  );
  INSERT INTO public."PrintSession"(
    id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",
    status,"totalItems","createdAt","updatedAt"
  ) VALUES (
    session_id,job_id,p_batch_id,actor."userId",printer_row."printerRegistrationId",p_printer_id,
    'ACTIVE',p_quantity,now_at,now_at
  );

  -- Sample after locking so a wait neither rejects valid issuance nor extends expiry.
  validation_at:=clock_timestamp() AT TIME ZONE 'UTC';
  FOR item IN SELECT value,row_number() OVER () AS seq FROM jsonb_array_elements(p_items)
  LOOP
    IF item.value->>'qrCodeId' !~* '^[0-9a-f-]{36}$'
       OR item.value->>'tokenNonce' !~ '^(?:[0-9a-f]{64}|[A-Za-z0-9_-]{22})$'
       OR item.value->>'tokenHash' !~ '^[0-9a-f]{64}$'
       OR item.value->>'tokenIssuedAt' IS NULL
       OR NOT isfinite((item.value->>'tokenIssuedAt')::timestamp without time zone)
       OR (item.value->>'tokenIssuedAt')::timestamp without time zone>validation_at
       OR item.value->>'tokenExpiresAt' IS NULL
       OR NOT isfinite((item.value->>'tokenExpiresAt')::timestamp without time zone)
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=(item.value->>'tokenIssuedAt')::timestamp without time zone
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=validation_at
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."QRCode" q SET
      status='ACTIVATED', "tokenNonce"=item.value->>'tokenNonce',
      "tokenIssuedAt"=(item.value->>'tokenIssuedAt')::timestamp without time zone,
      "tokenExpiresAt"=(item.value->>'tokenExpiresAt')::timestamp without time zone,
      "tokenHash"=item.value->>'tokenHash',"printJobId"=job_id,
      "issuanceMode"='GOVERNED_PRINT',"updatedAt"=now_at
     WHERE q.id=item.value->>'qrCodeId' AND q."batchId"=p_batch_id
       AND q."licenseeId"=batch_row."licenseeId"
       AND q.status='ALLOCATED' AND q."printJobId" IS NULL
       AND (p_range_start IS NULL OR q."displayCode">=p_range_start)
       AND (p_range_end IS NULL OR q."displayCode"<=p_range_end);
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'BATCH_BUSY'; END IF;
    INSERT INTO public."PrintItem"(
      id,"printSessionId","qrCodeId",code,state,"pipelineState","issueSequence","createdAt","updatedAt"
    ) SELECT gen_random_uuid()::text,session_id,q.id,q.code,'RESERVED','QUEUED',item.seq,now_at,now_at
      FROM public."QRCode" q WHERE q.id=item.value->>'qrCodeId';
  END LOOP;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_JOB_CREATED','PrintJob',job_id,
    jsonb_build_object('batchId',p_batch_id,'printerId',p_printer_id,'quantity',p_quantity,'printSessionId',session_id)
  );
  RETURN jsonb_build_object(
    'job',jsonb_build_object('id',job_id,'batchId',p_batch_id,'manufacturerId',actor."userId",
      'printerId',p_printer_id,'status','PENDING','printMode',p_print_mode,'pipelineState',
      CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END,'quantity',p_quantity,'createdAt',now_at),
    'session',jsonb_build_object('id',session_id,'printJobId',job_id,'batchId',p_batch_id,
      'manufacturerId',actor."userId",'printerId',p_printer_id,'status','ACTIVE','totalItems',p_quantity),
    'preparedCount',p_quantity
  );
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(p_registration_id text, p_agent_id text, p_device_fingerprint text, p_nonce text, p_issued_at timestamp without time zone, p_request_id text, p_operation text, p_job_id text, p_item_id text, p_printer_id text, p_payload_hash text, p_device_job_ref text, p_details jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE registration record; printer_row record; job_row record; session_row record; item_row record;
  now_at timestamp without time zone:=transaction_timestamp(); remaining integer; audit_actor text; activated_count integer;
  evidence_claim boolean; claim_attempt_id text; receipt_challenge record;
  recovering_receipt boolean:=p_operation='RECOVER_RECEIPT';
  completion_correlation text;
  execution_key text; execution_state jsonb; current_generation text; windows_jobs jsonb; activation_job_id text;
BEGIN
  IF p_operation NOT IN ('CLAIM','ACK','CONFIRM','FAIL','INTENT','ABORT','BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_registration_id !~* '^[0-9a-f-]{36}$'
     OR (p_operation<>'CLAIM' AND p_job_id !~* '^[0-9a-f-]{36}$')
     OR (p_item_id IS NOT NULL AND p_item_id !~* '^[0-9a-f-]{36}$')
     OR p_nonce !~ '^[A-Za-z0-9_-]{16,160}$'
     OR abs(extract(epoch FROM (now_at-p_issued_at)))>120
     OR jsonb_typeof(coalesce(p_details,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF session_user<>'mscqr_rls_cert_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_operation','printing-connector-'||
            CASE WHEN p_operation LIKE 'QUIESCENCE_%' OR p_operation='BIND_RECOVERY_PAYLOAD' THEN 'claim'
                 WHEN p_operation IN ('RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN 'confirm'
                 ELSE lower(p_operation) END,true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_registration_id,true),
          set_config('app.printing_job_id',coalesce(p_job_id,''),true),
          set_config('app.printing_item_id',coalesce(p_item_id,''),true);
  SELECT pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration FROM public."PrinterRegistration" pr
   WHERE pr.id=p_registration_id AND pr."agentId"=p_agent_id
     AND pr."deviceFingerprint"=p_device_fingerprint
     AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  IF p_operation NOT IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,p_registration_id,coalesce(p_payload_hash,repeat('0',64)),p_nonce,
    p_issued_at,p_issued_at+interval '2 minutes',true,true,
    jsonb_build_object('operation',p_operation,'requestId',p_request_id),now_at
  );
  END IF;
  SELECT p.id,p.name,p."connectionType",p."commandLanguage",p."nativePrinterId",
    p."ipAddress",p.port,p."calibrationProfile",p."capabilitySummary",p.metadata,
    p."orgId",p."licenseeId",p."assignedUserId",
    jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") AS current_configuration
    INTO STRICT printer_row FROM public."Printer" p
   WHERE (p.id=p_printer_id OR p."nativePrinterId"=p_printer_id)
     AND p."printerRegistrationId"=p_registration_id AND p."isActive"
   ORDER BY (p.id=p_printer_id) DESC,p."isDefault" DESC,p."updatedAt" DESC LIMIT 1 FOR UPDATE OF p;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_printer_id',printer_row.id,true);
  IF p_operation IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
  THEN
    PERFORM set_config('app.printing_user_id',registration."userId",true),
      set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true),
      set_config('app.printing_organization_id',coalesce(registration."orgId",''),true);
    IF p_details->>'sessionId' IS NULL OR printer_row.id<>p_printer_id OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR NOT EXISTS (SELECT 1 FROM public."User" u WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL)
       OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
         JOIN public."Organization" o ON o.id=l."orgId"
         WHERE ml."manufacturerId"=registration."userId" AND ml."licenseeId"=registration."licenseeId"
           AND l."orgId"=registration."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_details->>'deliveryMode'='PERSISTENT_SESSION' OR p_details ? 'sessionId' THEN
    IF nullif(p_details->>'sessionId','') IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_agent_session_id',p_details->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_details->>'sessionId'
        AND agent_session."registrationId"=p_registration_id
        AND agent_session."agentId"=p_agent_id
        AND agent_session."deviceFingerprint"=p_device_fingerprint
        AND agent_session."publicKeyFingerprint"=encode(sha256(convert_to(
          (SELECT r."publicKeyPem" FROM public."PrinterRegistration" r WHERE r.id=p_registration_id),
          'UTF8')),'hex')
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_operation IN ('CLAIM','INTENT') AND (coalesce(printer_row.metadata->>'operatorVerificationRequired','')='true' OR coalesce(printer_row.metadata ? 'lastOperatorVerifiedDiagnostic',false))
    AND NOT coalesce((printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=printer_row.id
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND printer_row.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=printer_row.current_configuration,false)
  THEN
    IF p_operation='CLAIM' THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    RAISE EXCEPTION 'PRINTER_TEST_LABEL_REQUIRED';
  END IF;
  IF p_operation IN ('CLAIM','INTENT') OR p_operation LIKE 'QUIESCENCE_%' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;
  IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
    IF p_operation='CLAIM' THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0))
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    ELSE
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    END IF;
    execution_key:='connector-execution:'||p_registration_id;
    PERFORM set_config('app.printing_execution_key',execution_key,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc WHERE sc.key=execution_key FOR UPDATE;
    current_generation:=coalesce(execution_state->>'generation','0');
  END IF;
  IF p_operation LIKE 'QUIESCENCE_%' THEN
    IF execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    IF EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id AND p."isActive" AND p.id<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_DISCOVER' THEN
      RETURN jsonb_build_object('printJobId',(
        SELECT j.id FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
          AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
          AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false)
        ORDER BY j."updatedAt" DESC,j.id LIMIT 1));
    END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' AND execution_state->>'state'='RELEASED'
       AND execution_state->>'jobId'=p_job_id
    THEN RETURN jsonb_build_object('release',execution_state->'release'); END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j.id=p_job_id AND j."printerId"=printer_row.id
        AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
        AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION')
       OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
         AND (j.status IN ('PENDING','SENT','PAUSED') OR
           (j.id<>p_job_id AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
            AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=p_job_id AND ps."printerId"=printer_row.id
       AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED';
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
      AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
      AND pi."dispatchedAt" IS NOT NULL AND pi."deviceJobRef" IS NULL
      AND pi."dispatchMetadata"->>'completionCorrelation' IS NULL)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT coalesce(jsonb_agg(work.job ORDER BY work.job->>'jobRef'),'[]'::jsonb) INTO windows_jobs
    FROM (
      SELECT DISTINCT jsonb_build_object('jobRef',pi."deviceJobRef")
        || coalesce(pi."dispatchMetadata"->'spoolIdentity','{}'::jsonb) AS job
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
        AND pi."deviceJobRef" IS NOT NULL AND pi."deviceJobRef" NOT LIKE 'zebra-hv:%'
    ) work;
    IF jsonb_array_length(windows_jobs)>128 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' THEN
      IF coalesce((execution_state->'clearedJobs') ? p_job_id,false)
         OR jsonb_array_length(coalesce(execution_state->'clearedJobs','[]'::jsonb))>=128
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'state' IS DISTINCT FROM 'FENCED'
         OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
         OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
         OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
         OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
      THEN
        execution_state:=jsonb_build_object('state','FENCED','generation',current_generation,
          'registrationId',p_registration_id,'printerId',printer_row.id,'jobId',p_job_id,'sessionId',p_details->>'sessionId',
          'challengeId',p_request_id,'nonce',p_nonce,'issuedAt',to_char(now_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'expiresAt',to_char(now_at+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'windowsJobs',windows_jobs,'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb));
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt") VALUES(execution_key,execution_state,now_at,now_at);
        END IF;
      END IF;
      RETURN execution_state;
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'FENCED' OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
       OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR execution_state->>'challengeId' IS DISTINCT FROM p_details->>'challengeId'
       OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
       OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF p_operation='QUIESCENCE_CONTEXT' THEN RETURN execution_state; END IF;
    IF p_details->>'generation' IS DISTINCT FROM current_generation OR p_details->>'nonce' IS DISTINCT FROM execution_state->>'nonce'
       OR p_details->'windowsJobs' IS DISTINCT FROM windows_jobs OR coalesce(p_details->>'evidenceDigest','') !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    execution_state:=execution_state||jsonb_build_object('state','RELEASED','generation',(current_generation::bigint+1)::text,
      'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb)||jsonb_build_array(p_job_id),
      'releaseChallengeId',p_details->>'challengeId','release',jsonb_build_array('mscqr.print.generation-release.v1',
        p_registration_id,p_agent_id,p_device_fingerprint,printer_row.id,current_generation,p_details->>'challengeId',
        p_details->>'evidenceDigest',(current_generation::bigint+1)::text));
    UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
    PERFORM set_config('app.printing_batch_id',(SELECT j."batchId" FROM public."PrintJob" j WHERE j.id=p_job_id),true);
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
      SELECT gen_random_uuid()::text,j."batchId",j.id,'CONNECTOR_EXECUTION_QUIESCENT',registration."userId",
        jsonb_build_object('challengeId',p_details->>'challengeId','evidenceDigest',p_details->>'evidenceDigest'),now_at
      FROM public."PrintJob" j WHERE j.id=p_job_id;
    RETURN jsonb_build_object('release',execution_state->'release');
  END IF;
  IF p_operation='RECEIPT_CHALLENGE' THEN
    -- Keep one outstanding challenge per authenticated session.
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=p_registration_id AND pa.metadata->>'operation'='RECEIPT_CHALLENGE'
      AND pa.metadata->>'sessionId'=p_details->>'sessionId' AND pa."expiresAt">clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" consumed
        WHERE consumed."printerRegistrationId"=p_registration_id AND consumed."heartbeatNonce"='receipt:'||pa.id)
    ORDER BY pa."createdAt" DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('challengeId',receipt_challenge.id,'nonce',receipt_challenge."heartbeatNonce",
      'expiresAt',to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')); END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (p_request_id,p_registration_id,repeat('0',64),p_nonce,now_at,date_trunc('milliseconds',now_at)+interval '60 seconds',
      false,false,jsonb_build_object('operation','RECEIPT_CHALLENGE','sessionId',p_details->>'sessionId',
         'printerId',printer_row.id),now_at);
    RETURN jsonb_build_object('challengeId',p_request_id,'nonce',p_nonce,'expiresAt',
      to_char(now_at+interval '60 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
  IF p_operation='CLAIM' AND p_details ? 'sessionId' AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  evidence_claim:=p_operation='CLAIM' AND p_details->>'dispatchEvidenceVersion'='1';
  IF evidence_claim AND p_details ? 'sessionId' AND NOT EXISTS (
    SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
      AND s."registrationId"=p_registration_id AND s.metadata->>'dispatchEvidenceVersion'='1'
  ) THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
        OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
        OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    IF execution_state IS NOT NULL AND execution_state->>'activatedAt' IS NULL THEN
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('activatedAt',clock_timestamp()),"updatedAt"=now_at WHERE key=execution_key;
      activation_job_id:=execution_state->>'jobId';
    END IF;
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO job_row FROM public."PrintJob" j
     WHERE j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
       AND (printer_row.metadata->>'diagnosticRecoveryProductionCutoff' IS NULL
         OR j."createdAt">(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp)
     ORDER BY j."createdAt",j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false,'executionActivatedJobId',activation_job_id); END IF;
    IF EXISTS (SELECT 1 FROM public."PrintJob" prior_job
      WHERE prior_job."printerId"=printer_row.id AND prior_job.id<>job_row.id
        AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
        AND NOT (prior_job.status='STOPPED' AND coalesce((execution_state->'clearedJobs') ? prior_job.id,false)))
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO STRICT job_row FROM public."PrintJob" j
     WHERE j.id=p_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' FOR UPDATE;
  END IF;
  IF p_operation='INTENT' AND EXISTS (
    SELECT 1 FROM public."PrintJob" j WHERE j.id=job_row.id
      AND j."createdAt"<=(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp
  ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  PERFORM set_config('app.printing_job_id',job_row.id,true),
          set_config('app.printing_batch_id',job_row."batchId",true),
          set_config('app.printing_user_id',registration."userId",true);
  PERFORM set_config('app.printing_licensee_id',(
    SELECT b."licenseeId" FROM public."Batch" b WHERE b.id=job_row."batchId"
  ),true);
  SELECT ps.id,ps."issuedItems",ps.status INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=job_row.id AND ps."printerRegistrationId"=p_registration_id
       AND (ps.status='ACTIVE'
         OR (p_operation='CLAIM' AND ps.status='RESUME_PENDING' AND job_row."pipelineState"='RESUME_PENDING')
         OR (ps.status='PAUSED' AND job_row.status='PAUSED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='STOPPED' AND job_row.status='STOPPED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='COMPLETED' AND job_row.status='CONFIRMED' AND p_operation IN ('ACK','CONFIRM','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='FAILED' AND job_row.status='FAILED' AND p_operation='FAIL')) FOR UPDATE;
  audit_actor:=registration."userId";
  PERFORM set_config('app.printing_session_row_id',session_row.id,true),
          set_config('app.printing_printer_id',printer_row.id,true);

  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  SELECT pi.id,pi."qrCodeId",pi.code,pi.state,pi."issueSequence",pi."dispatchMetadata"
      INTO item_row FROM public."PrintItem" pi
     WHERE pi."printSessionId"=session_row.id AND pi.state='RESERVED'
     ORDER BY pi."issueSequence" NULLS LAST,pi.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false); END IF;
    PERFORM set_config('app.printing_item_id',item_row.id,true);
    claim_attempt_id:=CASE WHEN evidence_claim THEN gen_random_uuid()::text ELSE NULL END;
    IF evidence_claim AND p_details->>'receiptRecoveryVersion'='1' THEN
      completion_correlation:=encode(sha256(convert_to('mscqr.print.hv-token.v1:'||claim_attempt_id,'UTF8')),'hex');
    END IF;
    UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',
      "issuedAt"=now_at,"dispatchedAt"=CASE WHEN evidence_claim THEN NULL ELSE now_at END,
      "dispatchMetadata"=CASE WHEN evidence_claim THEN jsonb_build_object(
        'dispatchEvidenceVersion',1,'attemptId',claim_attempt_id,'registrationId',p_registration_id,
        'sessionId',p_details->>'sessionId','journalState','NOT_RESERVED',
        'claimExpiresAt',now_at+interval '2 minutes','completionCorrelation',completion_correlation,
        'executionGeneration',current_generation) ELSE "dispatchMetadata" END,
      "issueSequence"=coalesce(item_row."issueSequence",session_row."issuedItems"+1),
      "attemptCount"="attemptCount"+1,"updatedAt"=now_at
      WHERE id=item_row.id;
    item_row."issueSequence":=coalesce(item_row."issueSequence",session_row."issuedItems"+1);
    UPDATE public."PrintSession" SET status='ACTIVE',"issuedItems"="issuedItems"+CASE WHEN item_row."issueSequence">session_row."issuedItems" THEN 1 ELSE 0 END,"updatedAt"=now_at WHERE id=session_row.id;
    UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER',
      "sentAt"=coalesce("sentAt",now_at),"updatedAt"=now_at WHERE id=job_row.id;
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"updatedAt"=now_at
      WHERE id=job_row."batchId" AND "lifecycleState"='CODES_GENERATED';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
    VALUES(gen_random_uuid()::text,item_row.id,'ISSUED','RESERVED','ISSUED',
      jsonb_build_object('dispatchMode','LOCAL_AGENT','registrationId',p_registration_id),audit_actor,now_at);
    RETURN (
      SELECT jsonb_build_object(
        'available',true,'printJobId',job_row.id,'printSessionId',session_row.id,
        'executionActivatedJobId',activation_job_id,
        'printItemId',item_row.id,'qrCodeId',item_row."qrCodeId",'code',item_row.code,
        'issueSequence',item_row."issueSequence",'issuedAt',now_at,
        'registrationId',p_registration_id,'attemptId',claim_attempt_id,'completionCorrelation',completion_correlation,
        'executionGeneration',CASE WHEN execution_state IS NOT NULL THEN current_generation ELSE NULL END,
        'jobNumber',job_row."jobNumber",'manufacturerId',job_row."manufacturerId",
        'reprintOfJobId',job_row."reprintOfJobId",
        'qrCode',jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'tokenNonce',q."tokenNonce",'tokenIssuedAt',q."tokenIssuedAt",
          'tokenExpiresAt',q."tokenExpiresAt",'tokenHash',q."tokenHash",'replayEpoch',q."replayEpoch",
          'status',q.status
        ),
        'batch',jsonb_build_object(
          'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'metadata',b.metadata,
          'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'location',l.location,'metadata',l.metadata)
        ),
        'manufacturer',jsonb_build_object('id',u.id,'name',u.name,'location',u.location,'metadata',u.metadata),
        'printer',jsonb_build_object(
          'id',printer_row.id,'name',printer_row.name,'connectionType',printer_row."connectionType",
          'commandLanguage',printer_row."commandLanguage",'nativePrinterId',printer_row."nativePrinterId",
          'ipAddress',printer_row."ipAddress",'port',printer_row.port,
          'calibrationProfile',printer_row."calibrationProfile",
          'capabilitySummary',printer_row."capabilitySummary",'metadata',printer_row.metadata
        )
      )
      FROM public."QRCode" q
      JOIN public."Batch" b ON b.id=job_row."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."User" u ON u.id=job_row."manufacturerId"
      WHERE q.id=item_row."qrCodeId"
    );
  END IF;

  SELECT pi.id,pi."qrCodeId",pi.state,pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata",pi."confirmationEvidence"
    INTO STRICT item_row FROM public."PrintItem" pi
   WHERE pi.id=p_item_id AND pi."printSessionId"=session_row.id FOR UPDATE;
  IF p_operation='BIND_RECOVERY_PAYLOAD' THEN
    IF job_row.status<>'SENT' OR session_row.status<>'ACTIVE' OR item_row.state<>'ISSUED'
       OR item_row."dispatchedAt" IS NOT NULL OR item_row."dispatchMetadata"->>'completionCorrelation' IS NULL
       OR item_row."dispatchMetadata"->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR coalesce(p_payload_hash,'') !~ '^[a-f0-9]{64}$'
       OR (item_row."dispatchMetadata" ? 'approvedRecoveryPayloadHash'
           AND item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash' IS DISTINCT FROM p_payload_hash)
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||jsonb_build_object('approvedRecoveryPayloadHash',p_payload_hash),
      "updatedAt"=now_at WHERE id=item_row.id;
    RETURN jsonb_build_object('bound',true);
  END IF;
  IF p_operation IN ('RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN
    completion_correlation:=item_row."dispatchMetadata"->>'completionCorrelation';
    IF completion_correlation IS NULL OR item_row."dispatchedAt" IS NULL
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
       OR p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
       OR p_details->>'originalSessionId' IS DISTINCT FROM session_row.id
       OR p_details->>'qrIdentity' IS DISTINCT FROM item_row."qrCodeId"
       OR p_device_job_ref IS DISTINCT FROM 'zebra-hv:'||completion_correlation
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    IF p_operation='RECEIPT_CONTEXT' THEN
      RETURN jsonb_build_object('expectedTokenHash',encode(sha256(convert_to(
        'MSCQR['||completion_correlation||':AUTHENTICITY CHECK]','UTF8')),'hex'));
    END IF;
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO STRICT receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa.id=p_details->>'challengeId' AND pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'operation'='RECEIPT_CHALLENGE' AND pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'printerId'=printer_row.id AND pa."expiresAt">clock_timestamp();
    IF p_details->>'challengeNonce' IS DISTINCT FROM receipt_challenge."heartbeatNonce"
       OR p_details->>'challengeExpiresAt' IS DISTINCT FROM to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR p_details->>'receiptDigest' IS NULL OR p_details->>'receiptDigest' !~ '^[a-f0-9]{64}$'
       OR p_details->>'observedAt' IS NULL
       OR (p_details->>'observedAt')::timestamptz AT TIME ZONE 'UTC' < item_row."dispatchedAt"
       OR (p_details->>'observedAt')::timestamptz > clock_timestamp()
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (gen_random_uuid()::text,p_registration_id,p_details->>'receiptDigest','receipt:'||receipt_challenge.id,
      now_at,receipt_challenge."expiresAt",false,false,jsonb_build_object('operation','RECEIPT_CONSUMED'),now_at)
    ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      IF item_row."confirmationEvidence"->>'receiptDigest'=p_details->>'receiptDigest' THEN
        RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',true);
      END IF;
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'CONNECTOR_RECEIPT_CONFLICT',audit_actor,jsonb_build_object('attemptId',p_details->>'attemptId'),now_at);
      RETURN jsonb_build_object('conflict',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') OR NOT EXISTS (
      SELECT 1 FROM public."QRCode" q WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED')
    ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    p_operation:='CONFIRM';
  END IF;
  IF p_operation IN ('ACK','CONFIRM','FAIL')
     AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
     AND p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
  THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('INTENT','ABORT') THEN
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'<>'1'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR item_row."dispatchMetadata"->>'registrationId' IS DISTINCT FROM p_registration_id
       OR p_details->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
       OR p_details->>'journalState' IS NULL
       OR p_details->>'journalState' NOT IN ('NOT_RESERVED','ATTEMPT_RESERVED')
       OR p_payload_hash !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='INTENT' THEN
      IF item_row."dispatchMetadata"->>'completionCorrelation' IS NOT NULL
         AND p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
      THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
      IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
         OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
         OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
         OR item_row."dispatchMetadata"->>'executionGeneration' IS DISTINCT FROM current_generation)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_details->>'journalState'<>'ATTEMPT_RESERVED' THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      -- A lost response is uncertain: never authorize the same physical attempt twice.
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED' OR item_row."dispatchedAt" IS NOT NULL OR item_row."agentAckedAt" IS NOT NULL
         OR now_at>(item_row."dispatchMetadata"->>'claimExpiresAt')::timestamp
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_EXPIRED' USING ERRCODE='42501'; END IF;
      UPDATE public."PrintItem" SET "dispatchedAt"=now_at,
        "dispatchMetadata"="dispatchMetadata" || jsonb_build_object('intentAt',now_at,
          'journalState','ATTEMPT_RESERVED','payloadHash',p_payload_hash),"updatedAt"=now_at WHERE id=item_row.id;
    ELSE
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED'
         OR item_row."agentAckedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      IF item_row."dispatchedAt" IS NULL THEN
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',p_details->>'attemptId',
            'journalState',p_details->>'journalState','reason',left(coalesce(p_details->>'reason','connector_aborted'),500)),
          "updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',p_details,audit_actor,now_at);
      ELSE
        IF item_row."dispatchMetadata"->>'intentAt' IS NULL OR p_details->>'journalState'<>'ATTEMPT_RESERVED'
           OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
        THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
        -- A committed intent may precede Windows submission, but abort alone cannot prove that it did.
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"='physical_outcome_unconfirmed',
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'INCIDENT_RAISED','ISSUED','ISSUED',p_details,audit_actor,now_at);
      END IF;
    END IF;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
      'CONNECTOR_'||p_operation,audit_actor,p_details,now_at);
    RETURN jsonb_build_object('printJobId',job_row.id,'printItemId',item_row.id,
      'operation',p_operation,'idempotent',false,'authorized',p_operation='INTENT');
  END IF;
  IF p_operation='ACK' THEN
    IF item_row.state IN ('AGENT_ACKED','FROZEN') AND nullif(p_device_job_ref,'') IS NOT NULL THEN
      -- The transport ACK comes before Windows submission. Retain the first
      -- spool identity only, once the same attempt reports its real spool ID.
      UPDATE public."PrintItem" SET "deviceJobRef"=p_device_job_ref,
        "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)
          || CASE WHEN p_details ? 'spoolIdentity' THEN jsonb_build_object('spoolIdentity',p_details->'spoolIdentity') ELSE '{}'::jsonb END,
        "updatedAt"=now_at
      WHERE id=item_row.id AND "deviceJobRef" IS NULL
        AND "dispatchMetadata"->>'attemptId'=p_details->>'attemptId'
        AND "dispatchMetadata"->>'sessionId'=p_details->>'sessionId'
        AND "dispatchMetadata"->>'payloadHash'=p_payload_hash;
      IF FOUND THEN RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',false); END IF;
    END IF;
    IF item_row.state IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',true);
    END IF;
    IF item_row.state<>'ISSUED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' AND item_row."dispatchMetadata"->>'intentAt' IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_INTENT_REQUIRED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
      "agentAckedAt"=now_at,"confirmationDeadlineAt"=now_at+interval '10 minutes',
      "deviceJobRef"=nullif(p_device_job_ref,''),
      "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)||p_details,"updatedAt"=now_at WHERE id=item_row.id;
  ELSIF p_operation='CONFIRM' THEN
    IF session_row.status='COMPLETED' AND item_row.state NOT IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'confirmed',true,'idempotent',true);
    END IF;
    IF NOT recovering_receipt AND item_row.state<>'AGENT_ACKED' AND NOT (
      item_row.state='FROZEN' AND item_row."agentAckedAt" IS NOT NULL
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
    ) THEN RAISE EXCEPTION 'PRINT_ACK_REQUIRED'; END IF;
    UPDATE public."PrintItem" SET state='PRINT_CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
      "printConfirmedAt"=now_at,"confirmationEvidence"=p_details,
      "deviceJobRef"=coalesce(nullif(p_device_job_ref,''),"deviceJobRef"),"failureReason"=NULL,"updatedAt"=now_at
      WHERE id=item_row.id;
    UPDATE public."QRCode" q SET "customerVerifiableAt"=now_at,"updatedAt"=now_at
      WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status='ACTIVATED'
        AND q."customerVerifiableAt" IS NULL AND q."issuanceMode"='GOVERNED_PRINT'
        AND q."tokenHash" IS NOT NULL AND q."tokenNonce" IS NOT NULL
        AND q."tokenExpiresAt">now_at AND EXISTS (SELECT 1 FROM public."Batch" b
        WHERE b.id=job_row."batchId" AND b."manufacturerId"=job_row."manufacturerId"
          AND b."licenseeId"=q."licenseeId"
          AND b."lifecycleState" NOT IN ('VOIDED','FAILED'));
    GET DIAGNOSTICS activated_count=ROW_COUNT;
    UPDATE public."QRCode" q SET status='PRINTED',"printedAt"=now_at,"printedByUserId"=audit_actor,
      "updatedAt"=now_at WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED','PRINTED');
    IF activated_count=1 THEN
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'AUTOMATIC_ACTIVATION',NULL,jsonb_build_object('printItemId',item_row.id,
          'printSessionId',session_row.id,'confirmedAt',now_at,'source','SIGNED_CONNECTOR_CONFIRM',
          'attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
    END IF;
    UPDATE public."PrintSession" SET "confirmedItems"="confirmedItems"+1,"updatedAt"=now_at
      WHERE id=session_row.id;
    SELECT count(*) INTO remaining FROM public."PrintItem" pi
      WHERE pi."printSessionId"=session_row.id AND pi.state NOT IN ('PRINT_CONFIRMED','CLOSED');
    IF remaining=0 THEN
      UPDATE public."PrintSession" SET status='COMPLETED',"failedReason"=NULL,
        "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status='CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
        "failureReason"=NULL,"confirmedAt"=now_at,"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED',"printedAt"=now_at,"updatedAt"=now_at
        WHERE id=job_row."batchId" AND "lifecycleState"='PRINT_ACKNOWLEDGED';
    ELSIF session_row.status='PAUSED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id AND pi.state='FAILED') THEN
        UPDATE public."PrintSession" SET status='FAILED',"completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        -- No physical outcome remains open; the operator may explicitly resume reserved work.
        UPDATE public."PrintJob" SET "pipelineState"='PAUSED',"failureReason"=NULL,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    ELSIF session_row.status='STOPPED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      UPDATE public."PrintJob" SET "pipelineState"='STOPPED',"updatedAt"=now_at WHERE id=job_row.id;
    END IF;
  ELSE
    IF p_operation='FAIL' AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
       AND (item_row."dispatchMetadata"->>'intentAt' IS NULL
         OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash')
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('FAILED','FROZEN') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'failed',true,'idempotent',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN
      UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
      UPDATE public."PrintSession" SET status=CASE WHEN session_row.status='STOPPED' THEN 'STOPPED'::public."PrintSessionStatus" ELSE 'PAUSED'::public."PrintSessionStatus" END,
        "failedReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status=CASE WHEN job_row.status='STOPPED' THEN 'STOPPED'::public."PrintJobStatus" ELSE 'PAUSED'::public."PrintJobStatus" END,
        "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
    ELSE
      UPDATE public."PrintItem" SET state='FAILED',"pipelineState"='FAILED',"failedAt"=now_at,
        "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"updatedAt"=now_at
        WHERE id=item_row.id;
      IF session_row.status='STOPPED' THEN
        UPDATE public."PrintJob" SET "pipelineState"=CASE WHEN EXISTS (
            SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
              AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN'))
            THEN 'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState" ELSE 'STOPPED'::public."PrintPipelineState" END,
          "updatedAt"=now_at WHERE id=job_row.id;
      ELSIF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')) THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",left(coalesce(p_details->>'reason','connector_failure'),500)),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",left(coalesce(p_details->>'reason','connector_failure'),500)),"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        UPDATE public."PrintSession" SET status='FAILED',"failedReason"=left(coalesce(p_details->>'reason','connector_failure'),500),
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    END IF;
  END IF;
  INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
  VALUES(gen_random_uuid()::text,item_row.id,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'INCIDENT_RAISED' ELSE 'FAILED' END END::public."PrintItemEventType",
    item_row.state,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'FROZEN' ELSE 'FAILED' END END::public."PrintItemState",
    p_details,audit_actor,now_at);
  INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
  VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
    'CONNECTOR_'||p_operation,audit_actor,
    jsonb_build_object('registrationId',p_registration_id,'printerId',p_printer_id,'deviceJobRef',p_device_job_ref),now_at);
  IF recovering_receipt THEN RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',false); END IF;
  RETURN jsonb_build_object('printJobId',job_row.id,'printSessionId',session_row.id,
    'printItemId',item_row.id,'operation',p_operation,'idempotent',false,
    'remainingToPrint',CASE WHEN p_operation='CONFIRM' THEN remaining ELSE NULL END);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_prior_job_recovery_required(p_printer_id text, p_excluded_job_id text, p_execution_state jsonb)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (SELECT 1 FROM public."PrintJob" prior_job
    WHERE prior_job."printerId"=p_printer_id AND prior_job.id IS DISTINCT FROM p_excluded_job_id
      AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
      AND NOT (prior_job.status='STOPPED' AND coalesce((p_execution_state->'clearedJobs') ? prior_job.id,false)));
$function$;
REVOKE ALL ON FUNCTION app_rls.printing_prior_job_recovery_required(text,text,jsonb) FROM PUBLIC;
CREATE OR REPLACE FUNCTION app_rls.printing_readiness(p_capability text, p_purpose text, p_request_id text, p_operation text, p_subject_id text, p_options jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  job_row record;
  result jsonb;
  page_limit integer;
  target_batch_id text;
  target_job_id text;
  target_registration_id text;
  prior_job_recovery_required boolean:=false;
  released_user_id text;
  approved_user_id text;
BEGIN
  IF p_purpose<>'printing-readiness'
     OR p_operation NOT IN ('BATCH','JOB','JOB_LIST','ATTENTION_QUEUE','RELEASE','REISSUE','REISSUE_REQUEST','REISSUE_LIST','PRINTABLE_ITEMS','PRINTER','PRINTER_LIST','PRINTER_STATUS','VALIDATION_EVIDENCE')
     OR (p_operation<>'REISSUE_LIST' AND (p_subject_id IS NULL OR p_subject_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'))
     OR jsonb_typeof(coalesce(p_options,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,NULL
  );
  target_job_id:=CASE WHEN p_operation IN ('JOB','REISSUE') THEN p_subject_id END;
  IF target_job_id IS NOT NULL THEN
    PERFORM set_config('app.printing_job_id',target_job_id,true);
    SELECT j."batchId" INTO STRICT target_batch_id FROM public."PrintJob" j WHERE j.id=target_job_id;
  ELSIF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    SELECT r."batchId" INTO STRICT target_batch_id FROM public."PrintReissueRequest" r WHERE r.id=p_subject_id;
  ELSIF p_operation IN ('PRINTER','PRINTER_LIST','PRINTER_STATUS') THEN
    target_batch_id:=p_options->>'batchId';
  ELSIF p_operation NOT IN ('JOB_LIST','ATTENTION_QUEUE','REISSUE_LIST') THEN
    target_batch_id:=p_subject_id;
  END IF;
  IF target_batch_id IS NOT NULL THEN
    SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
      p_capability,p_purpose,p_request_id,target_batch_id
    );
  END IF;

  IF p_operation IN ('BATCH','RELEASE','PRINTABLE_ITEMS') THEN
    SELECT b.id,b.name,b."licenseeId",b."manufacturerId",b."lifecycleState",
      b."sampleScanPolicy",b."totalCodes",b."printedAt",b."releasedAt"
      INTO STRICT batch_row FROM public."Batch" b WHERE b.id=target_batch_id;
    RETURN jsonb_build_object(
      'batch',jsonb_build_object(
        'id',batch_row.id,'name',batch_row.name,'licenseeId',batch_row."licenseeId",
        'manufacturerId',batch_row."manufacturerId",'lifecycleState',batch_row."lifecycleState",
        'sampleScanPolicy',batch_row."sampleScanPolicy",'totalCodes',batch_row."totalCodes",
        'printedAt',batch_row."printedAt",'releasedAt',batch_row."releasedAt"
      ),
      'printableItems',coalesce((
        SELECT jsonb_agg(jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'status',q.status,'replayEpoch',q."replayEpoch"
        ) ORDER BY q."displayCode",q.id)
        FROM (
          SELECT q.id,q.code,q."displayCode",q."licenseeId",q."batchId",
            q.status,q."replayEpoch",q."printJobId"
          FROM public."QRCode" q
           WHERE q."batchId"=batch_row.id
             AND q.status='ALLOCATED'::public."QRStatus" AND q."printJobId" IS NULL
             AND (nullif(p_options->>'rangeStart','') IS NULL OR q."displayCode">=p_options->>'rangeStart')
             AND (nullif(p_options->>'rangeEnd','') IS NULL OR q."displayCode"<=p_options->>'rangeEnd')
             AND NOT EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."qrCodeId"=q.id)
           ORDER BY q."displayCode",q.id
           LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,500),1),200000)
        ) q
      ),'[]'::jsonb),
      'qrCount',(SELECT count(*) FROM public."QRCode" q WHERE q."batchId"=batch_row.id),
      'confirmedItemCount',(SELECT count(*) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."batchId"=batch_row.id AND pi."printConfirmedAt" IS NOT NULL),
      'sampleCount',(SELECT count(DISTINCT pa."qrCodeId") FROM public."PrintAuditEvent" pa
        WHERE pa."batchId"=batch_row.id AND pa."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')),
      'sampleRequired',CASE coalesce(batch_row."sampleScanPolicy"->>'type',batch_row."sampleScanPolicy"->>'mode','ONE_PER_PRINT_JOB')
        WHEN 'ONE_PER_PRINT_JOB' THEN 1
        WHEN 'ONE_PER_ROLL' THEN 1
        WHEN 'ONE_PER_N_LABELS' THEN GREATEST(1,ceil(batch_row."totalCodes"::numeric/GREATEST(coalesce((batch_row."sampleScanPolicy"->>'n')::integer,batch_row."totalCodes"),1))::integer)
        WHEN 'PERCENTAGE' THEN GREATEST(
          GREATEST(coalesce((batch_row."sampleScanPolicy"->>'min')::integer,1),1),
          ceil(batch_row."totalCodes"*GREATEST(coalesce((batch_row."sampleScanPolicy"->>'percentage')::numeric,1),0.01)/100)::integer
        )
        ELSE 1 END,
      'latestJob',(SELECT to_jsonb(j) FROM (
        SELECT job.id,job."jobNumber",job."batchId",job."manufacturerId",job."printerId",
          job.status,job."printMode",job."pipelineState",job."payloadType",job."payloadHash",
          job.quantity,job."itemCount",job."rangeStart",job."rangeEnd",job."sentAt",
          job."completedAt",job."failureReason",job."reprintOfJobId",job."approvedByUserId",
          job."reprintReason",job."confirmedAt",job."createdAt",job."updatedAt"
        FROM public."PrintJob" job WHERE job."batchId"=batch_row.id
        ORDER BY job."createdAt" DESC LIMIT 1
      ) j)
    );
  END IF;

  IF p_operation='VALIDATION_EVIDENCE' THEN
    SELECT j.id,j."approvedByUserId",j.status,j."pipelineState",j."itemCount",j.quantity,
      j."payloadHash",j."sentAt",j."confirmedAt",j."printerId" INTO STRICT job_row
      FROM public."PrintJob" j
      WHERE j."batchId"=target_batch_id
        AND (nullif(p_options->>'printJobId','') IS NULL OR j.id=p_options->>'printJobId')
      ORDER BY j."createdAt" DESC,j.id DESC
      LIMIT 1;
    PERFORM set_config('app.printing_job_id',job_row.id,true);
    SELECT b."releasedByUserId" INTO released_user_id
      FROM public."Batch" b WHERE b.id=target_batch_id;
    approved_user_id:=job_row."approvedByUserId";
    PERFORM set_config('app.printing_released_user_id',coalesce(released_user_id,''),true),
            set_config('app.printing_approved_user_id',coalesce(approved_user_id,''),true);
    RETURN (
      WITH selected_sample AS (
        SELECT q.id,q.code,q.status,q."printedAt",q."createdAt",q."batchId",q."printJobId"
        FROM public."QRCode" q
        WHERE q."batchId"=target_batch_id AND q."printJobId"=job_row.id
          AND (
            NOT EXISTS (
              SELECT 1 FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            )
            OR q.id=(
              SELECT pae."qrCodeId" FROM public."PrintAuditEvent" pae
              WHERE pae."batchId"=target_batch_id AND pae."printJobId"=job_row.id
                AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
              ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
            )
          )
        ORDER BY q."printedAt" NULLS LAST,q."createdAt",q.id LIMIT 1
      )
      SELECT jsonb_build_object(
        'generatedAt',transaction_timestamp(),
        'batch',jsonb_build_object(
          'id',b.id,'displayCode',coalesce(b.name,b."startCode"),
          'lifecycleState',b."lifecycleState",
          'brand',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix)
        ),
        'printJob',jsonb_build_object('id',job_row.id,'status',job_row.status,'pipelineState',job_row."pipelineState"),
        'printer',jsonb_build_object(
          'id',p.id,'name',p.name,'profileName',p.model,
          'model',p.model,'transport',
            CASE p."connectionType"
              WHEN 'NETWORK_IPP'::public."PrinterConnectionType" THEN 'ipp'
              WHEN 'LOCAL_AGENT'::public."PrinterConnectionType" THEN 'local-agent'
              ELSE 'tcp-raw' END,
          'host',coalesce(p.host,p."ipAddress"),'port',p.port
        ),
        'labelCount',coalesce(job_row."itemCount",job_row.quantity,b."totalCodes"),
        'payloadHash',job_row."payloadHash",'sentAt',job_row."sentAt",
        'physicalPrintConfirmedAt',job_row."confirmedAt",
        'sampleScanVerifiedAt',(
          SELECT pae."createdAt" FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
            AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
          ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1
        ),
        'releasedAt',b."releasedAt",
        'releasedBy',CASE WHEN released_by.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',released_by.id,'displayName',coalesce(released_by.name,released_by.email),'role',released_by.role) END,
        'checker',CASE WHEN checker.id IS NULL THEN NULL ELSE jsonb_build_object(
          'id',checker.id,'displayName',coalesce(checker.name,checker.email),'role',checker.role) END,
        'sampleQr',jsonb_build_object(
          'id',sample.id,
          'publicCode',CASE WHEN coalesce((p_options->>'includePublicCode')::boolean,false) THEN sample.code END,
          'maskedPublicCode',CASE WHEN sample.code IS NULL THEN NULL
            WHEN length(sample.code)<=12 THEN left(sample.code,3)||'...'||right(sample.code,2)
            ELSE left(sample.code,6)||'...'||right(sample.code,6) END,
          'verifyUrl',NULL
        ),
        'verify',jsonb_build_object(
          'result',CASE
            WHEN sample.id IS NULL THEN 'not_found'
            WHEN sample.status='BLOCKED'::public."QRStatus" THEN 'blocked'
            WHEN b."lifecycleState"='RELEASED'::public."BatchLifecycleState" THEN 'authentic_released'
            WHEN sample.status IN ('PRINTED'::public."QRStatus",'ACTIVATED'::public."QRStatus") THEN 'authentic_not_released'
            ELSE 'not_ready' END,
          'routeUsesExactPublicCode',coalesce(sample.code LIKE 'c\_%' ESCAPE '\',false)
        ),
        'auditEventIds',coalesce((
          SELECT jsonb_agg(pae.id ORDER BY pae."createdAt",pae.id)
          FROM public."PrintAuditEvent" pae
          WHERE pae."batchId"=b.id
            AND (pae."printJobId"=job_row.id OR pae."eventType" LIKE 'batch_release%')
        ),'[]'::jsonb),
        'auditEvents',jsonb_build_object(
          'sampleScanVerifiedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'batchReleasedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('BATCH_RELEASED','batch_released')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1),
          'approvalGrantedId',(SELECT pae.id FROM public."PrintAuditEvent" pae
            WHERE pae."batchId"=b.id AND pae."printJobId"=job_row.id
              AND pae."eventType" IN ('RELEASE_APPROVED','batch_release_approval_granted')
            ORDER BY pae."createdAt" DESC,pae.id DESC LIMIT 1)
        ),
        'legacyRisk',jsonb_build_object(
          'status',CASE
            WHEN legacy.total=0 THEN 'no_legacy_public_codes_in_batch'
            WHEN legacy.unsafe>0 THEN 'legacy_codes_locked'
            ELSE 'legacy_codes_review_required' END,
          'totalLegacyCodes',legacy.total,'unsafeLegacyCodes',legacy.unsafe
        )
      )
      FROM public."Batch" b
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      LEFT JOIN public."Printer" p ON p.id=job_row."printerId"
      LEFT JOIN public."User" released_by ON released_by.id=b."releasedByUserId"
      LEFT JOIN public."User" approved_by ON approved_by.id=job_row."approvedByUserId"
      LEFT JOIN public."User" checker ON checker.id=coalesce(approved_by.id,released_by.id)
      LEFT JOIN selected_sample sample ON true
      CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\') AS total,
          count(*) FILTER (WHERE q.code NOT LIKE 'c\_%' ESCAPE '\' AND (
            q."printedAt" IS NOT NULL OR q."scannedAt" IS NOT NULL OR q."scanCount">0
            OR q.status IN ('PRINTED'::public."QRStatus",'SCANNED'::public."QRStatus",
              'REDEEMED'::public."QRStatus",'BLOCKED'::public."QRStatus")
          )) AS unsafe
        FROM public."QRCode" q WHERE q."batchId"=b.id
      ) legacy
      WHERE b.id=target_batch_id
    );
  END IF;

  IF p_operation='PRINTER_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(p) ORDER BY p."isDefault" DESC,p.name,p.id)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(printer.metadata,'{}'::jsonb)) e
            WHERE e.key IN ('lastTestLabelConfirmedAt','lastTestLabelFingerprint','lastTestLabelConnectionType'))||CASE WHEN device.test->>'verificationMode' IS DISTINCT FROM 'OPERATOR_CHALLENGE'
            AND device.test->>'status' IN ('CLAIMED','ACKED','FAILED') AND device.test ? 'claimedAt'
          THEN jsonb_build_object('pendingLocalAgentTestLabel',jsonb_build_object(
            'testJobId',device.test->>'testJobId','expiresAt',device.test->>'expiresAt',
            'status',device.test->>'status','claimedAt',device.test->>'claimedAt'))
          ELSE '{}'::jsonb END AS metadata,
          CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',printer.id,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',printer."connectionType",'deliveryMode',printer."deliveryMode",
        'printerRegistrationId',printer."printerRegistrationId",'nativePrinterId',printer."nativePrinterId",
        'deviceFingerprint',printer."deviceFingerprint",'agentId',printer."agentId",'commandLanguage',printer."commandLanguage",
        'capabilitySummary',printer."capabilitySummary",'calibrationProfile',printer."calibrationProfile",
        'ipAddress',printer."ipAddress",'host',printer.host,'port',printer.port,'printerUri',printer."printerUri",
        'resourcePath',printer."resourcePath",'tlsEnabled',printer."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS "diagnosticVerification",printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        CROSS JOIN LATERAL (SELECT printer.metadata->'pendingLocalAgentTestLabel' AS test) device
        WHERE (coalesce((p_options->>'includeInactive')::boolean,false) OR printer."isActive")
        AND (
          actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          OR (actor.role='LICENSEE_ADMIN'
            AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
          OR (actor.role='MANUFACTURER_ADMIN' AND (
            printer."assignedUserId"=actor."userId"
            OR EXISTS (
              SELECT 1 FROM public."PrinterRegistration" pr
              WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
                AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
            )
            OR EXISTS (
              SELECT 1 FROM public."ManufacturerLicenseeLink" ml
              WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer."licenseeId"
            )
          ))
        )
      ) p
    ),'[]'::jsonb);
  END IF;

  IF p_operation='PRINTER' THEN
    RETURN (
      SELECT to_jsonb(p)
      FROM (
        SELECT printer.id,printer.name,printer.vendor,printer.model,printer."connectionType",
          printer."commandLanguage",printer."ipAddress",printer.host,printer.port,printer."resourcePath",
          printer."tlsEnabled",printer."printerUri",printer."deliveryMode",printer."gatewayId",
          printer."gatewayLastSeenAt",printer."gatewayStatus",printer."gatewayLastError",
          printer."nativePrinterId",printer."agentId",printer."deviceFingerprint",
          printer."printerRegistrationId",printer."orgId",printer."licenseeId",
          printer."assignedUserId",printer."createdByUserId",printer."isActive",printer."isDefault",
          printer."lastSeenAt",printer."lastValidatedAt",printer."lastValidationStatus",
          printer."lastValidationMessage",printer."capabilitySummary",printer."calibrationProfile",
          (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(printer.metadata,'{}'::jsonb)) e
            WHERE e.key IN ('lastTestLabelConfirmedAt','lastTestLabelFingerprint','lastTestLabelConnectionType'))||CASE WHEN device.test->>'verificationMode' IS DISTINCT FROM 'OPERATOR_CHALLENGE'
            AND device.test->>'status' IN ('CLAIMED','ACKED','FAILED') AND device.test ? 'claimedAt'
          THEN jsonb_build_object('pendingLocalAgentTestLabel',jsonb_build_object(
            'testJobId',device.test->>'testJobId','expiresAt',device.test->>'expiresAt',
            'status',device.test->>'status','claimedAt',device.test->>'claimedAt'))
          ELSE '{}'::jsonb END AS metadata,
          CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',printer.id,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',printer."connectionType",'deliveryMode',printer."deliveryMode",
        'printerRegistrationId',printer."printerRegistrationId",'nativePrinterId',printer."nativePrinterId",
        'deviceFingerprint',printer."deviceFingerprint",'agentId',printer."agentId",'commandLanguage',printer."commandLanguage",
        'capabilitySummary',printer."capabilitySummary",'calibrationProfile',printer."calibrationProfile",
        'ipAddress',printer."ipAddress",'host',printer.host,'port',printer.port,'printerUri',printer."printerUri",
        'resourcePath',printer."resourcePath",'tlsEnabled',printer."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS "diagnosticVerification",printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
        CROSS JOIN LATERAL (SELECT printer.metadata->'pendingLocalAgentTestLabel' AS test) device
        WHERE printer.id=p_subject_id AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN'
          AND printer."licenseeId"=actor."licenseeId" AND printer."orgId"=actor."organizationId")
        OR printer."assignedUserId"=actor."userId"
        OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        )
      )
      ) p
    );
  END IF;

  IF p_operation='PRINTER_STATUS' THEN
    IF p_subject_id IS DISTINCT FROM actor."userId" THEN
      RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    SELECT pr.id INTO target_registration_id
      FROM public."PrinterRegistration" pr
      WHERE pr."userId"=actor."userId" AND pr."revokedAt" IS NULL
        AND pr."trustStatus"<>'REVOKED'::public."PrinterTrustStatus"
      ORDER BY pr."approvedAt" DESC NULLS LAST,pr."lastSeenAt" DESC NULLS LAST,pr."updatedAt" DESC
      LIMIT 1;
    PERFORM set_config('app.printing_registration_id',coalesce(target_registration_id,''),true),
      set_config('app.printing_execution_key',coalesce('connector-execution:'||target_registration_id,''),true);
    RETURN (
      WITH registration AS (
        SELECT pr.id,pr."userId",pr."orgId",pr."licenseeId",
          pr."agentId",pr."deviceFingerprint",pr."trustStatus",pr."trustReason",
          pr."approvedAt",pr."lastSeenAt",pr."updatedAt"
        FROM public."PrinterRegistration" pr
        WHERE pr.id=target_registration_id
      ), attestation AS (
        SELECT pa.id,pa."printerRegistrationId",pa.metadata,pa."expiresAt",pa."trustValid",
          pa."signatureValid",pa."attestedAt",pa."rejectionReason",pa."createdAt",
          coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp(),false) AS session_connected,
          ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior WHERE prior."registrationId"=pa."printerRegistrationId"
          )) OR coalesce(active_session."connectionState"='CONNECTED' AND active_session."revokedAt" IS NULL
            AND active_session."expiresAt">transaction_timestamp()
            AND active_session."lastSignedHeartbeatAt">transaction_timestamp()-interval '35 seconds',false)) AS session_authorized
        FROM public."PrinterAttestation" pa
        JOIN registration pr ON pr.id=pa."printerRegistrationId"
        LEFT JOIN LATERAL (
            SELECT s."connectionState",s."revokedAt",s."expiresAt",s."lastSignedHeartbeatAt"
            FROM public."PrinterAgentSession" s
            WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
              AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
              AND s.metadata->>'printerId'=pa.metadata->>'printerId'
              AND s.metadata->>'manufacturerId'=pr."userId"
              AND s.metadata->>'orgId' IS NOT DISTINCT FROM pr."orgId"
              AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM pr."licenseeId"
        ) active_session ON true
        WHERE NOT (pa.metadata ? 'operation')
          AND (pa.metadata->>'source'='PERSISTENT_SESSION' OR NOT EXISTS (
            SELECT 1 FROM public."PrinterAgentSession" prior
            WHERE prior."registrationId"=pa."printerRegistrationId"
          ))
        ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
      )
      SELECT CASE WHEN pr.id IS NULL THEN jsonb_build_object(
        'connected',false,'trusted',false,'compatibilityMode',false,
        'eligibleForPrinting',false,'requiredForPrinting',true,
        'connectionClass','BLOCKED','stale',true,
        'securePrinterSession',false,'freshHelperHeartbeat',false,
        'helperConnection',false,'eligiblePrinter',false,
        'missingFields',jsonb_build_array('printerRegistration','freshHelperHeartbeat',
          'helperConnection','eligiblePrinter','securePrinterSession','selectedPrinter'),
        'registrationId',NULL,'lastHeartbeatAt',NULL,'ageSeconds',NULL,
        'error','No printer registration'
      ) ELSE (
        coalesce(pa.metadata,'{}'::jsonb)
        ||jsonb_build_object(
          'connected',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized END,
          'printerAvailable',coalesce((pa.metadata->>'connected')::boolean,false) AND pa."expiresAt">transaction_timestamp(),
          'trusted',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'compatibilityMode',false,
          'requiredForPrinting',true,
          'diagnosticRecoveryRequired',coalesce(diagnostic.pending,false),
          'diagnosticRecoveryId',diagnostic.id,
          'diagnosticRecoveryRequested',coalesce(diagnostic.requested,false),
          'diagnosticVerification',diagnostic.verification,
          'eligibleForDiagnostic',coalesce(diagnostic_transport.ready,false),
          'priorJobRecoveryRequired',recovery.required,
          'eligibleForPrinting',coalesce(diagnostic_transport.ready,false)
            AND coalesce(diagnostic.configuration_verified,false) AND NOT recovery.required,
          'connectionClass',CASE WHEN pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            THEN 'TRUSTED' ELSE 'BLOCKED' END,
          'stale',pa."expiresAt"<=transaction_timestamp() OR NOT pa.session_authorized,
          'securePrinterSession',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized,
          'freshHelperHeartbeat',pa."expiresAt">transaction_timestamp() AND pa.session_authorized,
          'helperConnection',CASE WHEN pa.metadata->>'source'='PERSISTENT_SESSION' THEN pa.session_authorized
            ELSE coalesce((pa.metadata->>'connected')::boolean,false)
              AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized END,
          'eligiblePrinter',coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'',
          'missingFields','[]'::jsonb,
          'registrationId',pr.id,'agentId',pr."agentId",
          'deviceFingerprint',pr."deviceFingerprint",'trustStatus',pr."trustStatus",
          'persistentSessionRequired',true,
          'persistentSessionCapable',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION',false),
          'persistentSessionDisconnected',coalesce(pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected,false),
          'trustReason',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale' ELSE pr."trustReason" END,'lastHeartbeatAt',pa."attestedAt",
          'ageSeconds',greatest(0,extract(epoch FROM transaction_timestamp()-pa."attestedAt")::integer),
          'signedAttestation',jsonb_build_object(
            'required',true,'present',true,'signatureValid',pa."signatureValid",
            'fresh',pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa.session_authorized,
            'issuedAt',pa.metadata->>'heartbeatIssuedAt','rejectReason',pa."rejectionReason"
          ),
          'error',CASE
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_connected THEN 'Persistent printer session is disconnected.'
            WHEN pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT pa.session_authorized THEN 'Persistent printer session heartbeat is stale.'
            WHEN pa.session_authorized AND pa."expiresAt"<=transaction_timestamp() THEN 'Printer attestation expired'
            WHEN pa.session_authorized AND NOT coalesce((pa.metadata->>'connected')::boolean,false)
            THEN 'Selected printer health is unavailable or stale'
            WHEN pa."trustValid" AND pa."expiresAt">transaction_timestamp() AND pa.session_authorized
            THEN NULL ELSE coalesce(pa."rejectionReason",pr."trustReason",'Printer attestation stale') END
        )
      ) END
      FROM (SELECT 1) seed
      LEFT JOIN registration pr ON true
      LEFT JOIN attestation pa ON true
      LEFT JOIN LATERAL (
          SELECT p.id AS printer_id,coalesce(device.test->>'status','') NOT IN ('CONFIRMED','UNKNOWN')
                 AND (device.test ? 'claimedAt' OR device.test->>'status' IN ('CLAIMED','ACKED')) AS pending,
            device.test->>'testJobId' AS id, (device.test ? 'recoveryRequestId') AS requested,
            NOT (coalesce(p.metadata->>'operatorVerificationRequired','')='true' OR coalesce(p.metadata ? 'lastOperatorVerifiedDiagnostic',false)) OR coalesce((p.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=p.id
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND p.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled"),false) AS configuration_verified,
            CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',p.id,
            'settledIntentId',CASE WHEN device.test->>'status' IN ('CONFIRMED','UNKNOWN')
              OR (NOT (device.test ? 'claimedAt') AND (
                device.test->>'status'='EXPIRED'
                OR (device.test->>'status'='PENDING' AND nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp())
              ))
              THEN device.test->>'intentId' END,
            'dispatchExpiresAt',device.test->>'expiresAt',
            'verificationExpiresAt',device.test->>'verificationExpiresAt',
            'recoveryEligibleAt',coalesce(device.test->>'recoveryEligibleAt',device.test->>'expiresAt'),
            'attemptsRemaining',greatest(0,5-coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)),
            'verifiedAt',device.test->>'operatorVerifiedAt',
            'status',CASE
              WHEN device.test->>'settlementKind'='OPERATOR_ATTESTED' THEN CASE
                WHEN device.test->'configuration'=jsonb_build_object('connectionType',p."connectionType",'deliveryMode',p."deliveryMode",
        'printerRegistrationId',p."printerRegistrationId",'nativePrinterId',p."nativePrinterId",
        'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",'commandLanguage',p."commandLanguage",
        'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
        'ipAddress',p."ipAddress",'host',p.host,'port',p.port,'printerUri',p."printerUri",
        'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") THEN 'OPERATOR_VERIFIED' ELSE 'READY_TO_TEST' END
              WHEN device.test->>'status'='UNKNOWN' THEN 'UNKNOWN'
              WHEN device.test ? 'recoveryRequestId' THEN 'RECOVERY_REQUESTED'
              WHEN device.test->>'status'='FAILED' THEN 'RECOVERY_REQUIRED'
              WHEN nullif(device.test->>'verificationExpiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              WHEN coalesce(jsonb_array_length(device.test->'verificationAttempts'),0)>=5 THEN 'ATTEMPTS_EXHAUSTED'
              WHEN device.test ? 'verificationExpiresAt' THEN 'AWAITING_OPERATOR'
              WHEN nullif(device.test->>'expiresAt','')::timestamptz<=clock_timestamp() THEN 'EXPIRED'
              ELSE 'WAITING_FOR_ACK' END) END AS verification FROM public."Printer" p
          CROSS JOIN LATERAL (SELECT p.metadata->'pendingLocalAgentTestLabel' AS test) device
          WHERE (p.id=pa.metadata->>'printerId' OR (
            pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
            AND p."nativePrinterId"=coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId')
          ))
            AND p."printerRegistrationId"=pr.id AND p."assignedUserId"=pr."userId"
            AND p."licenseeId" IS NOT DISTINCT FROM pr."licenseeId"
            AND p."orgId" IS NOT DISTINCT FROM pr."orgId"
            AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
          ORDER BY (p.id=pa.metadata->>'printerId') DESC NULLS LAST
          LIMIT 1
      ) diagnostic ON true
      LEFT JOIN public."SystemCheckpoint" execution ON execution.key='connector-execution:'||pr.id
      CROSS JOIN LATERAL (
        SELECT diagnostic.printer_id IS NOT NULL AND app_rls.printing_prior_job_recovery_required(
          diagnostic.printer_id,NULL,execution.value) AS required
      ) recovery
      CROSS JOIN LATERAL (SELECT pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
            AND NOT coalesce(diagnostic.pending,false)
            AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'' AS ready) diagnostic_transport
    );
  END IF;

  IF p_operation IN ('JOB','REISSUE') THEN
    SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",j.status,
      j."printMode",j."pipelineState",j."payloadType",j."payloadHash",j.quantity,j."itemCount",
      j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
      j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
      j."createdAt",j."updatedAt" INTO STRICT job_row
      FROM public."PrintJob" j WHERE j.id=target_job_id;
    IF p_operation='JOB' AND actor.role='MANUFACTURER_ADMIN' AND job_row."manufacturerId"=actor."userId"
       AND job_row."printMode"='LOCAL_AGENT' AND job_row.status IN ('PENDING','SENT','PAUSED') THEN
      SELECT ps."printerRegistrationId" INTO target_registration_id
      FROM public."PrintSession" ps WHERE ps."printJobId"=job_row.id AND ps."batchId"=job_row."batchId"
        AND ps."manufacturerId"=actor."userId" AND ps."printerId"=job_row."printerId";
      PERFORM set_config('app.printing_registration_id',coalesce(target_registration_id,''),true),
        set_config('app.printing_execution_key',coalesce('connector-execution:'||target_registration_id,''),true);
      prior_job_recovery_required:=app_rls.printing_prior_job_recovery_required(
        job_row."printerId",job_row.id,(SELECT sc.value FROM public."SystemCheckpoint" sc
          WHERE sc.key='connector-execution:'||target_registration_id));
    END IF;
    RETURN jsonb_build_object(
      'job',to_jsonb(job_row)||jsonb_build_object('priorJobRecoveryRequired',prior_job_recovery_required),
      'session',(SELECT to_jsonb(ps) FROM (
        SELECT session.id,session."printJobId",session."batchId",session."manufacturerId",
          session."printerRegistrationId",session."printerId",session.status,session."totalItems",
          session."issuedItems",session."confirmedItems",session."frozenItems",session."failedReason",
          session."startedAt",session."completedAt",session."createdAt",session."updatedAt"
        FROM public."PrintSession" session WHERE session."printJobId"=job_row.id
      ) ps),
      'items',coalesce((SELECT jsonb_agg(
        jsonb_build_object(
          'id',pi.id,'printSessionId',pi."printSessionId",'qrCodeId',pi."qrCodeId",'code',pi.code,
          'state',pi.state,'pipelineState',pi."pipelineState",'issueSequence',pi."issueSequence",
          'attemptCount',pi."attemptCount",'deviceJobRef',pi."deviceJobRef",
          'dispatchMetadata',pi."dispatchMetadata",'confirmationEvidence',pi."confirmationEvidence",
          'issuedAt',pi."issuedAt",'dispatchedAt',pi."dispatchedAt",'agentAckedAt',pi."agentAckedAt",
          'confirmationDeadlineAt',pi."confirmationDeadlineAt",'printConfirmedAt',pi."printConfirmedAt",
          'closedAt',pi."closedAt",'frozenAt',pi."frozenAt",'failedAt',pi."failedAt",
          'failureReason',pi."failureReason",'deadLetterReason',pi."deadLetterReason",
          'createdAt',pi."createdAt",'updatedAt',pi."updatedAt",
          'qrCode',jsonb_build_object('id',q.id,'code',q.code,'displayCode',q."displayCode",'status',q.status)
        ) ORDER BY pi."issueSequence" NULLS LAST,pi.id
      ) FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        JOIN public."QRCode" q ON q.id=pi."qrCodeId"
        WHERE ps."printJobId"=job_row.id),'[]'::jsonb)
    );
  END IF;

  IF p_operation='REISSUE_REQUEST' THEN
    PERFORM set_config('app.printing_reissue_id',p_subject_id,true);
    RETURN (
      SELECT to_jsonb(r)||jsonb_build_object(
        'originalPrintJob',jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'printMode',j."printMode",'pipelineState',j."pipelineState",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        )
      )
      FROM (
        SELECT request.id,request."originalPrintJobId",request."replacementPrintJobId",
          request."requestedByUserId",request."approvedByUserId",request."licenseeId",
          request."manufacturerId",request."batchId",request."requestedByRole",
          request."targetApproverRole",request.quantity,request."affectedRangeStart",
          request."affectedRangeEnd",request."decisionNote",request."approvalReferenceId",
          request.status,request.reason,request."rejectionReason",request."approvedAt",
          request."rejectedAt",request."executedAt",request."createdAt",request."updatedAt"
        FROM public."PrintReissueRequest" request WHERE request.id=p_subject_id
      ) r
      JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
      JOIN public."Batch" b ON b.id=j."batchId"
      JOIN public."Printer" p ON p.id=j."printerId"
    );
  END IF;

  IF p_operation='REISSUE_LIST' THEN
    RETURN coalesce((
      SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
      FROM (
        SELECT r.id,r."originalPrintJobId",r."replacementPrintJobId",r."requestedByUserId",
          r."approvedByUserId",r."licenseeId",r."manufacturerId",r."batchId",r."requestedByRole",
          r."targetApproverRole",r.quantity,r."affectedRangeStart",r."affectedRangeEnd",
          r."decisionNote",r."approvalReferenceId",r.status,r.reason,r."rejectionReason",
          r."approvedAt",r."rejectedAt",r."executedAt",r."createdAt",r."updatedAt",
          jsonb_build_object(
          'id',j.id,'jobNumber',j."jobNumber",'status',j.status,'quantity',j.quantity,
          'itemCount',j."itemCount",'rangeStart',j."rangeStart",'rangeEnd',j."rangeEnd",
          'batch',jsonb_build_object('id',b.id,'name',b.name,'licenseeId',b."licenseeId"),
          'printer',jsonb_build_object('id',p.id,'name',p.name)
        ) AS "originalPrintJob"
        FROM public."PrintReissueRequest" r
        JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
        JOIN public."Batch" b ON b.id=j."batchId" AND b.id=r."batchId" AND b."licenseeId"=r."licenseeId"
        JOIN public."Licensee" l ON l.id=b."licenseeId" AND l."isActive" AND l."suspendedAt" IS NULL
        JOIN public."Organization" o ON o.id=l."orgId" AND o."isActive"
        JOIN public."Printer" p ON p.id=j."printerId"
        WHERE (nullif(p_options->>'status','') IS NULL OR r.status::text=p_options->>'status')
          AND (
            actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            OR (actor.role='LICENSEE_ADMIN' AND r."licenseeId"=actor."licenseeId" AND l."orgId"=actor."organizationId")
            OR (actor.role='MANUFACTURER_ADMIN' AND r."requestedByUserId"=actor."userId"
              AND b."manufacturerId"=actor."userId" AND EXISTS (
                SELECT 1 FROM public."ManufacturerLicenseeLink" ml
                WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
              ))
          )
        ORDER BY r."createdAt" DESC,r.id DESC
        LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,50),1),200)
      ) x
    ),'[]'::jsonb);
  END IF;

  IF p_operation='ATTENTION_QUEUE' THEN
    RETURN (
      WITH scoped AS (
        SELECT j.id,j."jobNumber",j.status,j."pipelineState",j."updatedAt"
        FROM public."PrintJob" j
        JOIN public."Batch" b ON b.id=j."batchId"
        WHERE (
          j.status IN ('PENDING'::public."PrintJobStatus",'SENT'::public."PrintJobStatus")
          OR j."pipelineState" IN (
            'QUEUED'::public."PrintPipelineState",'PREFLIGHT_OK'::public."PrintPipelineState",
            'SENT_TO_PRINTER'::public."PrintPipelineState",'PRINTER_ACKNOWLEDGED'::public."PrintPipelineState",
            'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState"
          )
        )
        AND (
          (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            AND (nullif(p_options->>'licenseeId','') IS NULL OR b."licenseeId"=p_options->>'licenseeId'))
          OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
          OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
            SELECT 1 FROM public."ManufacturerLicenseeLink" ml
            WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
          ))
        )
      )
      SELECT jsonb_build_object(
        'count',(SELECT count(*) FROM scoped),
        'latest',(SELECT to_jsonb(x) FROM scoped x ORDER BY x."updatedAt" DESC,x.id DESC LIMIT 1)
      )
    );
  END IF;

  page_limit:=LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,100),1),500);
  RETURN coalesce((
    SELECT jsonb_agg(to_jsonb(x) ORDER BY x."createdAt" DESC,x.id DESC)
    FROM (
      SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",
        j.status,j."printMode",j."pipelineState",j.quantity,j."itemCount",
        j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
        j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
        j."createdAt",j."updatedAt"
      FROM public."PrintJob" j
      JOIN public."Batch" b ON b.id=j."batchId"
      WHERE (nullif(p_options->>'batchId','') IS NULL OR j."batchId"=p_options->>'batchId')
        AND (
        actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
        OR (actor.role='LICENSEE_ADMIN' AND b."licenseeId"=actor."licenseeId")
        OR (actor.role='MANUFACTURER_ADMIN' AND j."manufacturerId"=actor."userId" AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=b."licenseeId"
        ))
      )
      ORDER BY j."createdAt" DESC,j.id DESC LIMIT page_limit
    ) x
  ),'[]'::jsonb);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_create_job(p_capability text, p_purpose text, p_request_id text, p_batch_id text, p_printer_id text, p_quantity integer, p_range_start text, p_range_end text, p_print_mode text, p_payload_type text, p_print_lock_token_hash text, p_items jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  printer_row record;
  job_id text:=gen_random_uuid()::text;
  session_id text:=gen_random_uuid()::text;
  now_at timestamp without time zone:=transaction_timestamp();
  validation_at timestamp without time zone;
  execution_state jsonb;
  item record;
  affected integer;
BEGIN
  IF p_purpose<>'printing-create-job'
     OR p_quantity NOT BETWEEN 1 AND 200000
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR p_print_mode NOT IN ('LOCAL_AGENT','NETWORK_DIRECT','NETWORK_IPP')
     OR p_payload_type NOT IN ('PDF','ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT','IPL','CPCL','ESC_POS','JSON','OTHER')
     OR jsonb_typeof(p_items)<>'array' OR jsonb_array_length(p_items)<>p_quantity
     OR (p_print_lock_token_hash IS NOT NULL AND p_print_lock_token_hash !~ '^[0-9a-f]{64}$')
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR actor."batchManufacturerId" IS DISTINCT FROM actor."userId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||p_batch_id,0));
  SELECT b.id,b."licenseeId",b."lifecycleState",b."releasedAt",b."suspendedAt"
    INTO STRICT batch_row FROM public."Batch" b WHERE b.id=p_batch_id FOR UPDATE;
  IF batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
     OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF EXISTS (
    SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
     WHERE j."batchId"=p_batch_id AND j."manufacturerId"=actor."userId"
       AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
  ) THEN RAISE EXCEPTION 'ACTIVE_PRINT_JOB_EXISTS'; END IF;

  SELECT p.id,p."connectionType",p."commandLanguage",p."printerRegistrationId",p."nativePrinterId",
    p."assignedUserId",p."orgId",p."licenseeId"
    INTO printer_row FROM public."Printer" p
   WHERE p.id=p_printer_id AND p."isActive"
     AND p."licenseeId"=batch_row."licenseeId"
     AND (
       p."assignedUserId"=actor."userId"
       OR EXISTS (
         SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=p."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus" AND pr."revokedAt" IS NULL
       )
     );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF printer_row."connectionType"='LOCAL_AGENT' AND EXISTS (
    SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id
      AND concat_ws(' ',p."nativePrinterId",p.name,p.model) ~* 'fax|pdf|onenote|xps|document writer'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF printer_row."connectionType"::text<>p_print_mode AND NOT (
    printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" AND p_print_mode='LOCAL_AGENT'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF (
    printer_row."connectionType"='NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>'PDF'
  ) OR (
    printer_row."connectionType"<>'NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>CASE
      WHEN printer_row."commandLanguage"::text IN (
        'ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT',
        'IPL','CPCL'
      ) THEN printer_row."commandLanguage"::text
      ELSE 'ZPL' END
  ) THEN RAISE EXCEPTION 'PRINTER_PAYLOAD_MISMATCH'; END IF;
  IF printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" THEN
    IF printer_row."printerRegistrationId" IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=printer_row."printerRegistrationId"
        AND pa."signatureValid" AND pa."trustValid"
        AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
        AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
          IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" prior
          WHERE prior."registrationId"=pa."printerRegistrationId"
        )) OR EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" s
          WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
            AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
            AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
            AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
            AND s.metadata->>'printerId'=printer_row.id
            AND s.metadata->>'manufacturerId'=printer_row."assignedUserId"
            AND s.metadata->>'orgId' IS NOT DISTINCT FROM printer_row."orgId"
            AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM printer_row."licenseeId"
        ))
    ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  -- Lock registration before the printer FK, including non-key trust updates.
  IF printer_row."printerRegistrationId" IS NOT NULL THEN
    PERFORM 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND pr."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  IF p_print_mode='LOCAL_AGENT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||p_printer_id,0));
    IF printer_row."assignedUserId"=actor."userId" THEN
      -- Use the existing exact-printer actor scope for a shared row lock, after registration.
      PERFORM set_config('app.printing_printer_id',p_printer_id,true),
              set_config('app.printing_operation','printing-test-label-queue',true);
      PERFORM 1 FROM public."Printer" p WHERE p.id=p_printer_id AND p."isActive"
        AND p."assignedUserId"=actor."userId" AND p."printerRegistrationId"=printer_row."printerRegistrationId"
        AND p."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND p."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND (NOT (coalesce(p.metadata->>'operatorVerificationRequired','')='true' OR coalesce(p.metadata ? 'lastOperatorVerifiedDiagnostic',false))
          OR coalesce((p.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=p.id
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(p.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND p.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled"),false))
        FOR SHARE OF p;
      IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_TEST_LABEL_REQUIRED'; END IF;
      PERFORM set_config('app.printing_operation','printing-create-job',true);
    END IF;
    PERFORM set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true);
    PERFORM set_config('app.printing_printer_id',p_printer_id,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||printer_row."printerRegistrationId";
    IF (execution_state IS NOT NULL AND (
          execution_state->>'state' IS DISTINCT FROM 'RELEASED' OR execution_state->>'activatedAt' IS NULL
          OR execution_state->>'printerId' IS DISTINCT FROM p_printer_id))
       OR app_rls.printing_prior_job_recovery_required(p_printer_id,NULL,execution_state)
    THEN RAISE EXCEPTION 'RECOVERY_REQUIRED_BEFORE_NEW_PRINT'; END IF;
  END IF;

  PERFORM set_config('app.printing_job_id',job_id,true),
          set_config('app.printing_session_row_id',session_id,true),
          set_config('app.printing_printer_id',p_printer_id,true);
  INSERT INTO public."PrintJob"(
    id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
    "payloadType",quantity,"itemCount","rangeStart","rangeEnd","printLockTokenHash","createdAt","updatedAt"
  ) VALUES (
    job_id,'PJ-'||to_char(now_at,'YYYYMMDD')||'-'||upper(substr(replace(job_id,'-',''),1,8)),
    p_batch_id,actor."userId",p_printer_id,'PENDING',p_print_mode::public."PrintDispatchMode",
    CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END::public."PrintPipelineState",
    p_payload_type::public."PrintPayloadType",p_quantity,p_quantity,p_range_start,p_range_end,
    p_print_lock_token_hash,now_at,now_at
  );
  INSERT INTO public."PrintSession"(
    id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",
    status,"totalItems","createdAt","updatedAt"
  ) VALUES (
    session_id,job_id,p_batch_id,actor."userId",printer_row."printerRegistrationId",p_printer_id,
    'ACTIVE',p_quantity,now_at,now_at
  );

  -- Sample after locking so a wait neither rejects valid issuance nor extends expiry.
  validation_at:=clock_timestamp() AT TIME ZONE 'UTC';
  FOR item IN SELECT value,row_number() OVER () AS seq FROM jsonb_array_elements(p_items)
  LOOP
    IF item.value->>'qrCodeId' !~* '^[0-9a-f-]{36}$'
       OR item.value->>'tokenNonce' !~ '^(?:[0-9a-f]{64}|[A-Za-z0-9_-]{22})$'
       OR item.value->>'tokenHash' !~ '^[0-9a-f]{64}$'
       OR item.value->>'tokenIssuedAt' IS NULL
       OR NOT isfinite((item.value->>'tokenIssuedAt')::timestamp without time zone)
       OR (item.value->>'tokenIssuedAt')::timestamp without time zone>validation_at
       OR item.value->>'tokenExpiresAt' IS NULL
       OR NOT isfinite((item.value->>'tokenExpiresAt')::timestamp without time zone)
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=(item.value->>'tokenIssuedAt')::timestamp without time zone
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=validation_at
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."QRCode" q SET
      status='ACTIVATED', "tokenNonce"=item.value->>'tokenNonce',
      "tokenIssuedAt"=(item.value->>'tokenIssuedAt')::timestamp without time zone,
      "tokenExpiresAt"=(item.value->>'tokenExpiresAt')::timestamp without time zone,
      "tokenHash"=item.value->>'tokenHash',"printJobId"=job_id,
      "issuanceMode"='GOVERNED_PRINT',"updatedAt"=now_at
     WHERE q.id=item.value->>'qrCodeId' AND q."batchId"=p_batch_id
       AND q."licenseeId"=batch_row."licenseeId"
       AND q.status='ALLOCATED' AND q."printJobId" IS NULL
       AND (p_range_start IS NULL OR q."displayCode">=p_range_start)
       AND (p_range_end IS NULL OR q."displayCode"<=p_range_end);
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'BATCH_BUSY'; END IF;
    INSERT INTO public."PrintItem"(
      id,"printSessionId","qrCodeId",code,state,"pipelineState","issueSequence","createdAt","updatedAt"
    ) SELECT gen_random_uuid()::text,session_id,q.id,q.code,'RESERVED','QUEUED',item.seq,now_at,now_at
      FROM public."QRCode" q WHERE q.id=item.value->>'qrCodeId';
  END LOOP;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_JOB_CREATED','PrintJob',job_id,
    jsonb_build_object('batchId',p_batch_id,'printerId',p_printer_id,'quantity',p_quantity,'printSessionId',session_id)
  );
  RETURN jsonb_build_object(
    'job',jsonb_build_object('id',job_id,'batchId',p_batch_id,'manufacturerId',actor."userId",
      'printerId',p_printer_id,'status','PENDING','printMode',p_print_mode,'pipelineState',
      CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END,'quantity',p_quantity,'createdAt',now_at),
    'session',jsonb_build_object('id',session_id,'printJobId',job_id,'batchId',p_batch_id,
      'manufacturerId',actor."userId",'printerId',p_printer_id,'status','ACTIVE','totalItems',p_quantity),
    'preparedCount',p_quantity
  );
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(p_registration_id text, p_agent_id text, p_device_fingerprint text, p_nonce text, p_issued_at timestamp without time zone, p_request_id text, p_operation text, p_job_id text, p_item_id text, p_printer_id text, p_payload_hash text, p_device_job_ref text, p_details jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE registration record; printer_row record; job_row record; session_row record; item_row record;
  now_at timestamp without time zone:=transaction_timestamp(); remaining integer; audit_actor text; activated_count integer;
  evidence_claim boolean; claim_attempt_id text; receipt_challenge record;
  recovering_receipt boolean:=p_operation='RECOVER_RECEIPT';
  completion_correlation text;
  execution_key text; execution_state jsonb; current_generation text; windows_jobs jsonb; activation_job_id text;
BEGIN
  IF p_operation NOT IN ('CLAIM','ACK','CONFIRM','FAIL','INTENT','ABORT','BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_registration_id !~* '^[0-9a-f-]{36}$'
     OR (p_operation<>'CLAIM' AND p_job_id !~* '^[0-9a-f-]{36}$')
     OR (p_item_id IS NOT NULL AND p_item_id !~* '^[0-9a-f-]{36}$')
     OR p_nonce !~ '^[A-Za-z0-9_-]{16,160}$'
     OR abs(extract(epoch FROM (now_at-p_issued_at)))>120
     OR jsonb_typeof(coalesce(p_details,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF session_user<>'mscqr_rls_cert_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_operation','printing-connector-'||
            CASE WHEN p_operation LIKE 'QUIESCENCE_%' OR p_operation='BIND_RECOVERY_PAYLOAD' THEN 'claim'
                 WHEN p_operation IN ('RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN 'confirm'
                 ELSE lower(p_operation) END,true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_registration_id,true),
          set_config('app.printing_job_id',coalesce(p_job_id,''),true),
          set_config('app.printing_item_id',coalesce(p_item_id,''),true);
  SELECT pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration FROM public."PrinterRegistration" pr
   WHERE pr.id=p_registration_id AND pr."agentId"=p_agent_id
     AND pr."deviceFingerprint"=p_device_fingerprint
     AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  IF p_operation NOT IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,p_registration_id,coalesce(p_payload_hash,repeat('0',64)),p_nonce,
    p_issued_at,p_issued_at+interval '2 minutes',true,true,
    jsonb_build_object('operation',p_operation,'requestId',p_request_id),now_at
  );
  END IF;
  SELECT p.id,p.name,p."connectionType",p."commandLanguage",p."nativePrinterId",
    p."ipAddress",p.port,p."calibrationProfile",p."capabilitySummary",p.metadata,
    p."orgId",p."licenseeId",p."assignedUserId",
    jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") AS current_configuration
    INTO STRICT printer_row FROM public."Printer" p
   WHERE (p.id=p_printer_id OR p."nativePrinterId"=p_printer_id)
     AND p."printerRegistrationId"=p_registration_id AND p."isActive"
   ORDER BY (p.id=p_printer_id) DESC,p."isDefault" DESC,p."updatedAt" DESC LIMIT 1 FOR UPDATE OF p;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_printer_id',printer_row.id,true);
  IF p_operation IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')
  THEN
    PERFORM set_config('app.printing_user_id',registration."userId",true),
      set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true),
      set_config('app.printing_organization_id',coalesce(registration."orgId",''),true);
    IF p_details->>'sessionId' IS NULL OR printer_row.id<>p_printer_id OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR NOT EXISTS (SELECT 1 FROM public."User" u WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL)
       OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
         JOIN public."Organization" o ON o.id=l."orgId"
         WHERE ml."manufacturerId"=registration."userId" AND ml."licenseeId"=registration."licenseeId"
           AND l."orgId"=registration."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_details->>'deliveryMode'='PERSISTENT_SESSION' OR p_details ? 'sessionId' THEN
    IF nullif(p_details->>'sessionId','') IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_agent_session_id',p_details->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_details->>'sessionId'
        AND agent_session."registrationId"=p_registration_id
        AND agent_session."agentId"=p_agent_id
        AND agent_session."deviceFingerprint"=p_device_fingerprint
        AND agent_session."publicKeyFingerprint"=encode(sha256(convert_to(
          (SELECT r."publicKeyPem" FROM public."PrinterRegistration" r WHERE r.id=p_registration_id),
          'UTF8')),'hex')
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_operation IN ('CLAIM','INTENT') AND (coalesce(printer_row.metadata->>'operatorVerificationRequired','')='true' OR coalesce(printer_row.metadata ? 'lastOperatorVerifiedDiagnostic',false))
    AND NOT coalesce((printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=printer_row.id
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND printer_row.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=printer_row.current_configuration,false)
  THEN
    IF p_operation='CLAIM' THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    RAISE EXCEPTION 'PRINTER_TEST_LABEL_REQUIRED';
  END IF;
  IF p_operation IN ('CLAIM','INTENT') OR p_operation LIKE 'QUIESCENCE_%' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;
  IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
    IF p_operation='CLAIM' THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0))
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    ELSE
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    END IF;
    execution_key:='connector-execution:'||p_registration_id;
    PERFORM set_config('app.printing_execution_key',execution_key,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc WHERE sc.key=execution_key FOR UPDATE;
    current_generation:=coalesce(execution_state->>'generation','0');
  END IF;
  IF p_operation LIKE 'QUIESCENCE_%' THEN
    IF execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    IF EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id AND p."isActive" AND p.id<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_DISCOVER' THEN
      RETURN jsonb_build_object('printJobId',(
        SELECT j.id FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
          AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
          AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false)
        ORDER BY j."updatedAt" DESC,j.id LIMIT 1));
    END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' AND execution_state->>'state'='RELEASED'
       AND execution_state->>'jobId'=p_job_id
    THEN RETURN jsonb_build_object('release',execution_state->'release'); END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j.id=p_job_id AND j."printerId"=printer_row.id
        AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
        AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION')
       OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
         AND (j.status IN ('PENDING','SENT','PAUSED') OR
           (j.id<>p_job_id AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
            AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=p_job_id AND ps."printerId"=printer_row.id
       AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED';
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);
    IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
      AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
      AND pi."dispatchedAt" IS NOT NULL AND pi."deviceJobRef" IS NULL
      AND pi."dispatchMetadata"->>'completionCorrelation' IS NULL)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT coalesce(jsonb_agg(work.job ORDER BY work.job->>'jobRef'),'[]'::jsonb) INTO windows_jobs
    FROM (
      SELECT DISTINCT jsonb_build_object('jobRef',pi."deviceJobRef")
        || coalesce(pi."dispatchMetadata"->'spoolIdentity','{}'::jsonb) AS job
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
        AND pi."deviceJobRef" IS NOT NULL AND pi."deviceJobRef" NOT LIKE 'zebra-hv:%'
    ) work;
    IF jsonb_array_length(windows_jobs)>128 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_CHALLENGE' THEN
      IF coalesce((execution_state->'clearedJobs') ? p_job_id,false)
         OR jsonb_array_length(coalesce(execution_state->'clearedJobs','[]'::jsonb))>=128
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'state' IS DISTINCT FROM 'FENCED'
         OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
         OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
         OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
         OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
      THEN
        execution_state:=jsonb_build_object('state','FENCED','generation',current_generation,
          'registrationId',p_registration_id,'printerId',printer_row.id,'jobId',p_job_id,'sessionId',p_details->>'sessionId',
          'challengeId',p_request_id,'nonce',p_nonce,'issuedAt',to_char(now_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'expiresAt',to_char(now_at+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'windowsJobs',windows_jobs,'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb));
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt") VALUES(execution_key,execution_state,now_at,now_at);
        END IF;
      END IF;
      RETURN execution_state;
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'FENCED' OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
       OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR execution_state->>'challengeId' IS DISTINCT FROM p_details->>'challengeId'
       OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
       OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF p_operation='QUIESCENCE_CONTEXT' THEN RETURN execution_state; END IF;
    IF p_details->>'generation' IS DISTINCT FROM current_generation OR p_details->>'nonce' IS DISTINCT FROM execution_state->>'nonce'
       OR p_details->'windowsJobs' IS DISTINCT FROM windows_jobs OR coalesce(p_details->>'evidenceDigest','') !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    execution_state:=execution_state||jsonb_build_object('state','RELEASED','generation',(current_generation::bigint+1)::text,
      'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb)||jsonb_build_array(p_job_id),
      'releaseChallengeId',p_details->>'challengeId','release',jsonb_build_array('mscqr.print.generation-release.v1',
        p_registration_id,p_agent_id,p_device_fingerprint,printer_row.id,current_generation,p_details->>'challengeId',
        p_details->>'evidenceDigest',(current_generation::bigint+1)::text));
    UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
    PERFORM set_config('app.printing_batch_id',(SELECT j."batchId" FROM public."PrintJob" j WHERE j.id=p_job_id),true);
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
      SELECT gen_random_uuid()::text,j."batchId",j.id,'CONNECTOR_EXECUTION_QUIESCENT',registration."userId",
        jsonb_build_object('challengeId',p_details->>'challengeId','evidenceDigest',p_details->>'evidenceDigest'),now_at
      FROM public."PrintJob" j WHERE j.id=p_job_id;
    RETURN jsonb_build_object('release',execution_state->'release');
  END IF;
  IF p_operation='RECEIPT_CHALLENGE' THEN
    -- Keep one outstanding challenge per authenticated session.
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=p_registration_id AND pa.metadata->>'operation'='RECEIPT_CHALLENGE'
      AND pa.metadata->>'sessionId'=p_details->>'sessionId' AND pa."expiresAt">clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" consumed
        WHERE consumed."printerRegistrationId"=p_registration_id AND consumed."heartbeatNonce"='receipt:'||pa.id)
    ORDER BY pa."createdAt" DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('challengeId',receipt_challenge.id,'nonce',receipt_challenge."heartbeatNonce",
      'expiresAt',to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')); END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (p_request_id,p_registration_id,repeat('0',64),p_nonce,now_at,date_trunc('milliseconds',now_at)+interval '60 seconds',
      false,false,jsonb_build_object('operation','RECEIPT_CHALLENGE','sessionId',p_details->>'sessionId',
         'printerId',printer_row.id),now_at);
    RETURN jsonb_build_object('challengeId',p_request_id,'nonce',p_nonce,'expiresAt',
      to_char(now_at+interval '60 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
  IF p_operation='CLAIM' AND p_details ? 'sessionId' AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  evidence_claim:=p_operation='CLAIM' AND p_details->>'dispatchEvidenceVersion'='1';
  IF evidence_claim AND p_details ? 'sessionId' AND NOT EXISTS (
    SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
      AND s."registrationId"=p_registration_id AND s.metadata->>'dispatchEvidenceVersion'='1'
  ) THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
        OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
        OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    IF execution_state IS NOT NULL AND execution_state->>'activatedAt' IS NULL THEN
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('activatedAt',clock_timestamp()),"updatedAt"=now_at WHERE key=execution_key;
      activation_job_id:=execution_state->>'jobId';
    END IF;
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO job_row FROM public."PrintJob" j
     WHERE j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
       AND (printer_row.metadata->>'diagnosticRecoveryProductionCutoff' IS NULL
         OR j."createdAt">(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp)
     ORDER BY j."createdAt",j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false,'executionActivatedJobId',activation_job_id); END IF;
    IF app_rls.printing_prior_job_recovery_required(printer_row.id,job_row.id,execution_state)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO STRICT job_row FROM public."PrintJob" j
     WHERE j.id=p_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' FOR UPDATE;
  END IF;
  IF p_operation='INTENT' AND EXISTS (
    SELECT 1 FROM public."PrintJob" j WHERE j.id=job_row.id
      AND j."createdAt"<=(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp
  ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  PERFORM set_config('app.printing_job_id',job_row.id,true),
          set_config('app.printing_batch_id',job_row."batchId",true),
          set_config('app.printing_user_id',registration."userId",true);
  PERFORM set_config('app.printing_licensee_id',(
    SELECT b."licenseeId" FROM public."Batch" b WHERE b.id=job_row."batchId"
  ),true);
  SELECT ps.id,ps."issuedItems",ps.status INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=job_row.id AND ps."printerRegistrationId"=p_registration_id
       AND (ps.status='ACTIVE'
         OR (p_operation='CLAIM' AND ps.status='RESUME_PENDING' AND job_row."pipelineState"='RESUME_PENDING')
         OR (ps.status='PAUSED' AND job_row.status='PAUSED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='STOPPED' AND job_row.status='STOPPED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='COMPLETED' AND job_row.status='CONFIRMED' AND p_operation IN ('ACK','CONFIRM','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='FAILED' AND job_row.status='FAILED' AND p_operation='FAIL')) FOR UPDATE;
  audit_actor:=registration."userId";
  PERFORM set_config('app.printing_session_row_id',session_row.id,true),
          set_config('app.printing_printer_id',printer_row.id,true);

  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  SELECT pi.id,pi."qrCodeId",pi.code,pi.state,pi."issueSequence",pi."dispatchMetadata"
      INTO item_row FROM public."PrintItem" pi
     WHERE pi."printSessionId"=session_row.id AND pi.state='RESERVED'
     ORDER BY pi."issueSequence" NULLS LAST,pi.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false); END IF;
    PERFORM set_config('app.printing_item_id',item_row.id,true);
    claim_attempt_id:=CASE WHEN evidence_claim THEN gen_random_uuid()::text ELSE NULL END;
    IF evidence_claim AND p_details->>'receiptRecoveryVersion'='1' THEN
      completion_correlation:=encode(sha256(convert_to('mscqr.print.hv-token.v1:'||claim_attempt_id,'UTF8')),'hex');
    END IF;
    UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',
      "issuedAt"=now_at,"dispatchedAt"=CASE WHEN evidence_claim THEN NULL ELSE now_at END,
      "dispatchMetadata"=CASE WHEN evidence_claim THEN jsonb_build_object(
        'dispatchEvidenceVersion',1,'attemptId',claim_attempt_id,'registrationId',p_registration_id,
        'sessionId',p_details->>'sessionId','journalState','NOT_RESERVED',
        'claimExpiresAt',now_at+interval '2 minutes','completionCorrelation',completion_correlation,
        'executionGeneration',current_generation) ELSE "dispatchMetadata" END,
      "issueSequence"=coalesce(item_row."issueSequence",session_row."issuedItems"+1),
      "attemptCount"="attemptCount"+1,"updatedAt"=now_at
      WHERE id=item_row.id;
    item_row."issueSequence":=coalesce(item_row."issueSequence",session_row."issuedItems"+1);
    UPDATE public."PrintSession" SET status='ACTIVE',"issuedItems"="issuedItems"+CASE WHEN item_row."issueSequence">session_row."issuedItems" THEN 1 ELSE 0 END,"updatedAt"=now_at WHERE id=session_row.id;
    UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER',
      "sentAt"=coalesce("sentAt",now_at),"updatedAt"=now_at WHERE id=job_row.id;
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"updatedAt"=now_at
      WHERE id=job_row."batchId" AND "lifecycleState"='CODES_GENERATED';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
    VALUES(gen_random_uuid()::text,item_row.id,'ISSUED','RESERVED','ISSUED',
      jsonb_build_object('dispatchMode','LOCAL_AGENT','registrationId',p_registration_id),audit_actor,now_at);
    RETURN (
      SELECT jsonb_build_object(
        'available',true,'printJobId',job_row.id,'printSessionId',session_row.id,
        'executionActivatedJobId',activation_job_id,
        'printItemId',item_row.id,'qrCodeId',item_row."qrCodeId",'code',item_row.code,
        'issueSequence',item_row."issueSequence",'issuedAt',now_at,
        'registrationId',p_registration_id,'attemptId',claim_attempt_id,'completionCorrelation',completion_correlation,
        'executionGeneration',CASE WHEN execution_state IS NOT NULL THEN current_generation ELSE NULL END,
        'jobNumber',job_row."jobNumber",'manufacturerId',job_row."manufacturerId",
        'reprintOfJobId',job_row."reprintOfJobId",
        'qrCode',jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'tokenNonce',q."tokenNonce",'tokenIssuedAt',q."tokenIssuedAt",
          'tokenExpiresAt',q."tokenExpiresAt",'tokenHash',q."tokenHash",'replayEpoch',q."replayEpoch",
          'status',q.status
        ),
        'batch',jsonb_build_object(
          'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'metadata',b.metadata,
          'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'location',l.location,'metadata',l.metadata)
        ),
        'manufacturer',jsonb_build_object('id',u.id,'name',u.name,'location',u.location,'metadata',u.metadata),
        'printer',jsonb_build_object(
          'id',printer_row.id,'name',printer_row.name,'connectionType',printer_row."connectionType",
          'commandLanguage',printer_row."commandLanguage",'nativePrinterId',printer_row."nativePrinterId",
          'ipAddress',printer_row."ipAddress",'port',printer_row.port,
          'calibrationProfile',printer_row."calibrationProfile",
          'capabilitySummary',printer_row."capabilitySummary",'metadata',printer_row.metadata
        )
      )
      FROM public."QRCode" q
      JOIN public."Batch" b ON b.id=job_row."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."User" u ON u.id=job_row."manufacturerId"
      WHERE q.id=item_row."qrCodeId"
    );
  END IF;

  SELECT pi.id,pi."qrCodeId",pi.state,pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata",pi."confirmationEvidence"
    INTO STRICT item_row FROM public."PrintItem" pi
   WHERE pi.id=p_item_id AND pi."printSessionId"=session_row.id FOR UPDATE;
  IF p_operation='BIND_RECOVERY_PAYLOAD' THEN
    IF job_row.status<>'SENT' OR session_row.status<>'ACTIVE' OR item_row.state<>'ISSUED'
       OR item_row."dispatchedAt" IS NOT NULL OR item_row."dispatchMetadata"->>'completionCorrelation' IS NULL
       OR item_row."dispatchMetadata"->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR coalesce(p_payload_hash,'') !~ '^[a-f0-9]{64}$'
       OR (item_row."dispatchMetadata" ? 'approvedRecoveryPayloadHash'
           AND item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash' IS DISTINCT FROM p_payload_hash)
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||jsonb_build_object('approvedRecoveryPayloadHash',p_payload_hash),
      "updatedAt"=now_at WHERE id=item_row.id;
    RETURN jsonb_build_object('bound',true);
  END IF;
  IF p_operation IN ('RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN
    completion_correlation:=item_row."dispatchMetadata"->>'completionCorrelation';
    IF completion_correlation IS NULL OR item_row."dispatchedAt" IS NULL
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
       OR p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
       OR p_details->>'originalSessionId' IS DISTINCT FROM session_row.id
       OR p_details->>'qrIdentity' IS DISTINCT FROM item_row."qrCodeId"
       OR p_device_job_ref IS DISTINCT FROM 'zebra-hv:'||completion_correlation
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    IF p_operation='RECEIPT_CONTEXT' THEN
      RETURN jsonb_build_object('expectedTokenHash',encode(sha256(convert_to(
        'MSCQR['||completion_correlation||':AUTHENTICITY CHECK]','UTF8')),'hex'));
    END IF;
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO STRICT receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa.id=p_details->>'challengeId' AND pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'operation'='RECEIPT_CHALLENGE' AND pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'printerId'=printer_row.id AND pa."expiresAt">clock_timestamp();
    IF p_details->>'challengeNonce' IS DISTINCT FROM receipt_challenge."heartbeatNonce"
       OR p_details->>'challengeExpiresAt' IS DISTINCT FROM to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR p_details->>'receiptDigest' IS NULL OR p_details->>'receiptDigest' !~ '^[a-f0-9]{64}$'
       OR p_details->>'observedAt' IS NULL
       OR (p_details->>'observedAt')::timestamptz AT TIME ZONE 'UTC' < item_row."dispatchedAt"
       OR (p_details->>'observedAt')::timestamptz > clock_timestamp()
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (gen_random_uuid()::text,p_registration_id,p_details->>'receiptDigest','receipt:'||receipt_challenge.id,
      now_at,receipt_challenge."expiresAt",false,false,jsonb_build_object('operation','RECEIPT_CONSUMED'),now_at)
    ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      IF item_row."confirmationEvidence"->>'receiptDigest'=p_details->>'receiptDigest' THEN
        RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',true);
      END IF;
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'CONNECTOR_RECEIPT_CONFLICT',audit_actor,jsonb_build_object('attemptId',p_details->>'attemptId'),now_at);
      RETURN jsonb_build_object('conflict',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') OR NOT EXISTS (
      SELECT 1 FROM public."QRCode" q WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED')
    ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    p_operation:='CONFIRM';
  END IF;
  IF p_operation IN ('ACK','CONFIRM','FAIL')
     AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
     AND p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
  THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('INTENT','ABORT') THEN
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'<>'1'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR item_row."dispatchMetadata"->>'registrationId' IS DISTINCT FROM p_registration_id
       OR p_details->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
       OR p_details->>'journalState' IS NULL
       OR p_details->>'journalState' NOT IN ('NOT_RESERVED','ATTEMPT_RESERVED')
       OR p_payload_hash !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='INTENT' THEN
      IF item_row."dispatchMetadata"->>'completionCorrelation' IS NOT NULL
         AND p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
      THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
      IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
         OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
         OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
         OR item_row."dispatchMetadata"->>'executionGeneration' IS DISTINCT FROM current_generation)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_details->>'journalState'<>'ATTEMPT_RESERVED' THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      -- A lost response is uncertain: never authorize the same physical attempt twice.
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED' OR item_row."dispatchedAt" IS NOT NULL OR item_row."agentAckedAt" IS NOT NULL
         OR now_at>(item_row."dispatchMetadata"->>'claimExpiresAt')::timestamp
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_EXPIRED' USING ERRCODE='42501'; END IF;
      UPDATE public."PrintItem" SET "dispatchedAt"=now_at,
        "dispatchMetadata"="dispatchMetadata" || jsonb_build_object('intentAt',now_at,
          'journalState','ATTEMPT_RESERVED','payloadHash',p_payload_hash),"updatedAt"=now_at WHERE id=item_row.id;
    ELSE
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED'
         OR item_row."agentAckedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      IF item_row."dispatchedAt" IS NULL THEN
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',p_details->>'attemptId',
            'journalState',p_details->>'journalState','reason',left(coalesce(p_details->>'reason','connector_aborted'),500)),
          "updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',p_details,audit_actor,now_at);
      ELSE
        IF item_row."dispatchMetadata"->>'intentAt' IS NULL OR p_details->>'journalState'<>'ATTEMPT_RESERVED'
           OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
        THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
        -- A committed intent may precede Windows submission, but abort alone cannot prove that it did.
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"='physical_outcome_unconfirmed',
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'INCIDENT_RAISED','ISSUED','ISSUED',p_details,audit_actor,now_at);
      END IF;
    END IF;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
      'CONNECTOR_'||p_operation,audit_actor,p_details,now_at);
    RETURN jsonb_build_object('printJobId',job_row.id,'printItemId',item_row.id,
      'operation',p_operation,'idempotent',false,'authorized',p_operation='INTENT');
  END IF;
  IF p_operation='ACK' THEN
    IF item_row.state IN ('AGENT_ACKED','FROZEN') AND nullif(p_device_job_ref,'') IS NOT NULL THEN
      -- The transport ACK comes before Windows submission. Retain the first
      -- spool identity only, once the same attempt reports its real spool ID.
      UPDATE public."PrintItem" SET "deviceJobRef"=p_device_job_ref,
        "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)
          || CASE WHEN p_details ? 'spoolIdentity' THEN jsonb_build_object('spoolIdentity',p_details->'spoolIdentity') ELSE '{}'::jsonb END,
        "updatedAt"=now_at
      WHERE id=item_row.id AND "deviceJobRef" IS NULL
        AND "dispatchMetadata"->>'attemptId'=p_details->>'attemptId'
        AND "dispatchMetadata"->>'sessionId'=p_details->>'sessionId'
        AND "dispatchMetadata"->>'payloadHash'=p_payload_hash;
      IF FOUND THEN RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',false); END IF;
    END IF;
    IF item_row.state IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',true);
    END IF;
    IF item_row.state<>'ISSUED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' AND item_row."dispatchMetadata"->>'intentAt' IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_INTENT_REQUIRED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
      "agentAckedAt"=now_at,"confirmationDeadlineAt"=now_at+interval '10 minutes',
      "deviceJobRef"=nullif(p_device_job_ref,''),
      "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)||p_details,"updatedAt"=now_at WHERE id=item_row.id;
  ELSIF p_operation='CONFIRM' THEN
    IF session_row.status='COMPLETED' AND item_row.state NOT IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'confirmed',true,'idempotent',true);
    END IF;
    IF NOT recovering_receipt AND item_row.state<>'AGENT_ACKED' AND NOT (
      item_row.state='FROZEN' AND item_row."agentAckedAt" IS NOT NULL
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
    ) THEN RAISE EXCEPTION 'PRINT_ACK_REQUIRED'; END IF;
    UPDATE public."PrintItem" SET state='PRINT_CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
      "printConfirmedAt"=now_at,"confirmationEvidence"=p_details,
      "deviceJobRef"=coalesce(nullif(p_device_job_ref,''),"deviceJobRef"),"failureReason"=NULL,"updatedAt"=now_at
      WHERE id=item_row.id;
    UPDATE public."QRCode" q SET "customerVerifiableAt"=now_at,"updatedAt"=now_at
      WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status='ACTIVATED'
        AND q."customerVerifiableAt" IS NULL AND q."issuanceMode"='GOVERNED_PRINT'
        AND q."tokenHash" IS NOT NULL AND q."tokenNonce" IS NOT NULL
        AND q."tokenExpiresAt">now_at AND EXISTS (SELECT 1 FROM public."Batch" b
        WHERE b.id=job_row."batchId" AND b."manufacturerId"=job_row."manufacturerId"
          AND b."licenseeId"=q."licenseeId"
          AND b."lifecycleState" NOT IN ('VOIDED','FAILED'));
    GET DIAGNOSTICS activated_count=ROW_COUNT;
    UPDATE public."QRCode" q SET status='PRINTED',"printedAt"=now_at,"printedByUserId"=audit_actor,
      "updatedAt"=now_at WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED','PRINTED');
    IF activated_count=1 THEN
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'AUTOMATIC_ACTIVATION',NULL,jsonb_build_object('printItemId',item_row.id,
          'printSessionId',session_row.id,'confirmedAt',now_at,'source','SIGNED_CONNECTOR_CONFIRM',
          'attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
    END IF;
    UPDATE public."PrintSession" SET "confirmedItems"="confirmedItems"+1,"updatedAt"=now_at
      WHERE id=session_row.id;
    SELECT count(*) INTO remaining FROM public."PrintItem" pi
      WHERE pi."printSessionId"=session_row.id AND pi.state NOT IN ('PRINT_CONFIRMED','CLOSED');
    IF remaining=0 THEN
      UPDATE public."PrintSession" SET status='COMPLETED',"failedReason"=NULL,
        "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status='CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
        "failureReason"=NULL,"confirmedAt"=now_at,"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED',"printedAt"=now_at,"updatedAt"=now_at
        WHERE id=job_row."batchId" AND "lifecycleState"='PRINT_ACKNOWLEDGED';
    ELSIF session_row.status='PAUSED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id AND pi.state='FAILED') THEN
        UPDATE public."PrintSession" SET status='FAILED',"completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        -- No physical outcome remains open; the operator may explicitly resume reserved work.
        UPDATE public."PrintJob" SET "pipelineState"='PAUSED',"failureReason"=NULL,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    ELSIF session_row.status='STOPPED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      UPDATE public."PrintJob" SET "pipelineState"='STOPPED',"updatedAt"=now_at WHERE id=job_row.id;
    END IF;
  ELSE
    IF p_operation='FAIL' AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
       AND (item_row."dispatchMetadata"->>'intentAt' IS NULL
         OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash')
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('FAILED','FROZEN') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'failed',true,'idempotent',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN
      UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
      UPDATE public."PrintSession" SET status=CASE WHEN session_row.status='STOPPED' THEN 'STOPPED'::public."PrintSessionStatus" ELSE 'PAUSED'::public."PrintSessionStatus" END,
        "failedReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status=CASE WHEN job_row.status='STOPPED' THEN 'STOPPED'::public."PrintJobStatus" ELSE 'PAUSED'::public."PrintJobStatus" END,
        "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
    ELSE
      UPDATE public."PrintItem" SET state='FAILED',"pipelineState"='FAILED',"failedAt"=now_at,
        "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"updatedAt"=now_at
        WHERE id=item_row.id;
      IF session_row.status='STOPPED' THEN
        UPDATE public."PrintJob" SET "pipelineState"=CASE WHEN EXISTS (
            SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
              AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN'))
            THEN 'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState" ELSE 'STOPPED'::public."PrintPipelineState" END,
          "updatedAt"=now_at WHERE id=job_row.id;
      ELSIF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')) THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",left(coalesce(p_details->>'reason','connector_failure'),500)),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",left(coalesce(p_details->>'reason','connector_failure'),500)),"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        UPDATE public."PrintSession" SET status='FAILED',"failedReason"=left(coalesce(p_details->>'reason','connector_failure'),500),
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    END IF;
  END IF;
  INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
  VALUES(gen_random_uuid()::text,item_row.id,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'INCIDENT_RAISED' ELSE 'FAILED' END END::public."PrintItemEventType",
    item_row.state,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'FROZEN' ELSE 'FAILED' END END::public."PrintItemState",
    p_details,audit_actor,now_at);
  INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
  VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
    'CONNECTOR_'||p_operation,audit_actor,
    jsonb_build_object('registrationId',p_registration_id,'printerId',p_printer_id,'deviceJobRef',p_device_job_ref),now_at);
  IF recovering_receipt THEN RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',false); END IF;
  RETURN jsonb_build_object('printJobId',job_row.id,'printSessionId',session_row.id,
    'printItemId',item_row.id,'operation',p_operation,'idempotent',false,
    'remainingToPrint',CASE WHEN p_operation='CONFIRM' THEN remaining ELSE NULL END);
END
$function$;

CREATE OR REPLACE FUNCTION app_rls.printing_prior_job_recovery_required(p_printer_id text, p_excluded_job_id text, p_execution_state jsonb)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (SELECT 1 FROM public."PrintJob" prior_job
    WHERE prior_job."printerId"=p_printer_id AND prior_job.id IS DISTINCT FROM p_excluded_job_id
      AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
      AND NOT coalesce((prior_job.status='STOPPED' AND p_execution_state->>'coverageVersion'='1'
        AND p_execution_state->>'activatedAt' IS NOT NULL AND coalesce((p_execution_state->'clearedJobs') ? prior_job.id,false)),false));
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(p_registration_id text, p_agent_id text, p_device_fingerprint text, p_nonce text, p_issued_at timestamp without time zone, p_request_id text, p_operation text, p_job_id text, p_item_id text, p_printer_id text, p_payload_hash text, p_device_job_ref text, p_details jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE registration record; printer_row record; job_row record; session_row record; item_row record;
  now_at timestamp without time zone:=transaction_timestamp(); remaining integer; audit_actor text; activated_count integer;
  evidence_claim boolean; claim_attempt_id text; receipt_challenge record;
  recovering_receipt boolean:=p_operation='RECOVER_RECEIPT';
  completion_correlation text;
  execution_key text; execution_state jsonb; current_generation text; windows_jobs jsonb; activation_job_id text;
  coverage_job_id text; coverage_sha text; incomplete_coverage boolean; activation_check boolean;
  release_replay boolean;
  legacy_scope jsonb; legacy_attempts jsonb; legacy_obligations jsonb; legacy_obligation_sha text;
  legacy_challenge jsonb; legacy_release jsonb; legacy_now timestamp; bounded_recovery boolean;
BEGIN
  IF p_operation NOT IN ('CLAIM','ACK','CONFIRM','FAIL','INTENT','ABORT','BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT',
      'LEGACY_CAPABILITY','LEGACY_PREPARE','LEGACY_OPERATOR_ACK','LEGACY_CHALLENGE','LEGACY_CONTEXT','LEGACY_COMMIT','LEGACY_ACTIVATE')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_registration_id !~* '^[0-9a-f-]{36}$'
     OR (p_operation<>'CLAIM' AND p_job_id !~* '^[0-9a-f-]{36}$')
     OR (p_item_id IS NOT NULL AND p_item_id !~* '^[0-9a-f-]{36}$')
     OR p_nonce !~ '^[A-Za-z0-9_-]{16,160}$'
     OR abs(extract(epoch FROM (now_at-p_issued_at)))>120
     OR jsonb_typeof(coalesce(p_details,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF session_user<>'mscqr_rls_cert_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_operation','printing-connector-'||
            CASE WHEN left(p_operation,7)='LEGACY_' OR p_operation LIKE 'QUIESCENCE_%' OR p_operation='BIND_RECOVERY_PAYLOAD' THEN 'claim'
                 WHEN p_operation IN ('RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN 'confirm'
                 ELSE lower(p_operation) END,true),
          set_config('app.printing_request_id',p_request_id,true),
          set_config('app.printing_registration_id',p_registration_id,true),
          set_config('app.printing_job_id',coalesce(p_job_id,''),true),
          set_config('app.printing_item_id',coalesce(p_item_id,''),true);
  SELECT pr."userId",pr."orgId",pr."licenseeId" INTO STRICT registration FROM public."PrinterRegistration" pr
   WHERE pr.id=p_registration_id AND pr."agentId"=p_agent_id
     AND pr."deviceFingerprint"=p_device_fingerprint
     AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL FOR UPDATE;
  IF p_operation NOT IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') AND left(p_operation,7)<>'LEGACY_' THEN
  INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata,"createdAt"
  ) VALUES (
    gen_random_uuid()::text,p_registration_id,coalesce(p_payload_hash,repeat('0',64)),p_nonce,
    p_issued_at,p_issued_at+interval '2 minutes',true,true,
    jsonb_build_object('operation',p_operation,'requestId',p_request_id),now_at
  );
  END IF;
  SELECT p.id,p.name,p."connectionType",p."commandLanguage",p."nativePrinterId",
    p."ipAddress",p.port,p."calibrationProfile",p."capabilitySummary",p.metadata,
    p."orgId",p."licenseeId",p."assignedUserId",
    jsonb_build_object(
          'connectionType',p."connectionType",'deliveryMode',p."deliveryMode",'printerRegistrationId',p."printerRegistrationId",
          'nativePrinterId',p."nativePrinterId",'deviceFingerprint',p."deviceFingerprint",'agentId',p."agentId",
          'commandLanguage',p."commandLanguage",'capabilitySummary',p."capabilitySummary",'calibrationProfile',p."calibrationProfile",
          'ipAddress',p."ipAddress",'host',p."host",'port',p."port",
          'printerUri',p."printerUri",'resourcePath',p."resourcePath",'tlsEnabled',p."tlsEnabled") AS current_configuration
    INTO STRICT printer_row FROM public."Printer" p
   WHERE (p.id=p_printer_id OR p."nativePrinterId"=p_printer_id)
     AND p."printerRegistrationId"=p_registration_id AND p."isActive"
   ORDER BY (p.id=p_printer_id) DESC,p."isDefault" DESC,p."updatedAt" DESC LIMIT 1 FOR UPDATE OF p;
  IF printer_row."orgId" IS DISTINCT FROM registration."orgId"
     OR printer_row."licenseeId" IS DISTINCT FROM registration."licenseeId"
     OR printer_row."assignedUserId" IS DISTINCT FROM registration."userId"
  THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_printer_id',printer_row.id,true);
  IF p_operation IN ('BIND_RECOVERY_PAYLOAD','RECEIPT_CHALLENGE','RECEIPT_CONTEXT','RECOVER_RECEIPT',
      'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') OR left(p_operation,7)='LEGACY_'
  THEN
    PERFORM set_config('app.printing_user_id',registration."userId",true),
      set_config('app.printing_licensee_id',coalesce(registration."licenseeId",''),true),
      set_config('app.printing_organization_id',coalesce(registration."orgId",''),true);
    IF p_details->>'sessionId' IS NULL OR printer_row.id<>p_printer_id OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR NOT EXISTS (SELECT 1 FROM public."User" u WHERE u.id=registration."userId" AND u."isActive" AND u."deletedAt" IS NULL)
       OR NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
         JOIN public."Organization" o ON o.id=l."orgId"
         WHERE ml."manufacturerId"=registration."userId" AND ml."licenseeId"=registration."licenseeId"
           AND l."orgId"=registration."orgId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive")
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_details->>'deliveryMode'='PERSISTENT_SESSION' OR p_details ? 'sessionId' THEN
    IF nullif(p_details->>'sessionId','') IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_agent_session_id',p_details->>'sessionId',true);
    PERFORM 1 FROM public."PrinterAgentSession" agent_session
      WHERE agent_session.id=p_details->>'sessionId'
        AND agent_session."registrationId"=p_registration_id
        AND agent_session."agentId"=p_agent_id
        AND agent_session."deviceFingerprint"=p_device_fingerprint
        AND agent_session."publicKeyFingerprint"=encode(sha256(convert_to(
          (SELECT r."publicKeyPem" FROM public."PrinterRegistration" r WHERE r.id=p_registration_id),
          'UTF8')),'hex')
        AND agent_session."selectedPrinterId" IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND agent_session.metadata->>'printerId'=printer_row.id
        AND agent_session.metadata->>'manufacturerId'=registration."userId"
        AND agent_session.metadata->>'orgId' IS NOT DISTINCT FROM registration."orgId"
        AND agent_session.metadata->>'licenseeId' IS NOT DISTINCT FROM registration."licenseeId"
        AND agent_session."connectionState"='CONNECTED' AND agent_session."revokedAt" IS NULL
        AND agent_session."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND agent_session."lastSignedHeartbeatAt">(clock_timestamp() AT TIME ZONE 'UTC')-interval '35 seconds'
      FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_NOT_ACTIVE' USING ERRCODE='42501'; END IF;
  END IF;
  IF p_operation IN ('CLAIM','INTENT') AND (coalesce(printer_row.metadata->>'operatorVerificationRequired','')='true' OR coalesce(printer_row.metadata ? 'lastOperatorVerifiedDiagnostic',false))
    AND NOT coalesce((printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'printerId')=printer_row.id
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'verificationAt','') IS NOT NULL
           AND nullif(printer_row.metadata->'lastOperatorVerifiedDiagnostic'->>'actorId','') IS NOT NULL
           AND printer_row.metadata->'lastOperatorVerifiedDiagnostic'->'configuration'=printer_row.current_configuration,false)
  THEN
    IF p_operation='CLAIM' THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    RAISE EXCEPTION 'PRINTER_TEST_LABEL_REQUIRED';
  END IF;
  IF p_operation IN ('CLAIM','INTENT') OR p_operation LIKE 'QUIESCENCE_%' OR left(p_operation,7)='LEGACY_' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;
  IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') OR left(p_operation,7)='LEGACY_' THEN
    IF p_operation='CLAIM' THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0))
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    ELSE
      PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    END IF;
    execution_key:='connector-execution:'||p_registration_id;
    PERFORM set_config('app.printing_execution_key',execution_key,true);
    SELECT sc.value INTO execution_state FROM public."SystemCheckpoint" sc WHERE sc.key=execution_key FOR UPDATE;
    current_generation:=coalesce(execution_state->>'generation','0');
  END IF;
  IF execution_state ? 'legacyProfileHash' AND p_operation LIKE 'QUIESCENCE_%' THEN
    RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED';
  END IF;
  IF execution_state ? 'legacyProfileHash' AND p_operation='CLAIM' AND (
      execution_state->>'state' IS DISTINCT FROM 'RELEASED'
      OR execution_state->>'legacyActivatedSession' IS NULL
      OR execution_state->>'legacyActivatedSession' IS DISTINCT FROM p_details->>'sessionId'
      OR current_generation IS DISTINCT FROM p_details->>'executionGeneration') THEN
    RETURN jsonb_build_object('available',false,'reconciliationRequired',true);
  END IF;
  IF left(p_operation,7)='LEGACY_' THEN
    legacy_now:=clock_timestamp() AT TIME ZONE 'UTC';
    bounded_recovery:=p_details->>'executionPolicy' IS NOT DISTINCT FROM 'bounded-v1';
    IF (p_details ? 'executionPolicy' AND NOT bounded_recovery)
       OR (execution_state ? 'legacyProfileHash' AND
           execution_state->>'executionPolicy' IS DISTINCT FROM p_details->>'executionPolicy')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF NOT coalesce(p_details->>'profileHash' ~ '^[a-f0-9]{64}$',false)
       OR NOT EXISTS (SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
            AND s.metadata->>'dispatchEvidenceVersion'='1')
       OR coalesce((p_details->>'profileExpiresAt')::timestamp<=legacy_now,true)
       OR printer_row."nativePrinterId" IS DISTINCT FROM p_details->>'nativeQueue'
       OR (execution_state ? 'legacyProfileHash' AND
           execution_state->>'legacyProfileHash' IS DISTINCT FROM p_details->>'profileHash')
       OR (execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;

    IF p_operation IN ('LEGACY_CAPABILITY','LEGACY_ACTIVATE') THEN
      IF p_issued_at<legacy_now-interval '120 seconds' OR p_issued_at>legacy_now+interval '5 seconds'
         OR p_nonce !~ '^[A-Za-z0-9_-]{43}$'
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      INSERT INTO public."PrinterAttestation"(id,"printerRegistrationId","signedPayloadHash","heartbeatNonce",
        "attestedAt","expiresAt","signatureValid","trustValid",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,p_registration_id,p_details->>'profileHash','legacy:'||p_nonce,
        legacy_now,legacy_now+interval '2 minutes',true,true,
        jsonb_build_object('operation',p_operation,'sessionId',p_details->>'sessionId','printerId',printer_row.id,
          'profileHash',p_details->>'profileHash'),legacy_now)
      ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
      IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
      IF p_operation='LEGACY_CAPABILITY' THEN RETURN jsonb_build_object('accepted',true); END IF;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" a
      WHERE a."printerRegistrationId"=p_registration_id AND a.metadata->>'profileHash'=p_details->>'profileHash'
        AND a.metadata->>'operation'='LEGACY_CAPABILITY' AND a.metadata->>'sessionId'=p_details->>'sessionId'
        AND a.metadata->>'printerId'=printer_row.id AND a."expiresAt">legacy_now AND a."signatureValid" AND a."trustValid")
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;

    coverage_job_id:=CASE WHEN p_operation IN ('LEGACY_PREPARE','LEGACY_OPERATOR_ACK','LEGACY_CHALLENGE') THEN p_job_id ELSE execution_state->>'jobId' END;
    legacy_release:=execution_state->'legacyRelease';
    IF coverage_job_id IS NULL OR (legacy_release IS NOT NULL AND execution_state->>'jobId'<>coverage_job_id)
      OR (legacy_release IS NULL AND execution_state->>'state'='FENCED')
      OR (execution_state->>'state'='RELEASED' AND execution_state->>'activatedAt' IS NULL)
      OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id
        AND p."isActive" AND p.id<>printer_row.id)
      OR printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    PERFORM set_config('app.printing_job_id',coverage_job_id,true);
    SELECT j.id,j."batchId" INTO STRICT job_row FROM public."PrintJob" j
      WHERE j.id=coverage_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
        AND j."printMode"='LOCAL_AGENT' AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
      FOR UPDATE;
    IF execution_state->>'activatedAt' IS NULL AND EXISTS (
      SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id AND j.id<>coverage_job_id
        AND (j.status IN ('PENDING','SENT','PAUSED') OR (j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce((execution_state->'clearedJobs') ? j.id,false))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id,ps."totalItems" INTO STRICT session_row FROM public."PrintSession" ps
      WHERE ps."printJobId"=coverage_job_id AND ps."printerId"=printer_row.id AND ps."batchId"=job_row."batchId"
        AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED'
        AND ps."manufacturerId"=registration."userId" FOR UPDATE;
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);
    legacy_scope:=jsonb_build_array(registration."licenseeId",registration."userId",p_registration_id,p_agent_id,
      p_device_fingerprint,printer_row.id,printer_row."nativePrinterId",coverage_job_id,session_row.id);
    WITH scoped AS (
      SELECT pi.id,pi."qrCodeId",pi.state,pi."pipelineState",pi."attemptCount",pi."issuedAt",pi."dispatchedAt",
        pi."agentAckedAt",pi."deviceJobRef",pi."dispatchMetadata" AS dispatch,pi."currentRenderTokenHash",
        pi."printConfirmedAt",pi."confirmationEvidence",pi."failureReason",
        (SELECT q.status::text FROM public."QRCode" q WHERE q.id=pi."qrCodeId"
          AND q."printJobId"=coverage_job_id AND q."batchId"=job_row."batchId"
          AND q."licenseeId"=registration."licenseeId") AS qr_binding,
        (SELECT coalesce(jsonb_agg(jsonb_build_array('EVENT',e.id,to_char(e."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          encode(sha256(convert_to(jsonb_build_array(e."eventType",e."previousState",e."nextState",e.details)::text,'UTF8')),'hex'))
          ORDER BY e.id COLLATE "C"),'[]'::jsonb) FROM public."PrintItemEvent" e WHERE e."printItemId"=pi.id) AS events,
        (SELECT count(*) FROM public."PrintItemEvent" e WHERE e."printItemId"=pi.id AND e."eventType"='ISSUED') AS issue_events,
        EXISTS (SELECT 1 FROM public."PrintItemEvent" e WHERE e."printItemId"=pi.id
          AND (e."eventType" IN ('ISSUED','AGENT_ACKED','PRINT_CONFIRMED','CLOSED')
            OR e."previousState" IN ('ISSUED','AGENT_ACKED','FROZEN','PRINT_CONFIRMED','CLOSED')
            OR e."nextState" IN ('ISSUED','AGENT_ACKED','FROZEN','PRINT_CONFIRMED','CLOSED'))) AS execution_history
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
    ), unexplained AS (
      SELECT *,dispatch->>'attemptId' AS attempt_id,dispatch->>'payloadHash' AS payload_sha,
        dispatch->>'executionGeneration' AS original_generation
      FROM scoped
      WHERE NOT (state IN ('PRINT_CONFIRMED','CLOSED') AND "printConfirmedAt" IS NOT NULL)
        AND (state NOT IN ('RESERVED','CANCELLED') OR "attemptCount"<>0 OR execution_history
          OR "issuedAt" IS NOT NULL OR "dispatchedAt" IS NOT NULL OR "agentAckedAt" IS NOT NULL
          OR "deviceJobRef" IS NOT NULL OR "printConfirmedAt" IS NOT NULL OR "currentRenderTokenHash" IS NOT NULL
          OR coalesce(dispatch,'null') NOT IN ('null','{}') OR coalesce("confirmationEvidence",'null') NOT IN ('null','{}'))
      ORDER BY id COLLATE "C" LIMIT 129
    ), bounded AS (
      SELECT *, (SELECT doc->>3 FROM jsonb_array_elements(coalesce(p_details->'preGenerationEvidence','[]'::jsonb)) doc
        WHERE doc->>0=id AND doc->>1=attempt_id AND doc->>2=payload_sha LIMIT 1) AS approved_legacy_journal
      FROM unexplained
    )
    SELECT count(*) NOT BETWEEN 1 AND 128 OR (SELECT count(*) FROM scoped)<>session_row."totalItems"
      OR NOT coalesce(bool_or("deviceJobRef" IS NULL),false)
      OR coalesce(bool_or(NOT coalesce(
        "attemptCount"=1 AND issue_events=1 AND qr_binding IN ('ACTIVATED','BLOCKED') AND state IN ('ISSUED','AGENT_ACKED','FROZEN','CANCELLED')
        AND "issuedAt"<="dispatchedAt" AND "dispatchedAt"<="agentAckedAt" AND "printConfirmedAt" IS NULL
        AND coalesce("confirmationEvidence",'null') IN ('null','{}')
        AND dispatch->>'dispatchEvidenceVersion'='1' AND dispatch->>'registrationId'=p_registration_id
        AND attempt_id ~ '^[0-9a-f-]{36}$' AND payload_sha ~ '^[a-f0-9]{64}$'
        AND dispatch->>'approvedRecoveryPayloadHash'=payload_sha
        AND (original_generation ~ '^(0|[1-9][0-9]{0,17})$'
          OR (original_generation IS NULL AND approved_legacy_journal ~ '^[a-f0-9]{64}$'
            AND dispatch->>'journalState'='ATTEMPT_RESERVED'))
        AND (("deviceJobRef" IS NULL AND NOT (dispatch ? 'spoolIdentity')) OR
          ("deviceJobRef" LIKE 'winspool-id:'||printer_row."nativePrinterId"||':%'
            AND dispatch#>>'{spoolIdentity,documentName}' IS NOT NULL
            AND dispatch#>>'{spoolIdentity,submittedAt}' IS NOT NULL)),false)),false),
      jsonb_agg(jsonb_build_array(id,attempt_id,"qrCodeId",payload_sha,original_generation,
        to_char("issuedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char("dispatchedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        to_char("agentAckedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        CASE WHEN "deviceJobRef" IS NOT NULL THEN jsonb_build_array("deviceJobRef",dispatch#>>'{spoolIdentity,documentName}',
          dispatch#>>'{spoolIdentity,submittedAt}') END,
        encode(sha256(convert_to(regexp_replace(( jsonb_build_array('mscqr.print.legacy-clearance-server-evidence.v1',legacy_scope,
          state,"pipelineState",jsonb_build_array(jsonb_build_array('ATTEMPT',id,
            to_char("issuedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            encode(sha256(convert_to(jsonb_build_array(dispatch,"issuedAt","dispatchedAt","agentAckedAt","deviceJobRef",
              "currentRenderTokenHash","failureReason","confirmationEvidence",qr_binding,approved_legacy_journal)::text,'UTF8')),'hex')))
          || events) )::text,$wire$("([^"\\]|\\.)*")|[[:space:]]+$wire$, '\1','g'),'UTF8')),'hex')) ORDER BY id COLLATE "C",attempt_id COLLATE "C")
      INTO incomplete_coverage,legacy_attempts FROM bounded;
    IF incomplete_coverage OR octet_length(legacy_attempts::text)>63000 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    legacy_obligations:=jsonb_build_array('mscqr.print.legacy-clearance-obligations.v1',legacy_scope,
      coalesce(legacy_release->>3,current_generation),legacy_attempts);
    legacy_obligation_sha:=encode(sha256(convert_to(regexp_replace(( legacy_obligations )::text,$wire$("([^"\\]|\\.)*")|[[:space:]]+$wire$, '\1','g'),'UTF8')),'hex');
    legacy_challenge:=execution_state->'legacyChallenge';

    IF p_operation<>'LEGACY_PREPARE' THEN
      IF execution_state#>>'{operatorWindow,id}' IS DISTINCT FROM p_details->>'operatorRequestId'
         OR execution_state#>>'{operatorWindow,sessionId}' IS DISTINCT FROM p_details->>'sessionId'
         OR execution_state->>'jobId' IS DISTINCT FROM coverage_job_id
         OR NOT coalesce((execution_state#>>'{operatorWindow,expiresAt}')::timestamptz>clock_timestamp(),false)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_operation<>'LEGACY_OPERATOR_ACK' AND execution_state#>'{operatorWindow,acknowledged}' IS DISTINCT FROM 'true'::jsonb
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    END IF;

    IF legacy_release IS NOT NULL THEN
      IF legacy_release->>7 IS DISTINCT FROM legacy_obligation_sha OR legacy_release->2 IS DISTINCT FROM legacy_scope
         OR legacy_release->>4 IS DISTINCT FROM current_generation
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_operation IN ('LEGACY_CHALLENGE','LEGACY_CONTEXT') THEN
        RETURN jsonb_build_object('release',legacy_release)
          || CASE WHEN bounded_recovery THEN jsonb_build_object('boundedFenceHash',execution_state->>'boundedFenceHash') ELSE '{}'::jsonb END;
      END IF;
      IF p_operation<>'LEGACY_ACTIVATE' OR p_details->>'releaseHash' IS DISTINCT FROM encode(sha256(convert_to(regexp_replace(( legacy_release )::text,$wire$("([^"\\]|\\.)*")|[[:space:]]+$wire$, '\1','g'),'UTF8')),'hex')
         OR NOT coalesce(p_details->>'checkpointHash' ~ '^[a-f0-9]{64}$',false)
         OR (bounded_recovery AND (NOT coalesce(p_details->>'boundedFenceHash' ~ '^[a-f0-9]{64}$',false)
           OR execution_state->>'boundedFenceHash' IS DISTINCT FROM p_details->>'boundedFenceHash'))
         OR (execution_state ? 'legacyCheckpointHash' AND execution_state->>'legacyCheckpointHash'<>p_details->>'checkpointHash')
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'activatedAt' IS NULL THEN
        INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
        VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,
          CASE WHEN bounded_recovery THEN 'CONNECTOR_BOUNDED_EXECUTION_ACTIVATED' ELSE 'CONNECTOR_LEGACY_EXECUTION_ACTIVATED' END,registration."userId",
          jsonb_build_object('releaseId',legacy_release->>1,'generation',current_generation),legacy_now);
      END IF;
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('state','RELEASED','coverageVersion',1,
        'activatedAt',coalesce(value->'activatedAt',to_jsonb(legacy_now)),
        'legacyActivatedSession',p_details->>'sessionId','legacyCheckpointHash',p_details->>'checkpointHash',
        'clearedJobs',(SELECT jsonb_agg(DISTINCT cleared.id)
          FROM jsonb_array_elements_text(coalesce(value->'clearedJobs','[]'::jsonb)||jsonb_build_array(coverage_job_id)) cleared(id)))
        || CASE WHEN bounded_recovery THEN jsonb_build_object('boundedRecoveredJobs',
          (SELECT jsonb_agg(DISTINCT recovered.id)
            FROM jsonb_array_elements_text(coalesce(value->'boundedRecoveredJobs','[]'::jsonb)||jsonb_build_array(coverage_job_id)) recovered(id)))
          ELSE '{}'::jsonb END,
        "updatedAt"=legacy_now WHERE key=execution_key;
      RETURN jsonb_build_object('activation',jsonb_build_array(
        CASE WHEN bounded_recovery THEN 'mscqr.print.bounded-recovery-activated.v1' ELSE 'mscqr.print.legacy-clearance-activated.v1' END,
        p_details->>'releaseHash',p_details->>'sessionId',current_generation));
    END IF;

    IF p_operation='LEGACY_PREPARE' THEN
      IF p_request_id !~ '^[a-f0-9-]{36}$'
         OR NOT coalesce((p_details->>'operatorExpiresAt')::timestamptz > clock_timestamp()
            AND (p_details->>'operatorExpiresAt')::timestamptz <= clock_timestamp()+interval '90 seconds',false)
         OR coalesce((execution_state->'clearedJobs') ? coverage_job_id,false)
         OR coalesce(jsonb_array_length(execution_state->'clearedJobs'),0)>=128
         OR (execution_state->>'state'='LEGACY_FENCED' AND execution_state->>'jobId'<>coverage_job_id)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt")
      VALUES(execution_key,jsonb_build_object('state','LEGACY_FENCED','jobId',coverage_job_id,
        'registrationId',p_registration_id,'printerId',printer_row.id,'generation',current_generation,
        'legacyProfileHash',p_details->>'profileHash',
        'operatorWindow',jsonb_build_object('id',p_request_id,'sessionId',p_details->>'sessionId',
          'expiresAt',p_details->>'operatorExpiresAt','acknowledged',false),
        'clearedJobs',CASE WHEN execution_state->>'coverageVersion'='1' OR execution_state ? 'legacyProfileHash'
          THEN coalesce(execution_state->'clearedJobs','[]'::jsonb) ELSE '[]'::jsonb END)
        || CASE WHEN bounded_recovery THEN jsonb_build_object('executionPolicy','bounded-v1',
          'boundedRecoveredJobs',coalesce(execution_state->'boundedRecoveredJobs','[]'::jsonb)) ELSE '{}'::jsonb END,
        legacy_now,legacy_now)
      ON CONFLICT (key) DO UPDATE SET value=excluded.value,"updatedAt"=legacy_now;
      RETURN jsonb_build_object('scope',legacy_scope,'generation',current_generation);
    END IF;

    IF p_operation='LEGACY_OPERATOR_ACK' THEN
      UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,'{operatorWindow,acknowledged}','true'::jsonb),
        "updatedAt"=legacy_now WHERE key=execution_key;
      RETURN jsonb_build_object('acknowledged',true);
    END IF;

    IF p_operation='LEGACY_CHALLENGE' THEN
      IF coalesce((execution_state->'clearedJobs') ? coverage_job_id,false)
         OR coalesce(jsonb_array_length(execution_state->'clearedJobs'),0)>=128
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF legacy_challenge->>2 IS DISTINCT FROM p_details->>'sessionId'
         OR legacy_challenge->>6 IS DISTINCT FROM legacy_obligation_sha
         OR (legacy_challenge->>9)::timestamp<=legacy_now THEN
        legacy_challenge:=jsonb_build_array(
          CASE WHEN bounded_recovery THEN 'mscqr.print.bounded-recovery-challenge.v1' ELSE 'mscqr.print.legacy-clearance-challenge.v1' END,
          p_request_id,p_details->>'sessionId',
          legacy_scope,current_generation,p_details->>'profileHash',legacy_obligation_sha,p_nonce,
          to_char(legacy_now,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          to_char(legacy_now+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
        IF bounded_recovery THEN
          legacy_challenge:=legacy_challenge||jsonb_build_array(execution_state#>>'{operatorWindow,id}');
        END IF;
        execution_state:=jsonb_build_object('state','LEGACY_FENCED','jobId',coverage_job_id,
          'registrationId',p_registration_id,'printerId',printer_row.id,'generation',current_generation,
          'legacyProfileHash',p_details->>'profileHash','legacyChallenge',legacy_challenge,
          'operatorWindow',execution_state->'operatorWindow',
          'clearedJobs',CASE WHEN execution_state->>'coverageVersion'='1' OR execution_state ? 'legacyProfileHash'
            THEN coalesce(execution_state->'clearedJobs','[]'::jsonb) ELSE '[]'::jsonb END)
          || CASE WHEN bounded_recovery THEN jsonb_build_object('executionPolicy','bounded-v1',
            'boundedRecoveredJobs',coalesce(execution_state->'boundedRecoveredJobs','[]'::jsonb)) ELSE '{}'::jsonb END;
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=legacy_now WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt")
          VALUES(execution_key,execution_state,legacy_now,legacy_now);
        END IF;
      END IF;
      RETURN jsonb_build_object('challenge',legacy_challenge,'obligations',legacy_obligations);
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'LEGACY_FENCED'
       OR legacy_challenge->>2 IS DISTINCT FROM p_details->>'sessionId'
       OR legacy_challenge->2 IS NULL OR legacy_challenge->>6 IS DISTINCT FROM legacy_obligation_sha
       OR (legacy_challenge->>9)::timestamp<=legacy_now
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='LEGACY_CONTEXT' THEN
      RETURN jsonb_build_object('challenge',legacy_challenge,'obligations',legacy_obligations);
    END IF;
    IF p_operation<>'LEGACY_COMMIT' OR p_details->>'challengeHash' IS DISTINCT FROM encode(sha256(convert_to(regexp_replace(( legacy_challenge )::text,$wire$("([^"\\]|\\.)*")|[[:space:]]+$wire$, '\1','g'),'UTF8')),'hex')
       OR NOT coalesce(p_details->>'envelopeHash' ~ '^[a-f0-9]{64}$',false)
       OR (bounded_recovery AND NOT coalesce(p_details->>'boundedFenceHash' ~ '^[a-f0-9]{64}$',false))
       OR current_generation::bigint>=999999999999999999
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    legacy_release:=jsonb_build_array(
      CASE WHEN bounded_recovery THEN 'mscqr.print.bounded-recovery-release.v1' ELSE 'mscqr.print.legacy-clearance-release.v1' END,
      p_request_id,legacy_scope,current_generation,
      (current_generation::bigint+1)::text,p_details->>'challengeHash',p_details->>'profileHash',
      legacy_obligation_sha,p_details->>'envelopeHash',to_char(legacy_now,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
    UPDATE public."SystemCheckpoint" SET value=(value-'legacyChallenge')||
      jsonb_build_object('state','LEGACY_RELEASED','generation',legacy_release->>4,'legacyRelease',legacy_release)
      || CASE WHEN bounded_recovery THEN jsonb_build_object('boundedFenceHash',p_details->>'boundedFenceHash') ELSE '{}'::jsonb END,
      "updatedAt"=legacy_now WHERE key=execution_key;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,
      CASE WHEN bounded_recovery THEN 'CONNECTOR_BOUNDED_EXECUTION_RELEASED' ELSE 'CONNECTOR_LEGACY_EXECUTION_RELEASED' END,registration."userId",
      jsonb_build_object('releaseId',legacy_release->>1,'generation',legacy_release->>4,'obligationSha256',legacy_obligation_sha),legacy_now);
    RETURN jsonb_build_object('release',legacy_release);
  END IF;

  IF p_operation LIKE 'QUIESCENCE_%' THEN
    IF execution_state->>'printerId' IS NOT NULL AND execution_state->>'printerId'<>printer_row.id
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_DENIED' USING ERRCODE='42501'; END IF;
    IF EXISTS (SELECT 1 FROM public."Printer" p WHERE p."printerRegistrationId"=p_registration_id AND p."isActive" AND p.id<>printer_row.id)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF printer_row.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED')
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF p_operation='QUIESCENCE_DISCOVER' THEN
      RETURN jsonb_build_object('printJobId',(
        SELECT j.id FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
          AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
          AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
          AND NOT coalesce(execution_state->>'coverageVersion'='1' AND (execution_state->'clearedJobs') ? j.id,false)
        ORDER BY j."updatedAt" DESC,j.id LIMIT 1));
    END IF;
  END IF;

  activation_check:=p_operation='CLAIM' AND execution_state->>'state'='RELEASED'
    AND execution_state->>'activatedAt' IS NULL;
  release_replay:=p_operation='QUIESCENCE_CHALLENGE' AND execution_state->>'state'='RELEASED'
    AND execution_state->>'jobId'=p_job_id AND execution_state->>'coverageVersion'='1';
  IF p_operation IN ('QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') OR activation_check THEN
    coverage_job_id:=CASE WHEN activation_check THEN execution_state->>'jobId' ELSE p_job_id END;
    IF activation_check THEN
      IF execution_state->>'coverageVersion' IS DISTINCT FROM '1'
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation
      THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
      PERFORM set_config('app.printing_job_id',coalesce(coverage_job_id,''),true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j.id=coverage_job_id AND j."printerId"=printer_row.id
        AND j."manufacturerId"=registration."userId" AND j."printMode"='LOCAL_AGENT'
        AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION')
       OR (NOT coalesce(release_replay,false)
         AND EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=printer_row.id
           AND (j.status IN ('PENDING','SENT','PAUSED') OR
             (j.id<>coverage_job_id AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION'
               AND NOT coalesce(execution_state->>'coverageVersion'='1'
                 AND (execution_state->'clearedJobs') ? j.id,false)))))
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    SELECT ps.id,ps."totalItems" INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=coverage_job_id AND ps."printerId"=printer_row.id
       AND ps."printerRegistrationId"=p_registration_id AND ps.status='STOPPED';
    PERFORM set_config('app.printing_session_row_id',session_row.id,true);

    -- Terminal enum values are not a clearance receipt. Include execution evidence
    -- retained when an earlier routine cancelled or froze an item.
    WITH scoped AS (
      SELECT pi.id,pi.state,pi."attemptCount",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",
        pi."currentRenderTokenHash" IS NOT NULL AS render_token_present,
        pi."deviceJobRef" AS job_ref,pi."dispatchMetadata" AS dispatch,
        pi."printConfirmedAt" AS confirmed_at,
        EXISTS (SELECT 1 FROM public."PrintItemEvent" e WHERE e."printItemId"=pi.id
          AND (e."eventType" IN ('ISSUED','AGENT_ACKED','PRINT_CONFIRMED','CLOSED')
            OR e."previousState" IN ('ISSUED','AGENT_ACKED','FROZEN','PRINT_CONFIRMED','CLOSED')
            OR e."nextState" IN ('ISSUED','AGENT_ACKED','FROZEN','PRINT_CONFIRMED','CLOSED'))) AS execution_history,
        coalesce(pi."confirmationEvidence",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb) AS confirmation_present
      FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
    ), obligations AS (
      SELECT *,jsonb_strip_nulls(jsonb_build_object('jobRef',job_ref,
        'documentName',dispatch#>>'{spoolIdentity,documentName}',
        'submittedAt',dispatch#>>'{spoolIdentity,submittedAt}')) AS windows_job
      FROM scoped
      WHERE NOT (state IN ('PRINT_CONFIRMED','CLOSED') AND confirmed_at IS NOT NULL)
        AND (state IN ('ISSUED','AGENT_ACKED','FROZEN','PRINT_CONFIRMED','CLOSED')
          OR confirmed_at IS NOT NULL OR confirmation_present OR execution_history OR "attemptCount">0 OR render_token_present
          OR "issuedAt" IS NOT NULL OR "dispatchedAt" IS NOT NULL OR "agentAckedAt" IS NOT NULL OR job_ref IS NOT NULL
          OR coalesce(dispatch,'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb))
    ), bounded AS (
      SELECT * FROM obligations ORDER BY id LIMIT 129
    )
    SELECT (SELECT count(*) FROM scoped)<>session_row."totalItems" OR count(*)>128 OR coalesce(bool_or(
      NOT coalesce(job_ref ~ '^winspool-id:.+:[1-9][0-9]{0,9}$'
         OR (job_ref='zebra-hv:'||(dispatch->>'completionCorrelation')
           AND dispatch->>'dispatchEvidenceVersion'='1'
           AND dispatch->>'completionCorrelation' ~ '^[a-f0-9]{64}$'
           AND nullif(dispatch->>'attemptId','') IS NOT NULL),false)),false),
      encode(sha256(convert_to(coalesce(jsonb_agg(to_jsonb(bounded) ORDER BY id),'[]'::jsonb)::text,'UTF8')),'hex'),
      coalesce((SELECT jsonb_agg(windows_job ORDER BY windows_job->>'jobRef',windows_job)
        FROM (SELECT DISTINCT windows_job FROM bounded WHERE job_ref LIKE 'winspool-id:%') work),'[]'::jsonb)
    INTO incomplete_coverage,coverage_sha,windows_jobs FROM bounded;
    IF incomplete_coverage THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF coalesce(activation_check,false) OR coalesce(release_replay,false) THEN
      IF execution_state->>'coverageSha256' IS DISTINCT FROM coverage_sha
        OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF release_replay THEN RETURN jsonb_build_object('release',execution_state->'release'); END IF;
      PERFORM set_config('app.printing_job_id',coalesce(p_job_id,''),true),
        set_config('app.printing_session_row_id','',true);
    END IF;
  END IF;

  IF p_operation IN ('QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN
    IF p_operation='QUIESCENCE_CHALLENGE' THEN
      IF coalesce(execution_state->>'coverageVersion'='1' AND (
          (execution_state->'clearedJobs') ? p_job_id
          OR jsonb_array_length(coalesce(execution_state->'clearedJobs','[]'::jsonb))>=128),false)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF execution_state->>'state' IS DISTINCT FROM 'FENCED'
         OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
         OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
         OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
         OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
         OR execution_state->>'coverageVersion' IS DISTINCT FROM '1'
         OR execution_state->>'coverageSha256' IS DISTINCT FROM coverage_sha
      THEN
        execution_state:=jsonb_build_object('state','FENCED','generation',current_generation,
          'registrationId',p_registration_id,'printerId',printer_row.id,'jobId',p_job_id,'sessionId',p_details->>'sessionId',
          'challengeId',p_request_id,'nonce',p_nonce,'issuedAt',to_char(now_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'expiresAt',to_char(now_at+interval '120 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'windowsJobs',windows_jobs,'coverageVersion',1,'coverageSha256',coverage_sha,
          'clearedJobs',CASE WHEN execution_state->>'coverageVersion'='1'
            THEN coalesce(execution_state->'clearedJobs','[]'::jsonb) ELSE '[]'::jsonb END);
        UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
        IF NOT FOUND THEN
          INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt") VALUES(execution_key,execution_state,now_at,now_at);
        END IF;
      END IF;
      RETURN execution_state;
    END IF;
    IF execution_state->>'state' IS DISTINCT FROM 'FENCED' OR execution_state->>'jobId' IS DISTINCT FROM p_job_id
       OR execution_state->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR execution_state->>'challengeId' IS DISTINCT FROM p_details->>'challengeId'
       OR (execution_state->>'expiresAt')::timestamp<=clock_timestamp()
       OR execution_state->'windowsJobs' IS DISTINCT FROM windows_jobs
       OR execution_state->>'coverageVersion' IS DISTINCT FROM '1'
       OR execution_state->>'coverageSha256' IS DISTINCT FROM coverage_sha
    THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF p_operation='QUIESCENCE_CONTEXT' THEN RETURN execution_state; END IF;
    IF p_details->>'generation' IS DISTINCT FROM current_generation OR p_details->>'nonce' IS DISTINCT FROM execution_state->>'nonce'
       OR p_details->'windowsJobs' IS DISTINCT FROM windows_jobs OR coalesce(p_details->>'evidenceDigest','') !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    execution_state:=execution_state||jsonb_build_object('state','RELEASED','generation',(current_generation::bigint+1)::text,
      'clearedJobs',coalesce(execution_state->'clearedJobs','[]'::jsonb)||jsonb_build_array(p_job_id),
      'releaseChallengeId',p_details->>'challengeId','release',jsonb_build_array('mscqr.print.generation-release.v1',
        p_registration_id,p_agent_id,p_device_fingerprint,printer_row.id,current_generation,p_details->>'challengeId',
        p_details->>'evidenceDigest',(current_generation::bigint+1)::text));
    UPDATE public."SystemCheckpoint" SET value=execution_state,"updatedAt"=now_at WHERE key=execution_key;
    PERFORM set_config('app.printing_batch_id',(SELECT j."batchId" FROM public."PrintJob" j WHERE j.id=p_job_id),true);
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
      SELECT gen_random_uuid()::text,j."batchId",j.id,'CONNECTOR_EXECUTION_QUIESCENT',registration."userId",
        jsonb_build_object('challengeId',p_details->>'challengeId','evidenceDigest',p_details->>'evidenceDigest'),now_at
      FROM public."PrintJob" j WHERE j.id=p_job_id;
    RETURN jsonb_build_object('release',execution_state->'release');
  END IF;
  IF p_operation='RECEIPT_CHALLENGE' THEN
    -- Keep one outstanding challenge per authenticated session.
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa."printerRegistrationId"=p_registration_id AND pa.metadata->>'operation'='RECEIPT_CHALLENGE'
      AND pa.metadata->>'sessionId'=p_details->>'sessionId' AND pa."expiresAt">clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" consumed
        WHERE consumed."printerRegistrationId"=p_registration_id AND consumed."heartbeatNonce"='receipt:'||pa.id)
    ORDER BY pa."createdAt" DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('challengeId',receipt_challenge.id,'nonce',receipt_challenge."heartbeatNonce",
      'expiresAt',to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')); END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (p_request_id,p_registration_id,repeat('0',64),p_nonce,now_at,date_trunc('milliseconds',now_at)+interval '60 seconds',
      false,false,jsonb_build_object('operation','RECEIPT_CHALLENGE','sessionId',p_details->>'sessionId',
         'printerId',printer_row.id),now_at);
    RETURN jsonb_build_object('challengeId',p_request_id,'nonce',p_nonce,'expiresAt',
      to_char(now_at+interval '60 seconds','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
  IF p_operation='CLAIM' AND p_details ? 'sessionId' AND NOT coalesce((
    SELECT pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'selectedPrinterId' IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
      AND pa."signatureValid" AND pa."trustValid" AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
      AND pa.metadata->'printerHealth'->>'healthVersion'='1' AND pa.metadata->>'connected'='true'
    FROM public."PrinterAttestation" pa WHERE pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'source'='PERSISTENT_SESSION' AND NOT (pa.metadata ? 'operation')
    ORDER BY pa."createdAt" DESC,pa.id DESC LIMIT 1
  ),false) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE' USING ERRCODE='42501'; END IF;
  evidence_claim:=p_operation='CLAIM' AND p_details->>'dispatchEvidenceVersion'='1';
  IF evidence_claim AND p_details ? 'sessionId' AND NOT EXISTS (
    SELECT 1 FROM public."PrinterAgentSession" s WHERE s.id=p_details->>'sessionId'
      AND s."registrationId"=p_registration_id AND s.metadata->>'dispatchEvidenceVersion'='1'
  ) THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='CLAIM' THEN
    IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
        OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
        OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
        OR p_details->>'executionGeneration' IS DISTINCT FROM current_generation)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
    IF execution_state IS NOT NULL AND execution_state->>'activatedAt' IS NULL THEN
      UPDATE public."SystemCheckpoint"
      SET value=value||jsonb_build_object('activatedAt',clock_timestamp()),"updatedAt"=now_at WHERE key=execution_key
      RETURNING value INTO execution_state;
      activation_job_id:=execution_state->>'jobId';
    END IF;
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO job_row FROM public."PrintJob" j
     WHERE j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
       AND (printer_row.metadata->>'diagnosticRecoveryProductionCutoff' IS NULL
         OR j."createdAt">(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp)
     ORDER BY j."createdAt",j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false,'executionActivatedJobId',activation_job_id); END IF;
    IF app_rls.printing_prior_job_recovery_required(printer_row.id,job_row.id,execution_state)
    THEN RETURN jsonb_build_object('available',false,'reconciliationRequired',true); END IF;
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
    SELECT j.id,j."batchId",j."manufacturerId",j."jobNumber",j."reprintOfJobId",j.status,j."pipelineState"
      INTO STRICT job_row FROM public."PrintJob" j
     WHERE j.id=p_job_id AND j."printerId"=printer_row.id AND j."manufacturerId"=registration."userId"
       AND j."printMode"='LOCAL_AGENT' FOR UPDATE;
  END IF;
  IF p_operation='INTENT' AND EXISTS (
    SELECT 1 FROM public."PrintJob" j WHERE j.id=job_row.id
      AND j."createdAt"<=(printer_row.metadata->>'diagnosticRecoveryProductionCutoff')::timestamp
  ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  PERFORM set_config('app.printing_job_id',job_row.id,true),
          set_config('app.printing_batch_id',job_row."batchId",true),
          set_config('app.printing_user_id',registration."userId",true);
  PERFORM set_config('app.printing_licensee_id',(
    SELECT b."licenseeId" FROM public."Batch" b WHERE b.id=job_row."batchId"
  ),true);
  SELECT ps.id,ps."issuedItems",ps.status INTO STRICT session_row FROM public."PrintSession" ps
     WHERE ps."printJobId"=job_row.id AND ps."printerRegistrationId"=p_registration_id
       AND (ps.status='ACTIVE'
         OR (p_operation='CLAIM' AND ps.status='RESUME_PENDING' AND job_row."pipelineState"='RESUME_PENDING')
         OR (ps.status='PAUSED' AND job_row.status='PAUSED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='STOPPED' AND job_row.status='STOPPED' AND p_operation IN ('ACK','CONFIRM','FAIL','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='COMPLETED' AND job_row.status='CONFIRMED' AND p_operation IN ('ACK','CONFIRM','RECEIPT_CONTEXT','RECOVER_RECEIPT'))
         OR (ps.status='FAILED' AND job_row.status='FAILED' AND p_operation='FAIL')) FOR UPDATE;
  audit_actor:=registration."userId";
  PERFORM set_config('app.printing_session_row_id',session_row.id,true),
          set_config('app.printing_printer_id',printer_row.id,true);

  IF p_operation='CLAIM' THEN
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_registration_id)::text,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  SELECT pi.id,pi."qrCodeId",pi.code,pi.state,pi."issueSequence",pi."dispatchMetadata"
      INTO item_row FROM public."PrintItem" pi
     WHERE pi."printSessionId"=session_row.id AND pi.state='RESERVED'
     ORDER BY pi."issueSequence" NULLS LAST,pi.id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN jsonb_build_object('available',false); END IF;
    PERFORM set_config('app.printing_item_id',item_row.id,true);
    claim_attempt_id:=CASE WHEN evidence_claim THEN gen_random_uuid()::text ELSE NULL END;
    IF evidence_claim AND p_details->>'receiptRecoveryVersion'='1' THEN
      completion_correlation:=encode(sha256(convert_to('mscqr.print.hv-token.v1:'||claim_attempt_id,'UTF8')),'hex');
    END IF;
    UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',
      "issuedAt"=now_at,"dispatchedAt"=CASE WHEN evidence_claim THEN NULL ELSE now_at END,
      "dispatchMetadata"=CASE WHEN evidence_claim THEN jsonb_build_object(
        'dispatchEvidenceVersion',1,'attemptId',claim_attempt_id,'registrationId',p_registration_id,
        'sessionId',p_details->>'sessionId','journalState','NOT_RESERVED',
        'claimExpiresAt',now_at+interval '2 minutes','completionCorrelation',completion_correlation,
        'executionGeneration',current_generation) ELSE "dispatchMetadata" END,
      "issueSequence"=coalesce(item_row."issueSequence",session_row."issuedItems"+1),
      "attemptCount"="attemptCount"+1,"updatedAt"=now_at
      WHERE id=item_row.id;
    item_row."issueSequence":=coalesce(item_row."issueSequence",session_row."issuedItems"+1);
    UPDATE public."PrintSession" SET status='ACTIVE',"issuedItems"="issuedItems"+CASE WHEN item_row."issueSequence">session_row."issuedItems" THEN 1 ELSE 0 END,"updatedAt"=now_at WHERE id=session_row.id;
    UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER',
      "sentAt"=coalesce("sentAt",now_at),"updatedAt"=now_at WHERE id=job_row.id;
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"updatedAt"=now_at
      WHERE id=job_row."batchId" AND "lifecycleState"='CODES_GENERATED';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
    VALUES(gen_random_uuid()::text,item_row.id,'ISSUED','RESERVED','ISSUED',
      jsonb_build_object('dispatchMode','LOCAL_AGENT','registrationId',p_registration_id),audit_actor,now_at);
    RETURN (
      SELECT jsonb_build_object(
        'available',true,'printJobId',job_row.id,'printSessionId',session_row.id,
        'executionActivatedJobId',activation_job_id,
        'printItemId',item_row.id,'qrCodeId',item_row."qrCodeId",'code',item_row.code,
        'issueSequence',item_row."issueSequence",'issuedAt',now_at,
        'registrationId',p_registration_id,'attemptId',claim_attempt_id,'completionCorrelation',completion_correlation,
        'executionGeneration',CASE WHEN execution_state IS NOT NULL THEN current_generation ELSE NULL END,
        'jobNumber',job_row."jobNumber",'manufacturerId',job_row."manufacturerId",
        'reprintOfJobId',job_row."reprintOfJobId",
        'qrCode',jsonb_build_object(
          'id',q.id,'code',q.code,'displayCode',q."displayCode",'batchId',q."batchId",
          'licenseeId',q."licenseeId",'tokenNonce',q."tokenNonce",'tokenIssuedAt',q."tokenIssuedAt",
          'tokenExpiresAt',q."tokenExpiresAt",'tokenHash',q."tokenHash",'replayEpoch',q."replayEpoch",
          'status',q.status
        ),
        'batch',jsonb_build_object(
          'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'metadata',b.metadata,
          'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'location',l.location,'metadata',l.metadata)
        ),
        'manufacturer',jsonb_build_object('id',u.id,'name',u.name,'location',u.location,'metadata',u.metadata),
        'printer',jsonb_build_object(
          'id',printer_row.id,'name',printer_row.name,'connectionType',printer_row."connectionType",
          'commandLanguage',printer_row."commandLanguage",'nativePrinterId',printer_row."nativePrinterId",
          'ipAddress',printer_row."ipAddress",'port',printer_row.port,
          'calibrationProfile',printer_row."calibrationProfile",
          'capabilitySummary',printer_row."capabilitySummary",'metadata',printer_row.metadata
        )
      )
      FROM public."QRCode" q
      JOIN public."Batch" b ON b.id=job_row."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."User" u ON u.id=job_row."manufacturerId"
      WHERE q.id=item_row."qrCodeId"
    );
  END IF;

  SELECT pi.id,pi."qrCodeId",pi.state,pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata",pi."confirmationEvidence"
    INTO STRICT item_row FROM public."PrintItem" pi
   WHERE pi.id=p_item_id AND pi."printSessionId"=session_row.id FOR UPDATE;
  IF p_operation='BIND_RECOVERY_PAYLOAD' THEN
    IF job_row.status<>'SENT' OR session_row.status<>'ACTIVE' OR item_row.state<>'ISSUED'
       OR item_row."dispatchedAt" IS NOT NULL OR item_row."dispatchMetadata"->>'completionCorrelation' IS NULL
       OR item_row."dispatchMetadata"->>'sessionId' IS DISTINCT FROM p_details->>'sessionId'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR coalesce(p_payload_hash,'') !~ '^[a-f0-9]{64}$'
       OR (item_row."dispatchMetadata" ? 'approvedRecoveryPayloadHash'
           AND item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash' IS DISTINCT FROM p_payload_hash)
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||jsonb_build_object('approvedRecoveryPayloadHash',p_payload_hash),
      "updatedAt"=now_at WHERE id=item_row.id;
    RETURN jsonb_build_object('bound',true);
  END IF;
  IF p_operation IN ('RECEIPT_CONTEXT','RECOVER_RECEIPT') THEN
    completion_correlation:=item_row."dispatchMetadata"->>'completionCorrelation';
    IF completion_correlation IS NULL OR item_row."dispatchedAt" IS NULL
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
       OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
       OR p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
       OR p_details->>'originalSessionId' IS DISTINCT FROM session_row.id
       OR p_details->>'qrIdentity' IS DISTINCT FROM item_row."qrCodeId"
       OR p_device_job_ref IS DISTINCT FROM 'zebra-hv:'||completion_correlation
    THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
    IF p_operation='RECEIPT_CONTEXT' THEN
      RETURN jsonb_build_object('expectedTokenHash',encode(sha256(convert_to(
        'MSCQR['||completion_correlation||':AUTHENTICITY CHECK]','UTF8')),'hex'));
    END IF;
    SELECT pa.id,pa."heartbeatNonce",pa."expiresAt" INTO STRICT receipt_challenge FROM public."PrinterAttestation" pa
    WHERE pa.id=p_details->>'challengeId' AND pa."printerRegistrationId"=p_registration_id
      AND pa.metadata->>'operation'='RECEIPT_CHALLENGE' AND pa.metadata->>'sessionId'=p_details->>'sessionId'
      AND pa.metadata->>'printerId'=printer_row.id AND pa."expiresAt">clock_timestamp();
    IF p_details->>'challengeNonce' IS DISTINCT FROM receipt_challenge."heartbeatNonce"
       OR p_details->>'challengeExpiresAt' IS DISTINCT FROM to_char(receipt_challenge."expiresAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
       OR p_details->>'receiptDigest' IS NULL OR p_details->>'receiptDigest' !~ '^[a-f0-9]{64}$'
       OR p_details->>'observedAt' IS NULL
       OR (p_details->>'observedAt')::timestamptz AT TIME ZONE 'UTC' < item_row."dispatchedAt"
       OR (p_details->>'observedAt')::timestamptz > clock_timestamp()
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    INSERT INTO public."PrinterAttestation"(
      id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
      "signatureValid","trustValid",metadata,"createdAt"
    ) VALUES (gen_random_uuid()::text,p_registration_id,p_details->>'receiptDigest','receipt:'||receipt_challenge.id,
      now_at,receipt_challenge."expiresAt",false,false,jsonb_build_object('operation','RECEIPT_CONSUMED'),now_at)
    ON CONFLICT ("printerRegistrationId","heartbeatNonce") DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'CONNECTOR_SESSION_REPLAY' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      IF item_row."confirmationEvidence"->>'receiptDigest'=p_details->>'receiptDigest' THEN
        RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',true);
      END IF;
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'CONNECTOR_RECEIPT_CONFLICT',audit_actor,jsonb_build_object('attemptId',p_details->>'attemptId'),now_at);
      RETURN jsonb_build_object('conflict',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') OR NOT EXISTS (
      SELECT 1 FROM public."QRCode" q WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED')
    ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    p_operation:='CONFIRM';
  END IF;
  IF p_operation IN ('ACK','CONFIRM','FAIL')
     AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
     AND p_details->>'attemptId' IS DISTINCT FROM item_row."dispatchMetadata"->>'attemptId'
  THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
  IF p_operation IN ('INTENT','ABORT') THEN
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'<>'1'
       OR item_row."dispatchMetadata"->>'attemptId' IS DISTINCT FROM p_details->>'attemptId'
       OR item_row."dispatchMetadata"->>'registrationId' IS DISTINCT FROM p_registration_id
       OR p_details->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
       OR p_details->>'journalState' IS NULL
       OR p_details->>'journalState' NOT IN ('NOT_RESERVED','ATTEMPT_RESERVED')
       OR p_payload_hash !~ '^[a-f0-9]{64}$'
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='INTENT' THEN
      IF execution_state ? 'legacyProfileHash' THEN
        -- Signed HTTP intent is bound to the immutable session on the issued item.
        PERFORM set_config('app.printing_agent_session_id',coalesce(item_row."dispatchMetadata"->>'sessionId',''),true);
        IF execution_state->>'state' IS DISTINCT FROM 'RELEASED'
           OR execution_state->>'legacyActivatedSession' IS DISTINCT FROM item_row."dispatchMetadata"->>'sessionId'
           OR NOT EXISTS (SELECT 1 FROM public."PrinterAgentSession" s
                WHERE s.id=execution_state->>'legacyActivatedSession' AND s."registrationId"=p_registration_id
                  AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
                  AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
                  AND s."selectedPrinterId" IN (printer_row.id,printer_row."nativePrinterId")
                  AND s.metadata->>'printerId'=printer_row.id)
        THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      END IF;
      IF item_row."dispatchMetadata"->>'completionCorrelation' IS NOT NULL
         AND p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'approvedRecoveryPayloadHash'
      THEN RAISE EXCEPTION 'CONNECTOR_ATTEMPT_MISMATCH' USING ERRCODE='42501'; END IF;
      IF execution_state IS NOT NULL AND (execution_state->>'state'<>'RELEASED'
         OR execution_state->>'registrationId' IS DISTINCT FROM p_registration_id
         OR execution_state->>'printerId' IS DISTINCT FROM printer_row.id
         OR item_row."dispatchMetadata"->>'executionGeneration' IS DISTINCT FROM current_generation)
      THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      IF p_details->>'journalState'<>'ATTEMPT_RESERVED' THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      -- A lost response is uncertain: never authorize the same physical attempt twice.
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED' OR item_row."dispatchedAt" IS NOT NULL OR item_row."agentAckedAt" IS NOT NULL
         OR now_at>(item_row."dispatchMetadata"->>'claimExpiresAt')::timestamp
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_EXPIRED' USING ERRCODE='42501'; END IF;
      UPDATE public."PrintItem" SET "dispatchedAt"=now_at,
        "dispatchMetadata"="dispatchMetadata" || jsonb_build_object('intentAt',now_at,
          'journalState','ATTEMPT_RESERVED','payloadHash',p_payload_hash),"updatedAt"=now_at WHERE id=item_row.id;
    ELSE
      IF job_row.status NOT IN ('PENDING','SENT') OR session_row.status<>'ACTIVE'
         OR item_row.state<>'ISSUED'
         OR item_row."agentAckedAt" IS NOT NULL
      THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
      IF item_row."dispatchedAt" IS NULL THEN
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',p_details->>'attemptId',
            'journalState',p_details->>'journalState','reason',left(coalesce(p_details->>'reason','connector_aborted'),500)),
          "updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',p_details,audit_actor,now_at);
      ELSE
        IF item_row."dispatchMetadata"->>'intentAt' IS NULL OR p_details->>'journalState'<>'ATTEMPT_RESERVED'
           OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash'
        THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
        -- A committed intent may precede Windows submission, but abort alone cannot prove that it did.
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"='physical_outcome_unconfirmed',
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'INCIDENT_RAISED','ISSUED','ISSUED',p_details,audit_actor,now_at);
      END IF;
    END IF;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
    VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
      'CONNECTOR_'||p_operation,audit_actor,p_details,now_at);
    RETURN jsonb_build_object('printJobId',job_row.id,'printItemId',item_row.id,
      'operation',p_operation,'idempotent',false,'authorized',p_operation='INTENT');
  END IF;
  IF p_operation='ACK' THEN
    IF item_row.state IN ('AGENT_ACKED','FROZEN') AND nullif(p_device_job_ref,'') IS NOT NULL THEN
      -- The transport ACK comes before Windows submission. Retain the first
      -- spool identity only, once the same attempt reports its real spool ID.
      UPDATE public."PrintItem" SET "deviceJobRef"=p_device_job_ref,
        "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)
          || CASE WHEN p_details ? 'spoolIdentity' THEN jsonb_build_object('spoolIdentity',p_details->'spoolIdentity') ELSE '{}'::jsonb END,
        "updatedAt"=now_at
      WHERE id=item_row.id AND "deviceJobRef" IS NULL
        AND "dispatchMetadata"->>'attemptId'=p_details->>'attemptId'
        AND "dispatchMetadata"->>'sessionId'=p_details->>'sessionId'
        AND "dispatchMetadata"->>'payloadHash'=p_payload_hash;
      IF FOUND THEN RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',false); END IF;
    END IF;
    IF item_row.state IN ('AGENT_ACKED','PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'acknowledged',true,'idempotent',true);
    END IF;
    IF item_row.state<>'ISSUED' THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' AND item_row."dispatchMetadata"->>'intentAt' IS NULL
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_INTENT_REQUIRED' USING ERRCODE='42501'; END IF;
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
      "agentAckedAt"=now_at,"confirmationDeadlineAt"=now_at+interval '10 minutes',
      "deviceJobRef"=nullif(p_device_job_ref,''),
      "dispatchMetadata"=coalesce("dispatchMetadata",'{}'::jsonb)||p_details,"updatedAt"=now_at WHERE id=item_row.id;
  ELSIF p_operation='CONFIRM' THEN
    IF session_row.status='COMPLETED' AND item_row.state NOT IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'confirmed',true,'idempotent',true);
    END IF;
    IF NOT recovering_receipt AND item_row.state<>'AGENT_ACKED' AND NOT (
      item_row.state='FROZEN' AND item_row."agentAckedAt" IS NOT NULL
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
    ) THEN RAISE EXCEPTION 'PRINT_ACK_REQUIRED'; END IF;
    UPDATE public."PrintItem" SET state='PRINT_CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
      "printConfirmedAt"=now_at,"confirmationEvidence"=p_details,
      "deviceJobRef"=coalesce(nullif(p_device_job_ref,''),"deviceJobRef"),"failureReason"=NULL,"updatedAt"=now_at
      WHERE id=item_row.id;
    UPDATE public."QRCode" q SET "customerVerifiableAt"=now_at,"updatedAt"=now_at
      WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status='ACTIVATED'
        AND q."customerVerifiableAt" IS NULL AND q."issuanceMode"='GOVERNED_PRINT'
        AND q."tokenHash" IS NOT NULL AND q."tokenNonce" IS NOT NULL
        AND q."tokenExpiresAt">now_at AND EXISTS (SELECT 1 FROM public."Batch" b
        WHERE b.id=job_row."batchId" AND b."manufacturerId"=job_row."manufacturerId"
          AND b."licenseeId"=q."licenseeId"
          AND b."lifecycleState" NOT IN ('VOIDED','FAILED'));
    GET DIAGNOSTICS activated_count=ROW_COUNT;
    UPDATE public."QRCode" q SET status='PRINTED',"printedAt"=now_at,"printedByUserId"=audit_actor,
      "updatedAt"=now_at WHERE q.id=item_row."qrCodeId" AND q."printJobId"=job_row.id
        AND q."batchId"=job_row."batchId" AND q.status IN ('ACTIVATED','ALLOCATED','PRINTED');
    IF activated_count=1 THEN
      INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
        'AUTOMATIC_ACTIVATION',NULL,jsonb_build_object('printItemId',item_row.id,
          'printSessionId',session_row.id,'confirmedAt',now_at,'source','SIGNED_CONNECTOR_CONFIRM',
          'attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
    END IF;
    UPDATE public."PrintSession" SET "confirmedItems"="confirmedItems"+1,"updatedAt"=now_at
      WHERE id=session_row.id;
    SELECT count(*) INTO remaining FROM public."PrintItem" pi
      WHERE pi."printSessionId"=session_row.id AND pi.state NOT IN ('PRINT_CONFIRMED','CLOSED');
    IF remaining=0 THEN
      UPDATE public."PrintSession" SET status='COMPLETED',"failedReason"=NULL,
        "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status='CONFIRMED',"pipelineState"='PRINT_CONFIRMED',
        "failureReason"=NULL,"confirmedAt"=now_at,"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED',"printedAt"=now_at,"updatedAt"=now_at
        WHERE id=job_row."batchId" AND "lifecycleState"='PRINT_ACKNOWLEDGED';
    ELSIF session_row.status='PAUSED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      IF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id AND pi.state='FAILED') THEN
        UPDATE public."PrintSession" SET status='FAILED',"completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        -- No physical outcome remains open; the operator may explicitly resume reserved work.
        UPDATE public."PrintJob" SET "pipelineState"='PAUSED',"failureReason"=NULL,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    ELSIF session_row.status='STOPPED' AND NOT EXISTS (
      SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')
    ) THEN
      UPDATE public."PrintJob" SET "pipelineState"='STOPPED',"updatedAt"=now_at WHERE id=job_row.id;
    END IF;
  ELSE
    IF p_operation='FAIL' AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
       AND (item_row."dispatchMetadata"->>'intentAt' IS NULL
         OR p_payload_hash IS DISTINCT FROM item_row."dispatchMetadata"->>'payloadHash')
    THEN RAISE EXCEPTION 'CONNECTOR_DISPATCH_EVIDENCE_DENIED' USING ERRCODE='42501'; END IF;
    IF item_row.state IN ('FAILED','FROZEN') THEN
      RETURN jsonb_build_object('printItemId',item_row.id,'failed',true,'idempotent',true);
    END IF;
    IF item_row.state NOT IN ('ISSUED','AGENT_ACKED') THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    IF p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN
      UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=item_row.id;
      UPDATE public."PrintSession" SET status=CASE WHEN session_row.status='STOPPED' THEN 'STOPPED'::public."PrintSessionStatus" ELSE 'PAUSED'::public."PrintSessionStatus" END,
        "failedReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=session_row.id;
      UPDATE public."PrintJob" SET status=CASE WHEN job_row.status='STOPPED' THEN 'STOPPED'::public."PrintJobStatus" ELSE 'PAUSED'::public."PrintJobStatus" END,
        "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=now_at WHERE id=job_row.id;
    ELSE
      UPDATE public."PrintItem" SET state='FAILED',"pipelineState"='FAILED',"failedAt"=now_at,
        "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"updatedAt"=now_at
        WHERE id=item_row.id;
      IF session_row.status='STOPPED' THEN
        UPDATE public."PrintJob" SET "pipelineState"=CASE WHEN EXISTS (
            SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
              AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN'))
            THEN 'NEEDS_OPERATOR_ACTION'::public."PrintPipelineState" ELSE 'STOPPED'::public."PrintPipelineState" END,
          "updatedAt"=now_at WHERE id=job_row.id;
      ELSIF EXISTS (SELECT 1 FROM public."PrintItem" pi WHERE pi."printSessionId"=session_row.id
        AND pi.state IN ('ISSUED','AGENT_ACKED','FROZEN')) THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",left(coalesce(p_details->>'reason','connector_failure'),500)),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",left(coalesce(p_details->>'reason','connector_failure'),500)),"updatedAt"=now_at WHERE id=job_row.id;
      ELSE
        UPDATE public."PrintSession" SET status='FAILED',"failedReason"=left(coalesce(p_details->>'reason','connector_failure'),500),
          "completedAt"=now_at,"updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='FAILED',"pipelineState"='FAILED',
          "failureReason"=left(coalesce(p_details->>'reason','connector_failure'),500),"completedAt"=now_at,"updatedAt"=now_at WHERE id=job_row.id;
      END IF;
    END IF;
  END IF;
  INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
  VALUES(gen_random_uuid()::text,item_row.id,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'INCIDENT_RAISED' ELSE 'FAILED' END END::public."PrintItemEventType",
    item_row.state,
    CASE p_operation WHEN 'ACK' THEN 'AGENT_ACKED' WHEN 'CONFIRM' THEN 'PRINT_CONFIRMED' ELSE CASE WHEN p_details->>'outcomeIndeterminate'='true' OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1' THEN 'FROZEN' ELSE 'FAILED' END END::public."PrintItemState",
    p_details,audit_actor,now_at);
  INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
  VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
    'CONNECTOR_'||p_operation,audit_actor,
    jsonb_build_object('registrationId',p_registration_id,'printerId',p_printer_id,'deviceJobRef',p_device_job_ref),now_at);
  IF recovering_receipt THEN RETURN jsonb_build_object('committedReceiptDigest',p_details->>'receiptDigest','idempotent',false); END IF;
  RETURN jsonb_build_object('printJobId',job_row.id,'printSessionId',session_row.id,
    'printItemId',item_row.id,'operation',p_operation,'idempotent',false,
    'remainingToPrint',CASE WHEN p_operation='CONFIRM' THEN remaining ELSE NULL END);
END
$function$;
-- Read-only manufacturer run summary. Lifecycle mutation guards remain in printingLifecycle.sql.
-- Read-only manufacturer run summary. Lifecycle mutation guards remain in printingLifecycle.sql.
CREATE OR REPLACE FUNCTION app_rls.printing_run_projection(
  p_capability text,p_purpose text,p_request_id text,p_operation text,p_subject_id text,p_options jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $function$
DECLARE
  result jsonb;
  recovery_only boolean:=p_operation='JOB_LIST' AND p_options->'recovery'='true'::jsonb;
  actor_role text;
  actor_id text;
  target_job_id text;
  run_ids jsonb;
  batch_ids jsonb;
  scoped_rows jsonb;
  run_summaries jsonb;
BEGIN
  IF p_operation NOT IN ('JOB','JOB_LIST') OR p_purpose<>'printing-readiness' THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_operation='JOB' THEN
    result:=app_rls.printing_readiness(p_capability,p_purpose,p_request_id,p_operation,p_subject_id,p_options);
    actor_role:=current_setting('app.printing_role',true);
    actor_id:=current_setting('app.printing_user_id',true);
  ELSE
    SELECT binding.role,binding."userId" INTO STRICT actor_role,actor_id
      FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL) binding;
    IF actor_role<>'MANUFACTURER_ADMIN' THEN
      IF recovery_only THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
      RETURN app_rls.printing_readiness(p_capability,p_purpose,p_request_id,p_operation,p_subject_id,p_options);
    END IF;
  END IF;
  target_job_id:=CASE WHEN p_operation='JOB' THEN p_subject_id END;
  IF actor_role='MANUFACTURER_ADMIN' THEN
    SELECT coalesce(jsonb_agg(scoped.id),'[]'::jsonb),
      coalesce(jsonb_agg(DISTINCT scoped."batchId"),'[]'::jsonb),
      coalesce(jsonb_agg(to_jsonb(scoped) ORDER BY scoped."createdAt" DESC,scoped.id DESC),'[]'::jsonb)
      INTO run_ids,batch_ids,scoped_rows FROM (
      SELECT j.id,j."jobNumber",j."batchId",j."manufacturerId",j."printerId",
        j.status,j."printMode",j."pipelineState",j.quantity,j."itemCount",
        j."rangeStart",j."rangeEnd",j."sentAt",j."completedAt",j."failureReason",
        j."reprintOfJobId",j."approvedByUserId",j."reprintReason",j."confirmedAt",
        j."createdAt",j."updatedAt"
      FROM public."PrintJob" j
      JOIN public."Batch" b ON b.id=j."batchId"
      JOIN public."Licensee" l ON l.id=b."licenseeId"
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE j."manufacturerId"=actor_id AND b."manufacturerId"=actor_id
        AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
        AND (nullif(p_options->>'licenseeId','') IS NULL OR b."licenseeId"=p_options->>'licenseeId')
        AND (target_job_id IS NULL OR j.id=target_job_id)
        AND (NOT coalesce(recovery_only,false) OR (
          (nullif(p_options->>'printerId','') IS NULL OR j."printerId"=p_options->>'printerId')
          AND (nullif(p_options->>'jobId','') IS NOT NULL AND j.id=p_options->>'jobId'
            OR nullif(p_options->>'jobId','') IS NULL AND
              (j.status IN ('PENDING','SENT','PAUSED','STOPPED','FAILED','PARTIALLY_COMPLETED')
                OR j."pipelineState"='NEEDS_OPERATOR_ACTION'))
          AND (nullif(p_options->>'beforeAt','') IS NULL OR
            (j."createdAt",j.id)<((p_options->>'beforeAt')::timestamptz AT TIME ZONE 'UTC',p_options->>'beforeId'))))
        AND (nullif(p_options->>'batchId','') IS NULL OR b.id=p_options->>'batchId')
        AND EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor_id AND ml."licenseeId"=b."licenseeId")
      ORDER BY j."createdAt" DESC,j.id DESC
      LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,100),1),
        CASE WHEN recovery_only THEN 21 ELSE 500 END)
    ) scoped;
    IF p_operation='JOB' AND run_ids='[]'::jsonb THEN
      RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    PERFORM set_config('app.printing_run_projection_job_ids',run_ids::text,true),
      set_config('app.printing_run_projection_batch_ids',batch_ids::text,true),
      set_config('app.printing_operation','printing-manufacturer-run-projection',true);
    WITH candidates AS (
      SELECT j.id,j."jobNumber",j."batchId",j."printerId",j.status,j."pipelineState",j.quantity,
        j."rangeStart",j."rangeEnd",j."failureReason",j."completedAt",j."sentAt",j."confirmedAt",j."itemCount",
        b."lifecycleState",b."releasedAt",b."suspendedAt",b."licenseeId",
        ps.id AS session_id,ps.status AS session_status,ps."completedAt" AS session_completed,
        ps."printerRegistrationId" AS recovery_registration_id,
        ps."totalItems",ps."issuedItems",ps."confirmedItems",ps."frozenItems",
        pr.name AS printer_name, creation.actor_id, actor_user.name AS actor_name,
        CASE WHEN j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION' THEN (
          SELECT CASE WHEN sc.value->>'state'='RELEASED' AND sc.value->>'coverageVersion'='1' AND sc.value->>'activatedAt' IS NOT NULL
            AND (sc.value->'clearedJobs') ? j.id THEN CASE WHEN (sc.value->'boundedRecoveredJobs') ? j.id THEN 'BOUNDED_ACTIVATED' ELSE 'VERIFIED' END
            WHEN sc.value->>'jobId'=j.id AND sc.value->>'state'='LEGACY_RELEASED' THEN 'ACTIVATION_PENDING'
            WHEN sc.value->>'jobId'=j.id THEN 'VERIFICATION_PENDING' END
          FROM public."SystemCheckpoint" sc
          WHERE sc.key='connector-execution:'||ps."printerRegistrationId" AND sc.value->>'printerId'=j."printerId"
        ) END AS positive_execution_safety,
        CASE WHEN j.status='STOPPED' AND EXISTS (
          SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=j.id AND e."batchId"=j."batchId"
            AND e."eventType"='PRINT_TERMINAL_RECONCILED' AND e.metadata->>'printerId'=j."printerId"
            AND e.metadata->>'registrationId'=ps."printerRegistrationId"
        ) THEN 'TERMINAL_RECONCILED' END AS terminal_execution_safety
      FROM public."PrintJob" j
      JOIN public."Batch" b ON b.id=j."batchId"
      LEFT JOIN public."PrintSession" ps ON ps."printJobId"=j.id AND ps."batchId"=b.id AND ps."manufacturerId"=j."manufacturerId"
      LEFT JOIN public."Printer" pr ON pr.id=j."printerId" AND pr."licenseeId"=b."licenseeId"
      LEFT JOIN LATERAL (
        SELECT min(a."userId") AS actor_id FROM public."AuditLog" a
        WHERE a."entityType"='PrintJob' AND a."entityId"=j.id
          AND a.action='PRINT_JOB_CREATED' AND a."licenseeId"=b."licenseeId"
        HAVING count(DISTINCT a."userId")=1
      ) creation ON true
      LEFT JOIN public."User" actor_user ON actor_user.id=creation.actor_id
        AND actor_user.id=current_setting('app.printing_user_id',true)
      WHERE j.id IN (SELECT jsonb_array_elements_text(run_ids))
    ), facts AS (
      SELECT j.*, counts.*,
        counts.item_count=j.quantity AND counts.classified_count=j.quantity AS complete
      FROM candidates j
      CROSS JOIN LATERAL (
        SELECT count(*) AS item_count,count(bucket) AS classified_count,
          count(*) FILTER (WHERE bucket='confirmed') AS confirmed,
          count(*) FILTER (WHERE bucket='pending') AS pending,
          count(*) FILTER (WHERE bucket='failed') AS failed,
          count(*) FILTER (WHERE bucket='uncertain') AS uncertain,
          count(*) FILTER (WHERE bucket='cancelled') AS cancelled,
          count(*) FILTER (WHERE bucket='cancelled' AND qr_blocked) AS retired,
          count(*) FILTER (WHERE bucket='uncertain' AND evidence_without_reference) AS lacking_reference,
          count(DISTINCT display_code) AS distinct_serials,
          min(display_code) AS first_serial,max(display_code) AS last_serial,
          count(serial_number) AS numeric_count,
          count(DISTINCT serial_prefix) AS prefix_count,
          min(length(display_code))=max(length(display_code)) AS same_serial_width,
          max(serial_number)-min(serial_number)+1 AS numeric_span,
          coalesce(bool_or(resume_fence),false) AS resume_fence,
          coalesce(bool_or(abandon_fence),false) AS abandon_fence,
          count(*) FILTER (WHERE safe_stopped) AS safe_stopped_count
        FROM (
          SELECT q.status='BLOCKED' AS qr_blocked,
          (evidence.present AND nullif(btrim(pi."deviceJobRef"),'') IS NULL) AS evidence_without_reference,
          CASE
            WHEN pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL THEN 'confirmed'
            WHEN pi."printConfirmedAt" IS NOT NULL OR pi.state IN ('PRINT_CONFIRMED','CLOSED') THEN NULL
            WHEN pi."failureReason"='historical_physical_outcome_unknown_qr_retired' AND q.status='BLOCKED'
              AND q."printJobId"=j.id AND pi.state='CANCELLED' THEN 'cancelled'
            WHEN pi.state='FROZEN' OR pi."pipelineState"='NEEDS_OPERATOR_ACTION'
              OR (pi.state IN ('ISSUED','AGENT_ACKED') AND
                (j."pipelineState"='NEEDS_OPERATOR_ACTION' OR j.session_status IN ('FAILED','STOPPED','CANCELLED')
                  OR pi."confirmationDeadlineAt"<transaction_timestamp()))
              OR (pi.state IN ('FAILED','CANCELLED') AND evidence.present) THEN 'uncertain'
            WHEN pi.state IN ('RESERVED','ISSUED','AGENT_ACKED') THEN 'pending'
            WHEN pi.state='FAILED' THEN 'failed'
            WHEN pi.state='CANCELLED' THEN 'cancelled'
          END AS bucket,
          nullif(q."displayCode",'') AS display_code,
          substring(q."displayCode" from '^(.*[^0-9])[0-9]{1,18}$') AS serial_prefix,
          substring(q."displayCode" from '^.*[^0-9]([0-9]{1,18})$')::numeric AS serial_number,
          pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') AS resume_fence,
          (pi.state IN ('ISSUED','AGENT_ACKED','PRINT_CONFIRMED','CLOSED','FROZEN')
            OR pi."printConfirmedAt" IS NOT NULL OR evidence.present) AS abandon_fence,
          (pi.state='CANCELLED' AND pi."pipelineState"='STOPPED' AND pi."attemptCount"=0
            AND pi."currentRenderTokenHash" IS NULL AND NOT evidence.present
            AND pi."confirmationDeadlineAt" IS NULL AND pi."printConfirmedAt" IS NULL
            AND pi."closedAt" IS NULL AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
            AND q."printJobId"=j.id AND q."licenseeId"=j."licenseeId" AND q.status='ACTIVATED' AND pi.code=q.code
            AND q."printedAt" IS NULL AND q."scannedAt" IS NULL AND q."scanCount"=0
            AND q."tokenNonce" IS NOT NULL AND q."tokenIssuedAt" IS NOT NULL
            AND q."tokenHash" IS NOT NULL AND q."tokenExpiresAt">clock_timestamp()
            AND NOT EXISTS (SELECT 1 FROM public."PrintItemEvent" e WHERE e."printItemId"=pi.id)) AS safe_stopped
          FROM public."PrintItem" pi
          LEFT JOIN public."QRCode" q ON q.id=pi."qrCodeId" AND q."batchId"=j."batchId" AND q."licenseeId"=j."licenseeId"
          CROSS JOIN LATERAL (
            SELECT (pi."issuedAt" IS NOT NULL OR pi."dispatchedAt" IS NOT NULL
              OR pi."agentAckedAt" IS NOT NULL OR pi."deviceJobRef" IS NOT NULL
              OR coalesce(pi."dispatchMetadata",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb)
              OR coalesce(pi."confirmationEvidence",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb)) AS present
          ) evidence
          WHERE pi."printSessionId"=j.session_id
        ) items
      ) counts
    )
    SELECT coalesce(jsonb_object_agg(id,jsonb_build_object(
      'jobId',id,'jobNumber',"jobNumber",'batchId',"batchId",'requestedCount',quantity,
      'confirmedCount',CASE WHEN complete THEN confirmed END,'pendingCount',CASE WHEN complete THEN pending END,
      'failedCount',CASE WHEN complete THEN failed END,'uncertainCount',CASE WHEN complete THEN uncertain END,
      'cancelledOrRetiredCount',CASE WHEN complete THEN cancelled END,
      'cancelledCount',CASE WHEN complete THEN cancelled-retired END,
      'retiredCount',CASE WHEN complete THEN retired END,
      'serialRange',CASE
        WHEN item_count<>quantity OR distinct_serials<>quantity THEN jsonb_build_object('startCode',NULL,'endCode',NULL)
        WHEN quantity=1 THEN jsonb_build_object('startCode',first_serial,'endCode',last_serial,'kind','singleton')
        WHEN numeric_count=quantity AND prefix_count=1 AND same_serial_width AND numeric_span=quantity
          THEN jsonb_build_object('startCode',first_serial,'endCode',last_serial,'kind','contiguous')
        ELSE jsonb_build_object('startCode',NULL,'endCode',NULL,'kind','sparse') END,
      'printer',CASE WHEN "printerId" IS NOT NULL THEN jsonb_build_object('id',"printerId",'name',printer_name) END,
      'operator',CASE WHEN facts.actor_id IS NOT NULL THEN jsonb_build_object('id',facts.actor_id,'name',actor_name) END,
      'operationalStatus',CASE WHEN "pipelineState"='NEEDS_OPERATOR_ACTION' OR uncertain>0 THEN 'NEEDS_OPERATOR_ACTION' ELSE status::text END,
      'executionSafety',coalesce(positive_execution_safety,terminal_execution_safety),
      'recoveryReason',CASE
        WHEN "failureReason"='historical_physical_outcome_unknown_qr_retired' THEN 'QR retired. Historical physical output remains unknown.'
        WHEN "pipelineState"='NEEDS_OPERATOR_ACTION' OR uncertain>0 THEN 'The outcome of a previous print attempt is unresolved.'
        WHEN NOT complete THEN 'Some historical print item details are unavailable.'
      END,
      'allowedActions',to_jsonb(array_remove(ARRAY[
        CASE WHEN complete AND status IN ('PENDING','SENT') AND session_status='ACTIVE' THEN 'pause' END,
        CASE WHEN complete AND status='PAUSED' AND session_status IN ('PAUSED','RESUME_PENDING')
          AND "pipelineState"<>'NEEDS_OPERATOR_ACTION' AND uncertain=0 AND NOT resume_fence THEN 'resume' END,
        CASE WHEN session_id IS NOT NULL AND status IN ('PENDING','SENT','PAUSED') THEN 'stop' END,
        CASE WHEN complete AND status='FAILED' AND "pipelineState"<>'NEEDS_OPERATOR_ACTION'
          AND uncertain=0 AND NOT abandon_fence THEN 'abandon' END,
        CASE WHEN session_id IS NOT NULL
          AND "releasedAt" IS NULL AND "suspendedAt" IS NULL AND "lifecycleState"<>'RELEASED'
          AND NOT EXISTS (SELECT 1 FROM public."PrintReissueRequest" r WHERE r."originalPrintJobId"=facts.id AND r.status IN ('PENDING','APPROVED'))
          -- Request creation and execution have different guards. Execution still verifies label reuse.
          AND (status IN ('FAILED','PARTIALLY_COMPLETED','CONFIRMED')
            OR (status='STOPPED' AND "pipelineState"='STOPPED' AND session_status='STOPPED'
              AND "completedAt" IS NOT NULL AND session_completed IS NOT NULL AND "sentAt" IS NULL AND "confirmedAt" IS NULL
              AND "issuedItems"=0 AND "confirmedItems"=0 AND "frozenItems"=0 AND "itemCount"=quantity
              AND "totalItems"=quantity AND safe_stopped_count=quantity
              AND "lifecycleState" IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED')
              AND NOT EXISTS (SELECT 1 FROM public."PrintJobChunk" c WHERE c."printJobId"=facts.id OR c."printSessionId"=facts.session_id)
              AND NOT EXISTS (SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=facts.id)
              AND NOT EXISTS (SELECT 1 FROM public."PrintJob" other
                JOIN public."PrintSession" other_session ON other_session."printJobId"=other.id
                WHERE other."batchId"=facts."batchId" AND other.id<>facts.id
                  AND other.status IN ('PENDING','SENT','PAUSED')
                  AND other_session.status IN ('ACTIVE','PAUSED','RESUME_PENDING'))))
          THEN 'requestReissue' END
      ]::text[],NULL)),
      'complete',complete
    ) || CASE WHEN recovery_only THEN jsonb_build_object(
      'sessionStatus',session_status,
      'recoveryRegistrationId',recovery_registration_id,
      'licenseeId',"licenseeId",
      'protectedCount',CASE WHEN complete THEN uncertain END,
      'missingExecutionReferenceCount',CASE WHEN complete THEN lacking_reference END,
      'reissueReasonCode',CASE
        WHEN status<>'STOPPED' THEN NULL
        WHEN "releasedAt" IS NOT NULL OR "suspendedAt" IS NOT NULL OR "lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED')
          THEN 'BATCH_NOT_ELIGIBLE'
        WHEN "pipelineState"='NEEDS_OPERATOR_ACTION' THEN 'EXECUTION_UNRESOLVED'
        WHEN safe_stopped_count<>quantity OR NOT complete THEN 'ORIGINAL_IDENTITIES_NOT_PROVEN_REUSABLE'
        WHEN EXISTS (SELECT 1 FROM public."PrintReissueRequest" r WHERE r."originalPrintJobId"=facts.id AND r.status IN ('PENDING','APPROVED'))
          THEN 'REQUEST_ALREADY_EXISTS'
      END,
      'requests',(SELECT coalesce(jsonb_agg(request),'[]'::jsonb)
        FROM (SELECT r.id,r.status,r."targetApproverRole" FROM public."PrintReissueRequest" r
          WHERE r."originalPrintJobId"=facts.id AND r."licenseeId"=facts."licenseeId"
          ORDER BY r."createdAt" DESC,r.id DESC LIMIT 25) request)
    ) ELSE '{}'::jsonb END),'{}'::jsonb) INTO run_summaries FROM facts;
    PERFORM set_config('app.printing_operation','printing-readiness',true),
      set_config('app.printing_run_projection_job_ids','[]',true),
      set_config('app.printing_run_projection_batch_ids','[]',true);
  END IF;

  IF run_summaries IS NULL THEN RETURN result; END IF;
  IF p_operation='JOB' THEN
    RETURN jsonb_set(result,'{job,runSummary}',run_summaries->target_job_id,true);
  END IF;
  IF recovery_only THEN
    RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
      'recoveryProjectionVersion',1,'id',row_data->'id','jobNumber',row_data->'jobNumber',
      'status',row_data->'status','pipelineState',row_data->'pipelineState','printMode',row_data->'printMode',
      'quantity',row_data->'quantity','createdAt',(row_data->>'createdAt')||'Z','updatedAt',(row_data->>'updatedAt')||'Z',
      'recoveryPrinterId',row_data->'printerId','recoveryRegistrationId',summary->'recoveryRegistrationId',
      'recoveryRequests',summary->'requests','protectedCount',summary->'protectedCount',
      'missingExecutionReferenceCount',summary->'missingExecutionReferenceCount','reissueReasonCode',summary->'reissueReasonCode',
      'session',CASE WHEN summary->>'sessionStatus' IS NOT NULL THEN jsonb_build_object('status',summary->'sessionStatus') END,
      'batch',jsonb_build_object('id',row_data->'batchId','licenseeId',summary->'licenseeId'),
      'runSummary',summary-'recoveryRegistrationId'-'requests'-'licenseeId'-'protectedCount'-'sessionStatus'-'missingExecutionReferenceCount'-'reissueReasonCode'
    ) ORDER BY ordinal),'[]'::jsonb)
    FROM jsonb_array_elements(scoped_rows) WITH ORDINALITY rows(row_data,ordinal)
    CROSS JOIN LATERAL (SELECT run_summaries->(row_data->>'id') AS summary) projection);
  END IF;
  RETURN (SELECT coalesce(jsonb_agg(row_data||jsonb_build_object('runSummary',run_summaries->(row_data->>'id'))
    ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(scoped_rows) WITH ORDINALITY rows(row_data,ordinal)
    WHERE run_ids ? (row_data->>'id'));
END
$function$;

CREATE OR REPLACE FUNCTION app_rls.printing_maintenance_gate(p_scope text, p_operation text, p_actor text, p_details jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE checkpoint_key text; current_value jsonb;
BEGIN
  IF session_user NOT IN ('mscqr_rls_cert_app','mscqr_rls_cert_worker')
     OR p_operation NOT IN ('CHECK','REQUEST','STATUS','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') OR length(coalesce(p_scope,'')) NOT BETWEEN 1 AND 2048
     OR (p_operation IN ('REQUEST','LEASE','COMPLETE','ABORT','AUTHORIZE','CONSUME','VERIFY','RELEASE','HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') AND nullif(p_actor,'') IS NULL)
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
  checkpoint_key:='connector-maintenance:'||encode(sha256(convert_to(p_scope,'UTF8')),'hex');
  PERFORM set_config('app.printing_maintenance_key',checkpoint_key,true);
  PERFORM pg_advisory_xact_lock(hashtextextended(checkpoint_key,0));
  INSERT INTO public."SystemCheckpoint"(key,value,"createdAt","updatedAt")
    VALUES(checkpoint_key,jsonb_build_object('state','ACTIVE','scope',p_scope),clock_timestamp(),clock_timestamp())
    ON CONFLICT(key) DO NOTHING;
  SELECT value INTO STRICT current_value FROM public."SystemCheckpoint" WHERE key=checkpoint_key FOR UPDATE;
  IF current_value->>'scope' IS DISTINCT FROM p_scope OR
     coalesce(current_value->>'state','') NOT IN ('ACTIVE','DISPATCH_FENCED')
  THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_STATE_INVALID' USING ERRCODE='55000'; END IF;
  IF p_operation IN ('HOLD_REQUEST','HOLD_READY','HOLD_RELEASE') THEN
    IF p_operation='HOLD_RELEASE' AND current_value->>'state'='ACTIVE'
       AND current_value->'history'->(-1)->'hold'->'binding'=p_details->'binding'
    THEN RETURN jsonb_build_object('idempotent',true,'released',true,'dispatchFenced',false); END IF;
    IF p_operation='HOLD_REQUEST' AND current_value->>'state'='ACTIVE' THEN
      IF EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(current_value->'history','[]'::jsonb)) record
        WHERE record->'hold'->'binding'->>'attemptId'=p_details->'binding'->>'attemptId')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
        'requestId',p_details->>'requestId','requestedAt',clock_timestamp(),
        'hold',jsonb_build_object('binding',p_details->'binding'));
    ELSE
      IF current_value->>'state' IS DISTINCT FROM 'DISPATCH_FENCED' OR current_value ? 'upgrade'
         OR current_value->'hold'->'binding' IS DISTINCT FROM p_details->'binding'
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='HOLD_REQUEST' THEN
        RETURN jsonb_build_object('idempotent',true,'dispatchFenced',true);
      ELSIF p_operation='HOLD_READY' THEN
        IF current_value->'hold'->>'workDigest'=p_details->>'workDigest' AND
           current_value->'hold'->>'journalSha256'=p_details->>'journalSha256'
        THEN RETURN jsonb_build_object('idempotent',true,'ready',true,'dispatchFenced',true); END IF;
        IF current_value->'hold' ? 'workDigest'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=jsonb_set(current_value,'{hold}',current_value->'hold'||jsonb_build_object(
          'workDigest',p_details->>'workDigest','journalSha256',p_details->>'journalSha256'));
      ELSE
        IF current_value->'hold'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest'
           OR current_value->'hold'->>'journalSha256' IS DISTINCT FROM p_details->>'journalSha256'
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_WORK_CHANGED' USING ERRCODE='55000'; END IF;
        current_value:=(current_value-'hold'-'requestId'-'requestedBy'-'requestedAt')||jsonb_build_object(
          'state','ACTIVE','history',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array(
            jsonb_build_object('hold',current_value->'hold','releasedBy',p_actor,'releasedAt',clock_timestamp())));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('idempotent',false,'released',p_operation='HOLD_RELEASE',
      'ready',p_operation='HOLD_READY','dispatchFenced',current_value->>'state'='DISPATCH_FENCED');
  END IF;
  IF current_value ? 'hold' AND p_operation IN ('REQUEST','AUTHORIZE','CONSUME','VERIFY','RELEASE')
  THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
  IF p_operation='REQUEST' AND current_value->>'state'='ACTIVE' THEN
    current_value:=current_value||jsonb_build_object('state','DISPATCH_FENCED','requestedBy',p_actor,
      'requestId',p_details->>'requestId','requestedAt',clock_timestamp());
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('CHECK','LEASE') AND current_value->>'state'<>'ACTIVE'
  THEN RAISE EXCEPTION 'CONNECTOR_MAINTENANCE_FENCED' USING ERRCODE='55000'; END IF;
  -- The checkpoint row serializes diagnostic leases with automatic claims and
  -- dispatch reservations on this physical printer. An expired client request
  -- is still ambiguous; only a confirmed diagnostic releases its evidence.
  IF p_operation IN ('CHECK','LEASE') AND nullif(p_details->>'printerId','') IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM jsonb_each(coalesce(current_value->'diagnostics','{}'::jsonb)) lease
      WHERE (lease.value->>'printerId'=p_details->>'printerId' OR lease.value->>'printerId' IS NULL)
        AND lease.value->>'state' IS DISTINCT FROM 'CONFIRMED'
        AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'
        AND NOT coalesce(lease.key=p_details->>'diagnosticRequestId' AND
          lease.value->>'printerId'=p_details->>'printerId' AND lease.value->>'state'='ACCEPTED',false))
    THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    -- Local diagnostics have a separate durable record on Printer. A connector
    -- ACK is transport evidence, not physical confirmation, and must not let
    -- the next automatic chunk use the same printer before reconciliation.
    IF p_operation='CHECK' AND EXISTS (
      SELECT 1 FROM public."Printer" p
      WHERE p.id=p_details->>'printerId'
        AND p.metadata->'pendingLocalAgentTestLabel' IS NOT NULL
        AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')
        AND (p.metadata->'pendingLocalAgentTestLabel' ? 'claimedAt' OR
          p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    ) THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
  END IF;
  IF p_operation IN ('LEASE','COMPLETE','ABORT') THEN
    IF coalesce(p_details->>'requestId','') !~* '^[0-9a-f-]{36}$'
    THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='LEASE' THEN
      -- A reservation permanently blocks replay of that request, not a fresh,
      -- separately authorized diagnostic intent. All unresolved reservations
      -- remain in the maintenance inventory and require signed reconciliation.
      IF coalesce(current_value->'diagnostics','{}'::jsonb) ? (p_details->>'requestId')
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      IF nullif(p_details->>'printerId','') IS NULL OR EXISTS (
        SELECT 1 FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=p_details->>'printerId' AND (
          pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR
          (pi."printConfirmedAt" IS NULL AND (pi."dispatchedAt" IS NOT NULL OR
            pi."agentAckedAt" IS NOT NULL OR nullif(pi."dispatchMetadata"->>'transportReference','') IS NOT NULL))))
      THEN RAISE EXCEPTION 'DIAGNOSTIC_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      current_value:=jsonb_set(current_value,'{diagnostics}',coalesce(current_value->'diagnostics','{}'::jsonb)||
        jsonb_build_object(p_details->>'requestId',jsonb_build_object('state','ACCEPTED','actor',p_actor,
          'printerId',p_details->>'printerId','acceptedAt',clock_timestamp())),true);
    ELSE
      IF current_value->'diagnostics'->(p_details->>'requestId')->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'printerId' IS DISTINCT FROM p_details->>'printerId' OR
         current_value->'diagnostics'->(p_details->>'requestId')->>'state' IS DISTINCT FROM 'ACCEPTED' OR
         (p_operation='COMPLETE' AND (p_details->>'outcome' IS DISTINCT FROM 'confirmed' OR nullif(p_details->>'deviceJobRef','') IS NULL)) OR
         (p_operation='ABORT' AND (p_details->>'outcome' IS DISTINCT FROM 'pre_dispatch_rejected' OR
           length(btrim(coalesce(p_details->>'reason',''))) NOT BETWEEN 1 AND 500))
      THEN RAISE EXCEPTION 'PRINTING_MAINTENANCE_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_set(current_value,ARRAY['diagnostics',p_details->>'requestId'],
        current_value->'diagnostics'->(p_details->>'requestId')||CASE WHEN p_operation='COMPLETE' THEN jsonb_build_object(
          'state','CONFIRMED','deviceJobRef',p_details->>'deviceJobRef','confirmedAt',clock_timestamp()) ELSE jsonb_build_object(
          'state','REJECTED_PRE_DISPATCH','reason',p_details->>'reason','rejectedAt',clock_timestamp()) END,false);
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
  END IF;
  IF p_operation IN ('AUTHORIZE','CONSUME','VERIFY','RELEASE') THEN
    IF current_value->>'state'<>'DISPATCH_FENCED' OR
       p_details->'binding'->>'fenceRequestId' IS DISTINCT FROM current_value->>'requestId'
    THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
    IF p_operation='AUTHORIZE' THEN
      -- A lost HTTP response may retry the same signed evidence and token.
      -- A consumed token or different evidence must never be reissued.
      IF current_value->'upgrade'->>'state'='AUTHORIZED' AND
         current_value->'upgrade'->>'actor'=p_actor AND
         current_value->'upgrade'->>'tokenHash'=p_details->>'tokenHash' AND
         current_value->'upgrade'->'binding'=p_details->'binding' AND
         current_value->'upgrade'->'evidence'=p_details->'evidence' AND
         (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp()
      THEN RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true); END IF;
      IF coalesce(p_details->>'tokenHash','') !~ '^[a-f0-9]{64}$' OR
         (current_value ? 'upgrade' AND (
           current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
           (current_value->'upgrade'->>'expiresAt')::timestamptz>clock_timestamp() OR
           coalesce((p_details->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<=(current_value->'upgrade'->>'expiresAt')::timestamptz))
      THEN RAISE EXCEPTION 'MAINTENANCE_ATTEMPT_ALREADY_EXISTS' USING ERRCODE='55000'; END IF;
      IF current_value ? 'upgrade' THEN
        current_value:=jsonb_set(current_value,'{history}',coalesce(current_value->'history','[]'::jsonb)||jsonb_build_array((current_value->'upgrade')-'tokenHash'));
      END IF;
      current_value:=current_value||jsonb_build_object('upgrade',p_details||jsonb_build_object(
        'state','AUTHORIZED','actor',p_actor,'authorizedAt',clock_timestamp()));
    ELSIF p_operation='RELEASE' THEN
      IF current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         coalesce(p_details->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$' OR
         coalesce((p_details->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         p_details->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         jsonb_path_exists(p_details->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory" && @.sha256 like_regex "^[a-f0-9]{64}$")') IS DISTINCT FROM true OR
         jsonb_path_query_first(p_details->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory").sha256') IS DISTINCT FROM
         jsonb_path_query_first(current_value->'upgrade'->'evidence'->'isolationEvidence',
           '$[*] ? (@.kind == "connector-work-inventory").sha256') OR
         p_details->'evidence'->'runtime'->>'version' IS DISTINCT FROM p_details->'binding'->>'targetVersion' OR
         p_details->'evidence'->'runtime'->>'sha256' IS DISTINCT FROM p_details->'binding'->>'targetSha256' OR
         p_details->'evidence'->'runtime'->>'agentId' IS DISTINCT FROM p_details->'binding'->>'agentId' OR
         p_details->'evidence'->'runtime'->>'deviceFingerprint' IS DISTINCT FROM p_details->'binding'->>'deviceFingerprint' OR
         p_details->'evidence'->'runtime'->>'processCount' IS DISTINCT FROM '1' OR
         coalesce(p_details->'evidence'->'runtime'->>'verificationSha256','') !~ '^[a-f0-9]{64}$'
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      current_value:=jsonb_build_object('state','ACTIVE','scope',p_scope,'history',coalesce(current_value->'history','[]'::jsonb)||
        jsonb_build_array(jsonb_build_object('maintenance',current_value-'history','releaseEvidence',p_details->'evidence','releasedBy',p_actor,'releasedAt',clock_timestamp())));
    ELSE
      IF current_value->'upgrade'->>'actor' IS DISTINCT FROM p_actor OR
         current_value->'upgrade'->>'tokenHash' IS DISTINCT FROM p_details->>'tokenHash' OR
         current_value->'upgrade'->'binding' IS DISTINCT FROM p_details->'binding' OR
         current_value->'upgrade'->'evidence'->>'workDigest' IS DISTINCT FROM p_details->>'workDigest' OR
         coalesce((current_value->'upgrade'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp() OR
         (p_operation='CONSUME' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'AUTHORIZED' AND
           current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED') OR
         (p_operation='VERIFY' AND current_value->'upgrade'->>'state' IS DISTINCT FROM 'CONSUMED')
      THEN RAISE EXCEPTION 'MAINTENANCE_AUTHORIZATION_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='CONSUME' THEN
        IF current_value->'upgrade'->>'state'='CONSUMED' THEN
          RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',true,'idempotent',true);
        END IF;
        current_value:=jsonb_set(current_value,'{upgrade,state}',to_jsonb('CONSUMED'::text));
      END IF;
    END IF;
    UPDATE public."SystemCheckpoint" SET value=current_value,"updatedAt"=clock_timestamp() WHERE key=checkpoint_key;
    RETURN jsonb_build_object('authorized',true,'binding',p_details->'binding','dispatchFenced',current_value->>'state'<>'ACTIVE');
  END IF;
  RETURN (current_value-'upgrade'-'hold')||jsonb_build_object('upgradeAllowed',false,
    'upgradeInProgress',current_value ? 'hold' OR coalesce(current_value->'upgrade'->>'state' IN ('AUTHORIZED','CONSUMED'),false),
    'reconciliationRequired',current_value->>'state'<>'ACTIVE');
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_printer_administration(p_capability text, p_purpose text, p_request_id text, p_operation text, p_printer_id text, p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  printer_row record;
  scope_licensee text;
  scope_org text;
  now_at timestamp without time zone:=transaction_timestamp();
  new_id text:=coalesce(nullif(p_printer_id,''),gen_random_uuid()::text);
  audit_action text;
  maintenance_scope text;
  maintenance_printers text[];
  maintenance_inventory jsonb;
  maintenance_snapshot jsonb;
  maintenance_binding jsonb;
  maintenance_registration record;
  retirement_in_flight boolean;
BEGIN
  IF p_purpose<>'printing-printer-admin'
     OR p_operation NOT IN (
       'CREATE','UPDATE','DELETE','RELINK','RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE',
       'AUDIT_TEST','AUDIT_TEST_LABEL_ATTENTION','AUDIT_TEST_LABEL_CONFIRMED',
       'AUDIT_TEST_LABEL_QUEUED','AUDIT_DISCOVERY'
     )
     OR (p_operation<>'CREATE' AND p_printer_id !~* '^[0-9a-f-]{36}$')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  PERFORM set_config('app.printing_operation', 'printing-printer-admin-'||lower(CASE WHEN p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')
      THEN 'MAINTENANCE_INVENTORY' WHEN p_operation='MAINTENANCE_HOLD_REQUEST' THEN 'MAINTENANCE_REQUEST' ELSE p_operation END),true),
          set_config('app.printing_printer_id',new_id,true);

  IF p_operation='CREATE' THEN
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId"
      ELSE nullif(p_payload->>'licenseeId','') END;
    SELECT l."orgId" INTO STRICT scope_org FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=scope_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."organizationId" IS DISTINCT FROM scope_org
      OR actor."licenseeId" IS DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  ELSE
    SELECT p.id,p.name,p.vendor,p.model,p."connectionType",p."commandLanguage",p."ipAddress",p.host,p.port,
      p."resourcePath",p."tlsEnabled",p."printerUri",p."deliveryMode",p."gatewayId",p."gatewayLastSeenAt",
      p."gatewayStatus",p."gatewayLastError",p."nativePrinterId",p."agentId",p."deviceFingerprint",
      p."printerRegistrationId",p."orgId",p."licenseeId",p."assignedUserId",p."createdByUserId",
      p."isActive",p."isDefault",p."lastSeenAt",p."lastValidatedAt",p."lastValidationStatus",
      p."lastValidationMessage",p."capabilitySummary",p."calibrationProfile",p.metadata,p."createdAt",p."updatedAt"
      INTO printer_row FROM public."Printer" p WHERE p.id=p_printer_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=printer_row."licenseeId";
    scope_org:=printer_row."orgId";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."licenseeId" IS DISTINCT FROM scope_licensee
      OR actor."organizationId" IS DISTINCT FROM scope_org
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT (
      (
        p_operation='RELINK' AND printer_row."connectionType"='LOCAL_AGENT'
        AND (printer_row."assignedUserId"=actor."userId" OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        ))
      )
      OR (
        (p_operation LIKE 'AUDIT_%' OR p_operation IN ('RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')) AND printer_row."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer_row."licenseeId"
        )
      )
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;

  PERFORM set_config('app.printing_licensee_id',coalesce(scope_licensee,''),true),
          set_config('app.printing_organization_id',coalesce(scope_org,''),true);
  IF p_operation IN ('MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
    IF printer_row."printerRegistrationId" IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr WHERE pr.id=printer_row."printerRegistrationId"
        AND pr."userId" IS NOT DISTINCT FROM printer_row."assignedUserId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF p_operation IN ('MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      maintenance_binding:=p_payload->'binding';
      IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
         OR printer_row."printerRegistrationId" IS NULL
         OR NOT EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id AND p."isActive")
         OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id<>printer_row.id AND p."isActive"
           AND p."printerRegistrationId"=printer_row."printerRegistrationId")
         OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
         OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
         OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM actor."userId"
         OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
         OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
         OR coalesce(maintenance_binding->>'tokenHash','') !~ '^[a-f0-9]{64}$'
         OR coalesce(maintenance_binding->>'runtimeSha256','') !~ '^[a-f0-9]{64}$'
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
             AND pr."agentId"=maintenance_binding->>'agentId' AND pr."deviceFingerprint"=maintenance_binding->>'deviceFingerprint')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='MAINTENANCE_HOLD_REQUEST' THEN
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'HOLD_REQUEST',actor."userId",
          jsonb_build_object('binding',maintenance_binding,'requestId',p_request_id));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            'CONNECTOR_MAINTENANCE_HOLD_REQUESTED','Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
    END IF;
    IF p_operation IN ('MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
        WHERE CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN p."printerRegistrationId"=printer_row."printerRegistrationId"
          WHEN printer_row."gatewayId" IS NOT NULL THEN p."gatewayId"=printer_row."gatewayId"
            AND p."orgId" IS NOT DISTINCT FROM scope_org AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee
            AND p."assignedUserId" IS NOT DISTINCT FROM printer_row."assignedUserId"
          ELSE p.id=printer_row.id END;
      PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true);
      -- Keep the full bounded workset in the digest, including unissued work.
      WITH unresolved AS MATERIALIZED (
        SELECT pi.id,pi.state,pi."attemptCount",pi."printSessionId",pi."deviceJobRef",pi."failureReason",
          pi."pipelineState",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."confirmationDeadlineAt",
          pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",ps."printJobId",
          ((pi.state='RESERVED' AND pi."pipelineState"='QUEUED' OR
            pi.state='CANCELLED' AND pi."pipelineState"='STOPPED')
            AND pi."attemptCount"=0 AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL
            AND pi."agentAckedAt" IS NULL AND pi."confirmationDeadlineAt" IS NULL
            AND pi."printConfirmedAt" IS NULL AND pi."deviceJobRef" IS NULL
            AND pi."currentRenderTokenHash" IS NULL AND pi."closedAt" IS NULL
            AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
            AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
            AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)) AS "upgradeUnissued"
        FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=ANY(maintenance_printers)
          AND NOT (pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)
        ORDER BY pi.id LIMIT 513
      )
      SELECT jsonb_build_object(
        'jobs',coalesce((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM (
          SELECT id,status,"printerId","pipelineState" FROM public."PrintJob"
          WHERE id IN (SELECT "printJobId" FROM unresolved)) j),'[]'::jsonb),
        'items',coalesce((SELECT jsonb_agg(to_jsonb(i)-'printJobId' ORDER BY i.id) FROM unresolved i),'[]'::jsonb),
        'settledHistory',jsonb_build_object('items',(SELECT count(*) FROM public."PrintItem" pi
          JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
          WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)))
        INTO maintenance_inventory;
      -- Completed diagnostic leases remain in the checkpoint audit history;
      -- only ambiguous leases require per-operation reconciliation evidence.
      maintenance_inventory:=maintenance_inventory||jsonb_build_object(
        'diagnostics',(SELECT coalesce(jsonb_object_agg(lease.key,lease.value),'{}'::jsonb)
          FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IS DISTINCT FROM 'CONFIRMED' AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'),
        'settledDiagnostics',(SELECT count(*) FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IN ('CONFIRMED','REJECTED_PRE_DISPATCH')),
        'localDiagnostics',coalesce((SELECT jsonb_agg(jsonb_build_object('printerId',p.id,'job',CASE WHEN p.metadata->'pendingLocalAgentTestLabel'->>'verificationMode'='OPERATOR_CHALLENGE'
          THEN jsonb_build_object('testJobId',p.metadata->'pendingLocalAgentTestLabel'->>'testJobId',
            'status',p.metadata->'pendingLocalAgentTestLabel'->>'status',
            'expiresAt',p.metadata->'pendingLocalAgentTestLabel'->>'expiresAt',
            'claimedAt',p.metadata->'pendingLocalAgentTestLabel'->>'claimedAt',
            'ackedAt',p.metadata->'pendingLocalAgentTestLabel'->>'ackedAt',
            'deviceJobRef',p.metadata->'pendingLocalAgentTestLabel'->'ackMetadata'->>'deviceJobRef')
          ELSE p.metadata->'pendingLocalAgentTestLabel' END) ORDER BY p.id)
          FROM public."Printer" p WHERE p.id=ANY(maintenance_printers) AND p.metadata ? 'pendingLocalAgentTestLabel'
            AND coalesce(p.metadata->'pendingLocalAgentTestLabel'->>'status','') NOT IN ('CONFIRMED','UNKNOWN')),'[]'::jsonb));
      -- LIMIT is a detection bound, never a truncated authorizable inventory.
      IF jsonb_array_length(maintenance_inventory->'items')>512 OR octet_length(maintenance_inventory::text)>1000000
      THEN RAISE EXCEPTION 'MAINTENANCE_WORKSET_TOO_LARGE' USING ERRCODE='54000',
        HINT='Keep dispatch fenced. Reconcile accepted work through its authenticated confirmation lifecycle. Do not split evidence, discard records or reset uncertain items; larger unresolved sets require a separately governed bounded reconciliation protocol.';
      END IF;
      IF p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        IF p_payload->'windowsDrain'->>'localWorkIdle' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'socketClosed' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'deviceIdle' IS DISTINCT FROM 'true'
           OR coalesce(p_payload->'windowsDrain'->>'journalSha256','') !~ '^[a-f0-9]{64}$'
           OR maintenance_inventory->'diagnostics'<>'{}'::jsonb
           OR maintenance_inventory->'localDiagnostics'<>'[]'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
             WHERE NOT coalesce((item->>'state'='RESERVED' AND item->>'attemptCount'='0'
                 AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL
                 AND item->>'agentAckedAt' IS NULL AND item->>'deviceJobRef' IS NULL)
               OR (item->>'state'='FROZEN' AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
                 AND item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256'=p_payload->'windowsDrain'->>'journalSha256'),false))
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'HOLD_READY' ELSE 'HOLD_RELEASE' END,
          actor."userId",jsonb_build_object('binding',maintenance_binding,
            'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
            'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'CONNECTOR_MAINTENANCE_HOLD_READY'
              ELSE 'CONNECTOR_MAINTENANCE_HOLD_RELEASED' END,'Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
      IF p_operation='MAINTENANCE_INVENTORY' THEN
        RETURN maintenance_snapshot||jsonb_build_object('inventory',maintenance_inventory,
          'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'));
      END IF;
      IF p_operation IN ('MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE') THEN
        IF p_operation='MAINTENANCE_RELEASE' THEN p_payload:=p_payload||jsonb_build_object('binding',p_payload->'evidence'->'binding'); END IF;
        RETURN app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_CONSUME' THEN 'CONSUME' WHEN 'MAINTENANCE_RELEASE' THEN 'RELEASE' ELSE 'VERIFY' END,actor."userId",
          p_payload||jsonb_build_object('workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
      END IF;
      maintenance_binding:=p_payload->'evidence'->'binding';
      IF jsonb_typeof(maintenance_binding) IS DISTINCT FROM 'object' OR
        jsonb_typeof(p_payload->'evidence'->'reconciliations') IS DISTINCT FROM 'array' OR
        printer_row."printerRegistrationId" IS NULL OR maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
        OR p_payload->'evidence'->>'workDigest' IS DISTINCT FROM encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')
        OR coalesce(p_payload->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$'
        OR coalesce((p_payload->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp()
        OR coalesce((p_payload->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<(maintenance_snapshot->>'requestedAt')::timestamptz
        OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
        OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
        OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
        OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM printer_row."assignedUserId"
        OR maintenance_binding->>'fenceRequestId' IS DISTINCT FROM maintenance_snapshot->>'requestId'
        OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
        OR coalesce(maintenance_binding->>'sourceVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR coalesce(maintenance_binding->>'targetVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR maintenance_binding->>'sourceVersion'=maintenance_binding->>'targetVersion'
        OR string_to_array(maintenance_binding->>'targetVersion','.')::integer[]<=string_to_array(maintenance_binding->>'sourceVersion','.')::integer[]
        OR coalesce(maintenance_binding->>'statePath','')=''
        OR EXISTS(SELECT 1 FROM unnest(ARRAY['sourceSha256','targetSha256','installerSha256','stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256']) field
          WHERE coalesce(maintenance_binding->>field,'') !~ '^[a-f0-9]{64}$')
      THEN RAISE EXCEPTION 'MAINTENANCE_EVIDENCE_MISMATCH' USING ERRCODE='42501'; END IF;
      SELECT pr."agentId",pr."deviceFingerprint",pr."publicKeyPem" INTO STRICT maintenance_registration FROM public."PrinterRegistration" pr
        WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=printer_row."assignedUserId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL;
      IF maintenance_binding->>'publicKeySha256' IS DISTINCT FROM encode(sha256(convert_to(maintenance_registration."publicKeyPem",'UTF8')),'hex') OR
        maintenance_binding->>'agentId' IS DISTINCT FROM maintenance_registration."agentId" OR
        maintenance_binding->>'deviceFingerprint' IS DISTINCT FROM maintenance_registration."deviceFingerprint"
      THEN RAISE EXCEPTION 'MAINTENANCE_IDENTITY_MISMATCH' USING ERRCODE='42501'; END IF;
      -- Reconciliation is an audit record, never a retry/reset instruction or
      -- a claim that the legacy binary supports native drain acknowledgement.
      IF EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
        WHERE item->'upgradeUnissued' IS DISTINCT FROM 'true'::jsonb
          AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
          WHERE r->>'itemId'=item->>'id' AND (r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY')
            OR (r->>'outcome'='PROTECTED_UNKNOWN' AND item->>'state'='FROZEN'
              AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
              AND item->'dispatchMetadata'->'upgradeNoReplay'->>'entrySha256'=r->>'reference'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'isolationEvidence') proof
                WHERE proof->>'kind'='connector-work-inventory' AND proof->>'sha256'=
                  item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256')))
            AND length(coalesce(r->>'reference',''))>0))
        OR EXISTS(SELECT 1 FROM jsonb_each(maintenance_inventory->'diagnostics') lease
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=lease.key AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'localDiagnostics') diagnostic
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=diagnostic->'job'->>'testJobId' AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      THEN RAISE EXCEPTION 'MAINTENANCE_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      RETURN app_rls.printing_maintenance_gate(maintenance_scope,'AUTHORIZE',actor."userId",
        jsonb_build_object('binding',maintenance_binding,'tokenHash',p_payload->>'tokenHash',
          'expiresAt',p_payload->'evidence'->>'expiresAt','evidence',p_payload->'evidence'));
    END IF;
    RETURN app_rls.printing_maintenance_gate(maintenance_scope,
      CASE p_operation WHEN 'MAINTENANCE_REQUEST' THEN 'REQUEST' WHEN 'DIAGNOSTIC_LEASE' THEN 'LEASE' WHEN 'DIAGNOSTIC_COMPLETE' THEN 'COMPLETE' WHEN 'DIAGNOSTIC_ABORT' THEN 'ABORT' ELSE 'STATUS' END,
      actor."userId",p_payload||jsonb_build_object('requestId',p_request_id,'printerId',printer_row.id));
  END IF;
  IF p_operation IN ('UPDATE','DELETE','RELINK') THEN
    PERFORM app_rls.printing_maintenance_gate(CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;

  IF p_operation='CREATE' THEN
    IF p_payload->>'connectionType' NOT IN ('NETWORK_DIRECT','NETWORK_IPP')
       OR length(btrim(coalesce(p_payload->>'name',''))) NOT BETWEEN 2 AND 180
       OR nullif(p_payload->>'gatewaySecretHash','') IS NOT NULL
          AND p_payload->>'gatewaySecretHash' !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    INSERT INTO public."Printer"(
      id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewaySecretHash",
      "gatewayStatus","gatewayLastError","orgId","licenseeId","createdByUserId","isActive",
      "isDefault","capabilitySummary","calibrationProfile","createdAt","updatedAt"
    ) VALUES (
      new_id,btrim(p_payload->>'name'),nullif(btrim(p_payload->>'vendor'),''),
      nullif(btrim(p_payload->>'model'),''),
      (p_payload->>'connectionType')::public."PrinterConnectionType",
      coalesce(nullif(p_payload->>'commandLanguage',''),'AUTO')::public."PrinterCommandLanguage",
      nullif(btrim(p_payload->>'ipAddress'),''),nullif(btrim(p_payload->>'host'),''),
      coalesce((p_payload->>'port')::integer,
        CASE WHEN p_payload->>'connectionType'='NETWORK_IPP' THEN 631 ELSE 9100 END),
      nullif(btrim(p_payload->>'resourcePath'),''),
      coalesce((p_payload->>'tlsEnabled')::boolean,false),nullif(btrim(p_payload->>'printerUri'),''),
      coalesce(nullif(p_payload->>'deliveryMode',''),'DIRECT')::public."PrinterDeliveryMode",
      nullif(p_payload->>'gatewayId',''),nullif(p_payload->>'gatewaySecretHash',''),
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'PENDING' END,
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'Gateway has not checked in yet.' END,
      scope_org,scope_licensee,actor."userId",coalesce((p_payload->>'isActive')::boolean,true),
      coalesce((p_payload->>'isDefault')::boolean,false),p_payload->'capabilitySummary',
      p_payload->'calibrationProfile',now_at,now_at
    ) RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='UPDATE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       AND p_payload - ARRAY['lastValidationStatus','lastValidationMessage','metadata']::text[] <> '{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."Printer" SET
      name=coalesce(nullif(btrim(p_payload->>'name'),''),name),
      vendor=CASE WHEN p_payload ? 'vendor' THEN nullif(btrim(p_payload->>'vendor'),'') ELSE vendor END,
      model=CASE WHEN p_payload ? 'model' THEN nullif(btrim(p_payload->>'model'),'') ELSE model END,
      "commandLanguage"=coalesce(nullif(p_payload->>'commandLanguage','')::public."PrinterCommandLanguage","commandLanguage"),
      "ipAddress"=CASE WHEN p_payload ? 'ipAddress' THEN nullif(btrim(p_payload->>'ipAddress'),'') ELSE "ipAddress" END,
      host=CASE WHEN p_payload ? 'host' THEN nullif(btrim(p_payload->>'host'),'') ELSE host END,
      port=coalesce((p_payload->>'port')::integer,port),
      "resourcePath"=CASE WHEN p_payload ? 'resourcePath' THEN nullif(btrim(p_payload->>'resourcePath'),'') ELSE "resourcePath" END,
      "tlsEnabled"=coalesce((p_payload->>'tlsEnabled')::boolean,"tlsEnabled"),
      "printerUri"=CASE WHEN p_payload ? 'printerUri' THEN nullif(btrim(p_payload->>'printerUri'),'') ELSE "printerUri" END,
      "deliveryMode"=coalesce(nullif(p_payload->>'deliveryMode','')::public."PrinterDeliveryMode","deliveryMode"),
      "gatewayId"=coalesce(nullif(p_payload->>'gatewayId',''),"gatewayId"),
      "gatewaySecretHash"=coalesce(nullif(p_payload->>'gatewaySecretHash',''),"gatewaySecretHash"),
      "gatewayStatus"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'PENDING' ELSE "gatewayStatus" END,
      "gatewayLastError"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'Gateway has not checked in yet.' ELSE "gatewayLastError" END,
      "isActive"=coalesce((p_payload->>'isActive')::boolean,"isActive"),
      "isDefault"=coalesce((p_payload->>'isDefault')::boolean,"isDefault"),
      "capabilitySummary"=coalesce(p_payload->'capabilitySummary',"capabilitySummary"),
      "calibrationProfile"=coalesce(p_payload->'calibrationProfile',"calibrationProfile"),
      metadata=CASE WHEN printer_row."connectionType"='LOCAL_AGENT' AND p_payload ? 'metadata' THEN
        (p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'])
        || (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(metadata,'{}'::jsonb)) e
            WHERE e.key IN ('pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'))
        ELSE coalesce(p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement',
          'diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic','operatorVerificationRequired'],metadata) END,
      "lastValidatedAt"=CASE WHEN p_payload ? 'lastValidationStatus' THEN now_at ELSE "lastValidatedAt" END,
      "lastValidationStatus"=coalesce(nullif(left(p_payload->>'lastValidationStatus',80),''),"lastValidationStatus"),
      "lastValidationMessage"=CASE WHEN p_payload ? 'lastValidationMessage'
        THEN nullif(left(p_payload->>'lastValidationMessage',500),'') ELSE "lastValidationMessage" END,
      "updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
	  ELSIF p_operation='RELINK' THEN
	    PERFORM set_config(
	      'app.printing_registration_id',
	      coalesce(nullif(p_payload->>'printerRegistrationId',''),''),
	      true
	    );
	    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=nullif(p_payload->>'printerRegistrationId','')
        AND pr."userId"=actor."userId" AND pr."trustStatus"='TRUSTED'
        AND pr."revokedAt" IS NULL
    ) OR NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND pa."trustValid" AND pa."signatureValid" AND pa."expiresAt">now_at
        AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(coalesce(pa.metadata->'printers','[]'::jsonb)) inventory
          WHERE coalesce(inventory->>'printerId',inventory->>'id')=nullif(p_payload->>'nativePrinterId','')
        )
    ) THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_payload->>'printerRegistrationId')::text,'CHECK',NULL,'{}'::jsonb);
    UPDATE public."Printer" SET "isDefault"=false,"updatedAt"=now_at
      WHERE "assignedUserId"=actor."userId" AND "connectionType"='LOCAL_AGENT'
        AND id<>p_printer_id;
    UPDATE public."Printer" SET
      "printerRegistrationId"=NULL,"nativePrinterId"=NULL,
      "agentId"=NULL,"deviceFingerprint"=NULL,
      "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RELINKED',
      "lastValidationMessage"='Superseded by an explicit printer relink',
      "updatedAt"=now_at
      WHERE id<>p_printer_id
        AND "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND "nativePrinterId"=nullif(p_payload->>'nativePrinterId','')
        AND "assignedUserId"=actor."userId"
        AND "orgId" IS NOT DISTINCT FROM scope_org
        AND "licenseeId" IS NOT DISTINCT FROM scope_licensee
        AND "connectionType"='LOCAL_AGENT';
    UPDATE public."Printer" SET
      "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId',''),
      "nativePrinterId"=nullif(p_payload->>'nativePrinterId',''),
      "agentId"=nullif(p_payload->>'agentId',''),
      "deviceFingerprint"=nullif(p_payload->>'deviceFingerprint',''),
      "assignedUserId"=actor."userId","isActive"=true,"isDefault"=true,
      "lastSeenAt"=now_at,"lastValidatedAt"=now_at,"lastValidationStatus"='READY',
      "lastValidationMessage"=NULL,"updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='RETIRE' THEN
    IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR printer_row."printerRegistrationId" IS NULL OR coalesce(p_payload,'{}'::jsonb)<>'{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    SELECT pr.id,pr."trustStatus",pr."revokedAt" INTO maintenance_registration
      FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org
        AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=jsonb_build_array('local',maintenance_registration.id)::text;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF maintenance_snapshot->>'state'='DISPATCH_FENCED'
       AND maintenance_registration."trustStatus"='REVOKED'
       AND maintenance_registration."revokedAt" IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public."Printer" p
         WHERE p."printerRegistrationId"=maintenance_registration.id AND p."isActive")
    THEN RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',true,'dispatchFenced',true); END IF;
    IF maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
       OR maintenance_snapshot->>'requestedBy' IS DISTINCT FROM actor."userId"
       OR coalesce((maintenance_snapshot->>'upgradeInProgress')::boolean,true)
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_FENCE_REQUIRED' USING ERRCODE='55000'; END IF;
    SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
      WHERE p."printerRegistrationId"=maintenance_registration.id
        AND p."assignedUserId"=actor."userId"
        AND p."orgId" IS NOT DISTINCT FROM scope_org
        AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee;
    IF maintenance_printers IS NULL OR NOT printer_row.id=ANY(maintenance_printers)
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true),
            set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true);
    SELECT EXISTS (SELECT 1 FROM public."PrintItem" pi
      JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('ISSUED','AGENT_ACKED'))
      INTO retirement_in_flight;
    PERFORM set_config('app.printing_operation','printing-printer-admin-retire',true);
    IF retirement_in_flight OR EXISTS (
      SELECT 1 FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
      WHERE lease.value->>'state'='ACCEPTED') OR EXISTS (
      SELECT 1 FROM public."Printer" p WHERE p.id=ANY(maintenance_printers)
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED',"revokedAt"=coalesce("revokedAt",now_at),
      "trustReason"='Manufacturer retired connector',"updatedAt"=now_at
      WHERE id=maintenance_registration.id;
    UPDATE public."Printer" SET "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RETIRED',"lastValidationMessage"='Connector registration retired',
      "updatedAt"=now_at WHERE "printerRegistrationId"=maintenance_registration.id
      AND "assignedUserId"=actor."userId" AND "orgId" IS NOT DISTINCT FROM scope_org
      AND "licenseeId" IS NOT DISTINCT FROM scope_licensee;
    PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
      'PRINTER_RETIRED','Printer',printer_row.id,jsonb_build_object('registrationId',maintenance_registration.id));
    RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',false,'dispatchFenced',true);
  ELSIF p_operation='DELETE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       OR EXISTS (SELECT 1 FROM public."PrintJob" j
         WHERE j."printerId"=printer_row.id AND j.status IN ('PENDING','SENT','PAUSED'))
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    DELETE FROM public."Printer" p WHERE p.id=p_printer_id
    RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  END IF;

  audit_action:=CASE p_operation
    WHEN 'AUDIT_TEST' THEN 'PRINTER_TESTED'
    WHEN 'AUDIT_TEST_LABEL_ATTENTION' THEN 'PRINTER_TEST_LABEL_ATTENTION'
    WHEN 'AUDIT_TEST_LABEL_CONFIRMED' THEN 'PRINTER_TEST_LABEL_CONFIRMED'
    WHEN 'AUDIT_TEST_LABEL_QUEUED' THEN 'PRINTER_TEST_LABEL_QUEUED'
    WHEN 'AUDIT_DISCOVERY' THEN 'PRINTER_DISCOVERED'
    ELSE 'PRINTER_'||p_operation END;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,scope_org,scope_licensee,
    audit_action,'Printer',printer_row.id,
    jsonb_build_object('connectionType',printer_row."connectionType",
      'deliveryMode',printer_row."deliveryMode",
      'evidence',coalesce(p_payload->'evidence','{}'::jsonb))
  );
  RETURN (to_jsonb(printer_row)-'metadata')||jsonb_build_object('removed',p_operation='DELETE');
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_upgrade_protect_unknown(p_capability text, p_request_id text, p_printer_id text, p_fence_request_id text, p_journal_sha256 text, p_entries jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE snapshot jsonb; registration_id text; expected_count integer;
  matches jsonb; entry jsonb; item_row record; marker jsonb; added integer:=0;
  settled integer:=0; diagnostic_count integer:=0; historical_count integer:=0; superseded_count integer:=0; gateway_entry_count integer:=0; prior_operation text; protected_ids jsonb:='[]'::jsonb;
BEGIN
  IF session_user <> 'mscqr_rls_cert_app' OR p_journal_sha256 IS NULL OR p_journal_sha256 !~ '^[a-f0-9]{64}$' OR
     p_fence_request_id IS NULL OR p_fence_request_id !~* '^[0-9a-f-]{36}$' OR
     p_entries IS NULL OR jsonb_typeof(p_entries) IS DISTINCT FROM 'array' OR
     jsonb_array_length(p_entries) NOT BETWEEN 1 AND 10000
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  expected_count:=jsonb_array_length(p_entries);
  IF EXISTS (
    SELECT 1 FROM jsonb_to_recordset(p_entries) AS e(name text,sha256 text,"printJobId" text,"printItemId" text,"attemptId" text,state text,"gatewayId" text)
    WHERE e.name IS NULL OR e.sha256 IS NULL OR e.state IS NULL OR
      e.name !~ '^[a-f0-9]{64}(\.gateway-attempt)?\.json$' OR e.sha256 !~ '^[a-f0-9]{64}$' OR
      (e.name ~ '\.gateway-attempt\.json$' AND e.state NOT IN ('PREPARING','PRE_DISPATCH_FAILURE','PRE_DISPATCH_REPORTED')) OR
      (e.name !~ '\.gateway-attempt\.json$' AND e.state<>'ATTEMPT_RESERVED') OR
      (e."gatewayId" IS NOT NULL AND length(e."gatewayId") NOT BETWEEN 1 AND 180) OR
      e."printJobId" IS NULL OR e."printItemId" IS NULL OR
      (e."attemptId" IS NOT NULL AND e."attemptId" !~* '^[0-9a-f-]{36}$')
  ) OR (SELECT count(DISTINCT e.name) FROM jsonb_to_recordset(p_entries) AS e(name text))<>expected_count
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;

  -- The maintenance gate serializes claims and this write on the same printer.
  snapshot:=app_rls.printing_printer_administration(
    p_capability,'printing-printer-admin',p_request_id,'MAINTENANCE_INVENTORY',p_printer_id,'{}'::jsonb);
  IF current_setting('app.printing_role',true)<>'MANUFACTURER_ADMIN' OR
     snapshot->>'state'<>'DISPATCH_FENCED' OR snapshot->>'requestId' IS DISTINCT FROM p_fence_request_id
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT p."printerRegistrationId" INTO STRICT registration_id FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."assignedUserId"=current_setting('app.printing_user_id',true)
      AND p."isActive" AND p."printerRegistrationId" IS NOT NULL;
  prior_operation:=current_setting('app.printing_operation',true);
  PERFORM set_config('app.printing_operation','printing-connector-upgrade-protect',true),
    set_config('app.printing_printer_id',p_printer_id,true);
  -- The signed runtime preserves these exact v2 reservation keys across replacement and refuses a repeat dispatch.
  IF snapshot->'inventory'->'diagnostics' IS DISTINCT FROM '{}'::jsonb OR
     snapshot->'inventory'->'localDiagnostics' IS DISTINCT FROM '[]'::jsonb
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO diagnostic_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"attemptId" text,"gatewayId" text)
    WHERE e."gatewayId" IS NULL AND e."attemptId" IS NULL AND e."printJobId"=e."printItemId"
      AND e."printItemId" ~ '^diagnostic:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND e.name=encode(sha256(convert_to(
        format('["v2","%s","%s"]', e."printJobId", e."printItemId"),'UTF8')),'hex')||'.json';
  PERFORM set_config('app.printing_operation',prior_operation,true);
  SELECT coalesce(jsonb_agg(jsonb_build_object('itemId',pi.id,'sessionId',ps.id,
      'jobId',j.id,'qrCodeId',pi."qrCodeId",'entrySha256',e.sha256,'attemptId',e."attemptId") ORDER BY pi.id),'[]'::jsonb)
    INTO matches FROM jsonb_to_recordset(p_entries)
      AS e(name text,sha256 text,"printJobId" text,"printItemId" text,"attemptId" text,state text,"gatewayId" text)
    JOIN public."PrintItem" pi ON pi.id=e."printItemId"
    JOIN public."PrintSession" ps ON ps.id=pi."printSessionId" AND ps."printJobId"=e."printJobId"
    JOIN public."PrintJob" j ON j.id=ps."printJobId"
    WHERE e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL AND ps."printerRegistrationId"=registration_id AND
      j."manufacturerId"=current_setting('app.printing_user_id',true) AND
      (e."attemptId" IS NOT DISTINCT FROM pi."dispatchMetadata"->>'attemptId' OR
        (e."attemptId" IS NOT NULL AND pi."dispatchMetadata"->>'lastUnsubmittedAttemptId'=e."attemptId" AND
          pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL AND
          (pi.state='RESERVED' OR (pi.state='FROZEN' AND
            pi."dispatchMetadata"->'upgradeNoReplay'->>'attemptId'=e."attemptId"))));
  IF (SELECT count(DISTINCT item->>'itemId') FROM jsonb_array_elements(matches) item)<>jsonb_array_length(matches)
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
  -- Governed reissue moves the same item to a replacement job. Its old
  -- journal remains evidence, but the old job can no longer dispatch the item.
  WITH RECURSIVE lineage AS (
    SELECT pi.id AS item_id,j.id AS job_id,j."reprintOfJobId" AS parent_id,
      j."manufacturerId" AS manufacturer_id,j."batchId" AS batch_id,j."printerId" AS printer_id,0 AS depth
    FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      JOIN public."PrintJob" j ON j.id=ps."printJobId"
    WHERE pi.id IN (SELECT e."printItemId" FROM jsonb_to_recordset(p_entries) AS e("printItemId" text))
      AND ps."printerRegistrationId"=registration_id
      AND j."manufacturerId"=current_setting('app.printing_user_id',true)
    UNION ALL
    SELECT l.item_id,parent.id,parent."reprintOfJobId",l.manufacturer_id,l.batch_id,l.printer_id,l.depth+1
    FROM lineage l JOIN public."PrintJob" parent ON parent.id=l.parent_id
    WHERE l.depth<32 AND parent."manufacturerId"=l.manufacturer_id
      AND parent."batchId"=l.batch_id AND parent."printerId"=l.printer_id
  )
  SELECT count(*) INTO historical_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"gatewayId" text)
    JOIN lineage l ON l.item_id=e."printItemId" AND l.job_id=e."printJobId" AND l.depth>0
    WHERE e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(matches) current_item
      WHERE current_item->>'itemId'=e."printItemId");
  -- An ABORT before committed INTENT records a durable RESUMED event. Keep
  -- its old journal, but accept it only beside a protected current attempt.
  PERFORM set_config('app.printing_upgrade_item_ids',
    (SELECT coalesce(jsonb_agg(item->>'itemId'),'[]'::jsonb)::text FROM jsonb_array_elements(matches) item),true),
    set_config('app.printing_operation','printing-connector-upgrade-protect',true);
  SELECT count(*) INTO superseded_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"printJobId" text,"printItemId" text,"attemptId" text,"gatewayId" text)
    WHERE e."attemptId" IS NOT NULL AND e.name !~ '\.gateway-attempt\.json$' AND e."gatewayId" IS NULL
      AND EXISTS (SELECT 1 FROM jsonb_array_elements(matches) current_item
        WHERE current_item->>'itemId'=e."printItemId" AND current_item->>'jobId'=e."printJobId"
          AND current_item->>'attemptId' IS DISTINCT FROM e."attemptId")
      AND EXISTS (SELECT 1 FROM public."PrintItemEvent" event
        WHERE event."printItemId"=e."printItemId" AND event."eventType"='RESUMED'
          AND event."previousState"='ISSUED' AND event."nextState"='RESERVED'
          AND event.details->>'attemptId'=e."attemptId"
          AND (event.details->>'dispatchEvidenceVersion'='1' OR
            event.details->>'reason'='no_backend_dispatch_intent'));
  -- Gateway reservations belong to the gateway claim boundary; its retained
  -- journal and backend claim guard prevent replay independently of this local printer.
  SELECT count(*) INTO gateway_entry_count FROM jsonb_to_recordset(p_entries)
    AS e(name text,"gatewayId" text) WHERE e.name ~ '\.gateway-attempt\.json$' OR e."gatewayId" IS NOT NULL;
  PERFORM set_config('app.printing_upgrade_item_ids','[]',true),
    set_config('app.printing_operation',prior_operation,true);
  IF jsonb_array_length(matches)+diagnostic_count+historical_count+superseded_count+gateway_entry_count<>expected_count
  THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;

  FOR entry IN SELECT value FROM jsonb_array_elements(matches) ORDER BY value->>'itemId' LOOP
    PERFORM set_config('app.printing_operation','printing-connector-upgrade-protect',true),
      set_config('app.printing_registration_id',registration_id,true),
      set_config('app.printing_session_row_id',entry->>'sessionId',true),
      set_config('app.printing_job_id',entry->>'jobId',true),
      set_config('app.printing_item_id',entry->>'itemId',true);
    SELECT pi.state,pi."dispatchMetadata",pi."printConfirmedAt",pi."printSessionId",pi."qrCodeId"
      INTO STRICT item_row FROM public."PrintItem" pi WHERE pi.id=entry->>'itemId' FOR UPDATE;
    marker:=jsonb_build_object('journalSha256',p_journal_sha256,
      'entrySha256',entry->>'entrySha256','attemptId',entry->>'attemptId');
    IF item_row."printSessionId" IS DISTINCT FROM entry->>'sessionId' OR
       item_row."qrCodeId" IS DISTINCT FROM entry->>'qrCodeId' OR
       (item_row."dispatchMetadata" ? 'upgradeNoReplay' AND
         item_row."dispatchMetadata"->'upgradeNoReplay' IS DISTINCT FROM marker)
    THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
    IF item_row."printConfirmedAt" IS NOT NULL AND item_row.state IN ('PRINT_CONFIRMED','CLOSED') THEN
      settled:=settled+1;
      CONTINUE;
    END IF;
    IF item_row."printConfirmedAt" IS NOT NULL OR item_row.state IN ('PRINT_CONFIRMED','CLOSED')
    THEN RAISE EXCEPTION 'UPGRADE_NO_REPLAY_MISMATCH' USING ERRCODE='42501'; END IF;
    protected_ids:=protected_ids||jsonb_build_array(entry->>'itemId');
    IF NOT coalesce(item_row."dispatchMetadata" ? 'upgradeNoReplay',false) THEN
      UPDATE public."PrintItem" pi SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "frozenAt"=coalesce(pi."frozenAt",clock_timestamp()),"failureReason"='physical_outcome_unconfirmed',
        "dispatchMetadata"=coalesce(pi."dispatchMetadata",'{}'::jsonb)||jsonb_build_object('upgradeNoReplay',marker),
        "updatedAt"=clock_timestamp() WHERE pi.id=entry->>'itemId';
      INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,entry->>'itemId','INCIDENT_RAISED',item_row.state,'FROZEN',
          jsonb_build_object('reason','upgrade_unknown_no_replay','journalSha256',p_journal_sha256),
          current_setting('app.printing_user_id',true),clock_timestamp());
      added:=added+1;
    END IF;
    UPDATE public."PrintSession" ps SET status=CASE WHEN ps.status IN ('ACTIVE','RESUME_PENDING') THEN 'PAUSED'::public."PrintSessionStatus" ELSE ps.status END,
      "frozenItems"=(SELECT count(*) FROM public."PrintItem" pi WHERE pi."printSessionId"=ps.id AND pi.state='FROZEN'),
      "failedReason"='physical_outcome_unconfirmed',"updatedAt"=clock_timestamp() WHERE ps.id=entry->>'sessionId';
    UPDATE public."PrintJob" j SET status=CASE WHEN j.status IN ('PENDING','SENT') THEN 'PAUSED'::public."PrintJobStatus" ELSE j.status END,
      "pipelineState"='NEEDS_OPERATOR_ACTION',"failureReason"='physical_outcome_unconfirmed',"updatedAt"=clock_timestamp()
      WHERE j.id=entry->>'jobId';
  END LOOP;
  RETURN jsonb_build_object('protected',jsonb_array_length(protected_ids),'settled',settled,'retainedDiagnostics',diagnostic_count,
    'historicalReissues',historical_count,'supersededUnsubmitted',superseded_count,'gatewayJournalEntries',gateway_entry_count,
    'protectedItemIds',protected_ids,'newlyProtected',added,'journalSha256',p_journal_sha256);
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.printing_printer_administration(
  p_capability text,
  p_purpose text,
  p_request_id text,
  p_operation text,
  p_printer_id text,
  p_payload jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE
  actor record;
  printer_row record;
  scope_licensee text;
  scope_org text;
  now_at timestamp without time zone:=transaction_timestamp();
  new_id text:=coalesce(nullif(p_printer_id,''),gen_random_uuid()::text);
  audit_action text;
  maintenance_scope text;
  maintenance_printers text[];
  maintenance_inventory jsonb;
  maintenance_snapshot jsonb;
  maintenance_binding jsonb;
  maintenance_registration record;
  terminal_job record;
  terminal_decision jsonb:=p_payload->'terminalReconciliation';
  terminal_session text;
  terminal_work_digest text;
  prior_execution jsonb;
  retirement_in_flight boolean;
BEGIN
  IF p_purpose<>'printing-printer-admin'
     OR p_operation NOT IN (
       'CREATE','UPDATE','DELETE','RELINK','RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE',
       'AUDIT_TEST','AUDIT_TEST_LABEL_ATTENTION','AUDIT_TEST_LABEL_CONFIRMED',
       'AUDIT_TEST_LABEL_QUEUED','AUDIT_DISCOVERY'
     )
     OR (p_operation<>'CREATE' AND p_printer_id !~* '^[0-9a-f-]{36}$')
     OR jsonb_typeof(coalesce(p_payload,'{}'::jsonb))<>'object'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_rls.printing_bind_actor(p_capability,p_purpose,p_request_id,NULL);
  PERFORM set_config('app.printing_operation', 'printing-printer-admin-'||lower(CASE WHEN p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')
      THEN 'MAINTENANCE_INVENTORY' WHEN p_operation='MAINTENANCE_HOLD_REQUEST' THEN 'MAINTENANCE_REQUEST' ELSE p_operation END),true),
          set_config('app.printing_printer_id',new_id,true);

  IF p_operation='CREATE' THEN
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId"
      ELSE nullif(p_payload->>'licenseeId','') END;
    SELECT l."orgId" INTO STRICT scope_org FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=scope_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."organizationId" IS DISTINCT FROM scope_org
      OR actor."licenseeId" IS DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  ELSE
    SELECT p.id,p.name,p.vendor,p.model,p."connectionType",p."commandLanguage",p."ipAddress",p.host,p.port,
      p."resourcePath",p."tlsEnabled",p."printerUri",p."deliveryMode",p."gatewayId",p."gatewayLastSeenAt",
      p."gatewayStatus",p."gatewayLastError",p."nativePrinterId",p."agentId",p."deviceFingerprint",
      p."printerRegistrationId",p."orgId",p."licenseeId",p."assignedUserId",p."createdByUserId",
      p."isActive",p."isDefault",p."lastSeenAt",p."lastValidatedAt",p."lastValidationStatus",
      p."lastValidationMessage",p."capabilitySummary",p."calibrationProfile",p.metadata,p."createdAt",p."updatedAt"
      INTO printer_row FROM public."Printer" p WHERE p.id=p_printer_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    scope_licensee:=printer_row."licenseeId";
    scope_org:=printer_row."orgId";
    IF actor.role='LICENSEE_ADMIN' AND (
      actor."licenseeId" IS DISTINCT FROM scope_licensee
      OR actor."organizationId" IS DISTINCT FROM scope_org
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT (
      (
        p_operation='RELINK' AND printer_row."connectionType"='LOCAL_AGENT'
        AND (printer_row."assignedUserId"=actor."userId" OR EXISTS (
          SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
        ))
      )
      OR (
        (p_operation LIKE 'AUDIT_%' OR p_operation IN ('RETIRE','MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE')) AND printer_row."assignedUserId"=actor."userId"
        AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=printer_row."licenseeId"
        )
      )
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN')
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;

  PERFORM set_config('app.printing_licensee_id',coalesce(scope_licensee,''),true),
          set_config('app.printing_organization_id',coalesce(scope_org,''),true);
  IF p_operation IN ('MAINTENANCE_REQUEST','MAINTENANCE_STATUS','DIAGNOSTIC_LEASE','DIAGNOSTIC_COMPLETE','DIAGNOSTIC_ABORT','MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
    IF printer_row."printerRegistrationId" IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr WHERE pr.id=printer_row."printerRegistrationId"
        AND pr."userId" IS NOT DISTINCT FROM printer_row."assignedUserId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee
    ) THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF p_operation IN ('MAINTENANCE_HOLD_REQUEST','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      maintenance_binding:=p_payload->'binding';
      IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
         OR printer_row."printerRegistrationId" IS NULL
         OR NOT EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id=printer_row.id AND p."isActive")
         OR EXISTS (SELECT 1 FROM public."Printer" p WHERE p.id<>printer_row.id AND p."isActive"
           AND p."printerRegistrationId"=printer_row."printerRegistrationId")
         OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
         OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
         OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM actor."userId"
         OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
         OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
         OR coalesce(maintenance_binding->>'tokenHash','') !~ '^[a-f0-9]{64}$'
         OR coalesce(maintenance_binding->>'runtimeSha256','') !~ '^[a-f0-9]{64}$'
         OR NOT EXISTS (SELECT 1 FROM public."PrinterRegistration" pr
           WHERE pr.id=printer_row."printerRegistrationId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
             AND pr."agentId"=maintenance_binding->>'agentId' AND pr."deviceFingerprint"=maintenance_binding->>'deviceFingerprint')
      THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DENIED' USING ERRCODE='42501'; END IF;
      IF p_operation='MAINTENANCE_HOLD_REQUEST' THEN
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'HOLD_REQUEST',actor."userId",
          jsonb_build_object('binding',maintenance_binding,'requestId',p_request_id));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            'CONNECTOR_MAINTENANCE_HOLD_REQUESTED','Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
    END IF;
    IF p_operation IN ('MAINTENANCE_INVENTORY','MAINTENANCE_AUTHORIZE','MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE','MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
      IF terminal_decision IS NOT NULL AND p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||printer_row.id,0));
      END IF;
      SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
        WHERE CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN p."printerRegistrationId"=printer_row."printerRegistrationId"
          WHEN printer_row."gatewayId" IS NOT NULL THEN p."gatewayId"=printer_row."gatewayId"
            AND p."orgId" IS NOT DISTINCT FROM scope_org AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee
            AND p."assignedUserId" IS NOT DISTINCT FROM printer_row."assignedUserId"
          ELSE p.id=printer_row.id END;
      PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true);
      -- Only PRINT_CONFIRMED/CLOSED with a durable confirmation timestamp are
      -- Keep the full bounded workset in the digest, including unissued work.
      WITH unresolved AS MATERIALIZED (
        SELECT pi.id,pi.state,pi."attemptCount",pi."printSessionId",pi."deviceJobRef",pi."failureReason",
          pi."pipelineState",pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."confirmationDeadlineAt",
          pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",ps."printJobId",
          ((pi.state='RESERVED' AND pi."pipelineState"='QUEUED' OR
            pi.state='CANCELLED' AND pi."pipelineState"='STOPPED')
            AND pi."attemptCount"=0 AND pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL
            AND pi."agentAckedAt" IS NULL AND pi."confirmationDeadlineAt" IS NULL
            AND pi."printConfirmedAt" IS NULL AND pi."deviceJobRef" IS NULL
            AND pi."currentRenderTokenHash" IS NULL AND pi."closedAt" IS NULL
            AND pi."frozenAt" IS NULL AND pi."failedAt" IS NULL
            AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
            AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)) AS "upgradeUnissued"
        FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printerId"=ANY(maintenance_printers)
          AND NOT (pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)
        ORDER BY pi.id LIMIT 513
      )
      SELECT jsonb_build_object(
        'jobs',coalesce((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.id) FROM (
          SELECT id,status,"printerId","pipelineState" FROM public."PrintJob"
          WHERE id IN (SELECT "printJobId" FROM unresolved)) j),'[]'::jsonb),
        'items',coalesce((SELECT jsonb_agg(to_jsonb(i)-'printJobId' ORDER BY i.id) FROM unresolved i),'[]'::jsonb),
        'settledHistory',jsonb_build_object('items',(SELECT count(*) FROM public."PrintItem" pi
          JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
          WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('PRINT_CONFIRMED','CLOSED') AND pi."printConfirmedAt" IS NOT NULL)))
        INTO maintenance_inventory;
      -- Completed diagnostic leases remain in the checkpoint audit history;
      -- only ambiguous leases require per-operation reconciliation evidence.
      maintenance_inventory:=maintenance_inventory||jsonb_build_object(
        'diagnostics',(SELECT coalesce(jsonb_object_agg(lease.key,lease.value),'{}'::jsonb)
          FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IS DISTINCT FROM 'CONFIRMED' AND lease.value->>'state' IS DISTINCT FROM 'REJECTED_PRE_DISPATCH'),
        'settledDiagnostics',(SELECT count(*) FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
          WHERE lease.value->>'state' IN ('CONFIRMED','REJECTED_PRE_DISPATCH')),
        'localDiagnostics',coalesce((SELECT jsonb_agg(jsonb_build_object('printerId',p.id,'job',p.metadata->'pendingLocalAgentTestLabel') ORDER BY p.id)
          FROM public."Printer" p WHERE p.id=ANY(maintenance_printers) AND p.metadata ? 'pendingLocalAgentTestLabel'
            AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IS DISTINCT FROM 'CONFIRMED'),'[]'::jsonb));
      -- LIMIT is a detection bound, never a truncated authorizable inventory.
      IF jsonb_array_length(maintenance_inventory->'items')>512 OR octet_length(maintenance_inventory::text)>1000000
      THEN RAISE EXCEPTION 'MAINTENANCE_WORKSET_TOO_LARGE' USING ERRCODE='54000',
        HINT='Keep dispatch fenced. Reconcile accepted work through its authenticated confirmation lifecycle. Do not split evidence, discard records or reset uncertain items; larger unresolved sets require a separately governed bounded reconciliation protocol.';
      END IF;
      IF p_operation IN ('MAINTENANCE_HOLD_READY','MAINTENANCE_HOLD_RELEASE') THEN
        IF p_payload->'windowsDrain'->>'localWorkIdle' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'socketClosed' IS DISTINCT FROM 'true'
           OR p_payload->'windowsDrain'->>'deviceIdle' IS DISTINCT FROM 'true'
           OR coalesce(p_payload->'windowsDrain'->>'journalSha256','') !~ '^[a-f0-9]{64}$'
           OR maintenance_inventory->'diagnostics'<>'{}'::jsonb
           OR maintenance_inventory->'localDiagnostics'<>'[]'::jsonb
           OR (terminal_decision IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
             WHERE NOT coalesce((item->>'state'='RESERVED' AND item->>'attemptCount'='0'
                 AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL
                 AND item->>'agentAckedAt' IS NULL AND item->>'deviceJobRef' IS NULL)
               OR (item->>'state'='FROZEN' AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
                 AND item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256'=p_payload->'windowsDrain'->>'journalSha256'),false)))
        THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
        IF terminal_decision IS NOT NULL THEN
          IF NOT coalesce(terminal_decision @> '{"maintenanceCompleted":true,"earlierOutputSegregated":true,"delayedOutputRiskAccepted":true}'
             AND terminal_decision->>'jobId' ~* '^[0-9a-f-]{36}$'
             AND p_payload->>'observationChallengeId' ~* '^[0-9a-f-]{36}$',false)
          THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
          SELECT j.id,j."batchId" INTO terminal_job FROM public."PrintJob" j
            WHERE j.id=terminal_decision->>'jobId' AND j."printerId"=printer_row.id
              AND j."manufacturerId"=actor."userId" AND j."printMode"='LOCAL_AGENT'
              AND j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION';
          IF NOT FOUND THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
          SELECT s.id INTO terminal_session FROM public."PrintSession" s
            WHERE s."printJobId"=terminal_job.id AND s."batchId"=terminal_job."batchId"
              AND s."manufacturerId"=actor."userId" AND s."printerId"=printer_row.id
              AND s."printerRegistrationId"=printer_row."printerRegistrationId" AND s.status='STOPPED';
          PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true),
            set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true),
            set_config('app.printing_operation','printing-readiness',true);
          SELECT value INTO prior_execution FROM public."SystemCheckpoint"
            WHERE key='connector-execution:'||printer_row."printerRegistrationId";
          PERFORM set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true),
            set_config('app.printing_batch_id',terminal_job."batchId",true);
          IF terminal_session IS NULL OR (prior_execution IS NOT NULL AND
             (prior_execution->>'state' IS DISTINCT FROM 'RELEASED' OR prior_execution->>'activatedAt' IS NULL))
             OR EXISTS (SELECT 1 FROM public."PrintJob" j WHERE j."printerId"=ANY(maintenance_printers)
                AND j.status IN ('PENDING','SENT','PAUSED'))
             OR EXISTS (SELECT 1 FROM public."PrintSession" s WHERE s."printerId"=ANY(maintenance_printers)
                AND s.status IN ('ACTIVE','PAUSED','RESUME_PENDING'))
             OR EXISTS (SELECT 1 FROM public."PrintJobChunk" c
                WHERE c."registrationId"=printer_row."printerRegistrationId"
                  AND c.status NOT IN ('CONFIRMED','FAILED','CANCELLED'))
             OR EXISTS (SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
                WHERE NOT coalesce((item->>'state'='CANCELLED' AND item->>'attemptCount'='0'
                   AND item->>'issuedAt' IS NULL AND item->>'dispatchedAt' IS NULL AND item->>'agentAckedAt' IS NULL
                   AND item->>'deviceJobRef' IS NULL AND item->>'printConfirmedAt' IS NULL
                   AND coalesce(item->'confirmationEvidence','null'::jsonb) IN ('null'::jsonb,'{}'::jsonb))
                 OR (item->>'printSessionId'=terminal_session AND item->>'state'='CANCELLED'
                   AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION' AND item->>'issuedAt' IS NOT NULL
                   AND item->>'dispatchedAt' IS NOT NULL AND item->>'agentAckedAt' IS NOT NULL
                   AND item->>'deviceJobRef' IS NULL AND item->>'printConfirmedAt' IS NULL
                   AND coalesce(item->'confirmationEvidence','null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)),false))
             OR NOT EXISTS (SELECT 1 FROM public."PrintItem" i WHERE i."printSessionId"=terminal_session
                AND i.state='CANCELLED' AND i."agentAckedAt" IS NOT NULL)
             OR EXISTS (SELECT 1 FROM public."PrintItem" i WHERE i."printSessionId"=terminal_session
                AND i.state='CANCELLED' AND i."agentAckedAt" IS NOT NULL AND NOT EXISTS (
                  SELECT 1 FROM public."QRCode" q WHERE q.id=i."qrCodeId" AND q."batchId"=terminal_job."batchId"
                    AND q."printJobId"=terminal_job.id AND q.status IN ('ACTIVATED','BLOCKED')
                    AND q."printedAt" IS NULL AND q."customerVerifiableAt" IS NULL))
          THEN RAISE EXCEPTION 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' USING ERRCODE='55000'; END IF;
          terminal_work_digest:=encode(sha256(convert_to(jsonb_build_array(terminal_decision,maintenance_inventory)::text,'UTF8')),'hex');
        END IF;
        maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'HOLD_READY' ELSE 'HOLD_RELEASE' END,
          actor."userId",jsonb_build_object('binding',maintenance_binding,
            'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
            'workDigest',coalesce(terminal_work_digest,encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'))));
        IF maintenance_snapshot->>'idempotent'='false' THEN
          IF terminal_decision IS NOT NULL AND p_operation='MAINTENANCE_HOLD_RELEASE' THEN
            IF EXISTS (SELECT 1 FROM public."PrintAuditEvent" e WHERE e."printJobId"=terminal_job.id
                AND e."eventType"='PRINT_TERMINAL_RECONCILED' AND e.metadata->>'registrationId'=printer_row."printerRegistrationId")
            THEN RAISE EXCEPTION 'PRINT_TERMINAL_RECONCILIATION_DENIED' USING ERRCODE='42501'; END IF;
            INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","eventType","actorId",metadata,"createdAt")
              VALUES(gen_random_uuid()::text,terminal_job."batchId",terminal_job.id,'PRINT_TERMINAL_RECONCILED',
                actor."userId",terminal_decision||jsonb_build_object('printerId',printer_row.id,
                  'registrationId',printer_row."printerRegistrationId",'holdAttemptId',maintenance_binding->>'attemptId',
                  'currentObservationChallengeId',p_payload->>'observationChallengeId',
                  'workDigest',terminal_work_digest,'journalSha256',p_payload->'windowsDrain'->>'journalSha256',
                  'historicalHostDisposition','UNKNOWN','physicalOutcome','UNKNOWN'),clock_timestamp());
          END IF;
          PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
            CASE p_operation WHEN 'MAINTENANCE_HOLD_READY' THEN 'CONNECTOR_MAINTENANCE_HOLD_READY'
              ELSE 'CONNECTOR_MAINTENANCE_HOLD_RELEASED' END,'Printer',printer_row.id,
            jsonb_build_object('attemptId',maintenance_binding->>'attemptId'));
        END IF;
        RETURN maintenance_snapshot;
      END IF;
      IF p_operation='MAINTENANCE_INVENTORY' THEN
        RETURN maintenance_snapshot||jsonb_build_object('inventory',maintenance_inventory,
          'workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex'));
      END IF;
      IF p_operation IN ('MAINTENANCE_CONSUME','MAINTENANCE_VERIFY','MAINTENANCE_RELEASE') THEN
        IF p_operation='MAINTENANCE_RELEASE' THEN p_payload:=p_payload||jsonb_build_object('binding',p_payload->'evidence'->'binding'); END IF;
        RETURN app_rls.printing_maintenance_gate(maintenance_scope,
          CASE p_operation WHEN 'MAINTENANCE_CONSUME' THEN 'CONSUME' WHEN 'MAINTENANCE_RELEASE' THEN 'RELEASE' ELSE 'VERIFY' END,actor."userId",
          p_payload||jsonb_build_object('workDigest',encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')));
      END IF;
      maintenance_binding:=p_payload->'evidence'->'binding';
      IF jsonb_typeof(maintenance_binding) IS DISTINCT FROM 'object' OR
        jsonb_typeof(p_payload->'evidence'->'reconciliations') IS DISTINCT FROM 'array' OR
        printer_row."printerRegistrationId" IS NULL OR maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
        OR p_payload->'evidence'->>'workDigest' IS DISTINCT FROM encode(sha256(convert_to(maintenance_inventory::text,'UTF8')),'hex')
        OR coalesce(p_payload->'evidence'->>'evidenceSha256','') !~ '^[a-f0-9]{64}$'
        OR coalesce((p_payload->'evidence'->>'expiresAt')::timestamptz,'-infinity')<=clock_timestamp()
        OR coalesce((p_payload->'evidence'->>'verifiedAt')::timestamptz,'-infinity')<(maintenance_snapshot->>'requestedAt')::timestamptz
        OR maintenance_binding->>'printerId' IS DISTINCT FROM printer_row.id
        OR maintenance_binding->>'registrationId' IS DISTINCT FROM printer_row."printerRegistrationId"
        OR maintenance_binding->>'tenantId' IS DISTINCT FROM scope_org
        OR maintenance_binding->>'manufacturerId' IS DISTINCT FROM printer_row."assignedUserId"
        OR maintenance_binding->>'fenceRequestId' IS DISTINCT FROM maintenance_snapshot->>'requestId'
        OR coalesce(maintenance_binding->>'attemptId','') !~* '^[0-9a-f-]{36}$'
        OR coalesce(maintenance_binding->>'sourceVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR coalesce(maintenance_binding->>'targetVersion','') !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
        OR maintenance_binding->>'sourceVersion'=maintenance_binding->>'targetVersion'
        OR string_to_array(maintenance_binding->>'targetVersion','.')::integer[]<=string_to_array(maintenance_binding->>'sourceVersion','.')::integer[]
        OR coalesce(maintenance_binding->>'statePath','')=''
        OR EXISTS(SELECT 1 FROM unnest(ARRAY['sourceSha256','targetSha256','installerSha256','stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256']) field
          WHERE coalesce(maintenance_binding->>field,'') !~ '^[a-f0-9]{64}$')
      THEN RAISE EXCEPTION 'MAINTENANCE_EVIDENCE_MISMATCH' USING ERRCODE='42501'; END IF;
      SELECT pr."agentId",pr."deviceFingerprint",pr."publicKeyPem" INTO STRICT maintenance_registration FROM public."PrinterRegistration" pr
        WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=printer_row."assignedUserId" AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL;
      IF maintenance_binding->>'publicKeySha256' IS DISTINCT FROM encode(sha256(convert_to(maintenance_registration."publicKeyPem",'UTF8')),'hex') OR
        maintenance_binding->>'agentId' IS DISTINCT FROM maintenance_registration."agentId" OR
        maintenance_binding->>'deviceFingerprint' IS DISTINCT FROM maintenance_registration."deviceFingerprint"
      THEN RAISE EXCEPTION 'MAINTENANCE_IDENTITY_MISMATCH' USING ERRCODE='42501'; END IF;
      -- Reconciliation is an audit record, never a retry/reset instruction or
      -- a claim that the legacy binary supports native drain acknowledgement.
      IF EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'items') item
        WHERE item->'upgradeUnissued' IS DISTINCT FROM 'true'::jsonb
          AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
          WHERE r->>'itemId'=item->>'id' AND (r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY')
            OR (r->>'outcome'='PROTECTED_UNKNOWN' AND item->>'state'='FROZEN'
              AND item->>'pipelineState'='NEEDS_OPERATOR_ACTION'
              AND item->'dispatchMetadata'->'upgradeNoReplay'->>'entrySha256'=r->>'reference'
              AND EXISTS (SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'isolationEvidence') proof
                WHERE proof->>'kind'='connector-work-inventory' AND proof->>'sha256'=
                  item->'dispatchMetadata'->'upgradeNoReplay'->>'journalSha256')))
            AND length(coalesce(r->>'reference',''))>0))
        OR EXISTS(SELECT 1 FROM jsonb_each(maintenance_inventory->'diagnostics') lease
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=lease.key AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(maintenance_inventory->'localDiagnostics') diagnostic
          WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_payload->'evidence'->'reconciliations') r
            WHERE r->>'diagnosticId'=diagnostic->'job'->>'testJobId' AND r->>'outcome' IN ('PHYSICAL_CONFIRMED','VOID_NO_REPLAY') AND length(coalesce(r->>'reference',''))>0))
      THEN RAISE EXCEPTION 'MAINTENANCE_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
      RETURN app_rls.printing_maintenance_gate(maintenance_scope,'AUTHORIZE',actor."userId",
        jsonb_build_object('binding',maintenance_binding,'tokenHash',p_payload->>'tokenHash',
          'expiresAt',p_payload->'evidence'->>'expiresAt','evidence',p_payload->'evidence'));
    END IF;
    RETURN app_rls.printing_maintenance_gate(maintenance_scope,
      CASE p_operation WHEN 'MAINTENANCE_REQUEST' THEN 'REQUEST' WHEN 'DIAGNOSTIC_LEASE' THEN 'LEASE' WHEN 'DIAGNOSTIC_COMPLETE' THEN 'COMPLETE' WHEN 'DIAGNOSTIC_ABORT' THEN 'ABORT' ELSE 'STATUS' END,
      actor."userId",p_payload||jsonb_build_object('requestId',p_request_id,'printerId',printer_row.id));
  END IF;
  IF p_operation IN ('UPDATE','DELETE','RELINK') THEN
    PERFORM app_rls.printing_maintenance_gate(CASE WHEN printer_row."printerRegistrationId" IS NOT NULL THEN jsonb_build_array('local',printer_row."printerRegistrationId")::text WHEN printer_row."gatewayId" IS NOT NULL THEN jsonb_build_array('gateway',printer_row."gatewayId",printer_row."orgId",printer_row."licenseeId",printer_row."assignedUserId")::text ELSE jsonb_build_array('printer',printer_row.id)::text END,'CHECK',NULL,jsonb_build_object('printerId',printer_row.id));
  END IF;

  IF p_operation='CREATE' THEN
    IF p_payload->>'connectionType' NOT IN ('NETWORK_DIRECT','NETWORK_IPP')
       OR length(btrim(coalesce(p_payload->>'name',''))) NOT BETWEEN 2 AND 180
       OR nullif(p_payload->>'gatewaySecretHash','') IS NOT NULL
          AND p_payload->>'gatewaySecretHash' !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    INSERT INTO public."Printer"(
      id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewaySecretHash",
      "gatewayStatus","gatewayLastError","orgId","licenseeId","createdByUserId","isActive",
      "isDefault","capabilitySummary","calibrationProfile","createdAt","updatedAt"
    ) VALUES (
      new_id,btrim(p_payload->>'name'),nullif(btrim(p_payload->>'vendor'),''),
      nullif(btrim(p_payload->>'model'),''),
      (p_payload->>'connectionType')::public."PrinterConnectionType",
      coalesce(nullif(p_payload->>'commandLanguage',''),'AUTO')::public."PrinterCommandLanguage",
      nullif(btrim(p_payload->>'ipAddress'),''),nullif(btrim(p_payload->>'host'),''),
      coalesce((p_payload->>'port')::integer,
        CASE WHEN p_payload->>'connectionType'='NETWORK_IPP' THEN 631 ELSE 9100 END),
      nullif(btrim(p_payload->>'resourcePath'),''),
      coalesce((p_payload->>'tlsEnabled')::boolean,false),nullif(btrim(p_payload->>'printerUri'),''),
      coalesce(nullif(p_payload->>'deliveryMode',''),'DIRECT')::public."PrinterDeliveryMode",
      nullif(p_payload->>'gatewayId',''),nullif(p_payload->>'gatewaySecretHash',''),
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'PENDING' END,
      CASE WHEN p_payload->>'deliveryMode'='SITE_GATEWAY' THEN 'Gateway has not checked in yet.' END,
      scope_org,scope_licensee,actor."userId",coalesce((p_payload->>'isActive')::boolean,true),
      coalesce((p_payload->>'isDefault')::boolean,false),p_payload->'capabilitySummary',
      p_payload->'calibrationProfile',now_at,now_at
    ) RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='UPDATE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       AND p_payload - ARRAY['lastValidationStatus','lastValidationMessage','metadata']::text[] <> '{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."Printer" SET
      name=coalesce(nullif(btrim(p_payload->>'name'),''),name),
      vendor=CASE WHEN p_payload ? 'vendor' THEN nullif(btrim(p_payload->>'vendor'),'') ELSE vendor END,
      model=CASE WHEN p_payload ? 'model' THEN nullif(btrim(p_payload->>'model'),'') ELSE model END,
      "commandLanguage"=coalesce(nullif(p_payload->>'commandLanguage','')::public."PrinterCommandLanguage","commandLanguage"),
      "ipAddress"=CASE WHEN p_payload ? 'ipAddress' THEN nullif(btrim(p_payload->>'ipAddress'),'') ELSE "ipAddress" END,
      host=CASE WHEN p_payload ? 'host' THEN nullif(btrim(p_payload->>'host'),'') ELSE host END,
      port=coalesce((p_payload->>'port')::integer,port),
      "resourcePath"=CASE WHEN p_payload ? 'resourcePath' THEN nullif(btrim(p_payload->>'resourcePath'),'') ELSE "resourcePath" END,
      "tlsEnabled"=coalesce((p_payload->>'tlsEnabled')::boolean,"tlsEnabled"),
      "printerUri"=CASE WHEN p_payload ? 'printerUri' THEN nullif(btrim(p_payload->>'printerUri'),'') ELSE "printerUri" END,
      "deliveryMode"=coalesce(nullif(p_payload->>'deliveryMode','')::public."PrinterDeliveryMode","deliveryMode"),
      "gatewayId"=coalesce(nullif(p_payload->>'gatewayId',''),"gatewayId"),
      "gatewaySecretHash"=coalesce(nullif(p_payload->>'gatewaySecretHash',''),"gatewaySecretHash"),
      "gatewayStatus"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'PENDING' ELSE "gatewayStatus" END,
      "gatewayLastError"=CASE WHEN p_payload ? 'gatewaySecretHash' THEN 'Gateway has not checked in yet.' ELSE "gatewayLastError" END,
      "isActive"=coalesce((p_payload->>'isActive')::boolean,"isActive"),
      "isDefault"=coalesce((p_payload->>'isDefault')::boolean,"isDefault"),
      "capabilitySummary"=coalesce(p_payload->'capabilitySummary',"capabilitySummary"),
      "calibrationProfile"=coalesce(p_payload->'calibrationProfile',"calibrationProfile"),
      metadata=coalesce(p_payload->'metadata',metadata),
      "lastValidatedAt"=CASE WHEN p_payload ? 'lastValidationStatus' THEN now_at ELSE "lastValidatedAt" END,
      "lastValidationStatus"=coalesce(nullif(left(p_payload->>'lastValidationStatus',80),''),"lastValidationStatus"),
      "lastValidationMessage"=CASE WHEN p_payload ? 'lastValidationMessage'
        THEN nullif(left(p_payload->>'lastValidationMessage',500),'') ELSE "lastValidationMessage" END,
      "updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
	  ELSIF p_operation='RELINK' THEN
	    PERFORM set_config(
	      'app.printing_registration_id',
	      coalesce(nullif(p_payload->>'printerRegistrationId',''),''),
	      true
	    );
	    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=nullif(p_payload->>'printerRegistrationId','')
        AND pr."userId"=actor."userId" AND pr."trustStatus"='TRUSTED'
        AND pr."revokedAt" IS NULL
    ) OR NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND pa."trustValid" AND pa."signatureValid" AND pa."expiresAt">now_at
        AND EXISTS (
          SELECT 1 FROM jsonb_array_elements(coalesce(pa.metadata->'printers','[]'::jsonb)) inventory
          WHERE coalesce(inventory->>'printerId',inventory->>'id')=nullif(p_payload->>'nativePrinterId','')
        )
    ) THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM app_rls.printing_maintenance_gate(jsonb_build_array('local',p_payload->>'printerRegistrationId')::text,'CHECK',NULL,'{}'::jsonb);
    UPDATE public."Printer" SET "isDefault"=false,"updatedAt"=now_at
      WHERE "assignedUserId"=actor."userId" AND "connectionType"='LOCAL_AGENT'
        AND id<>p_printer_id;
    UPDATE public."Printer" SET
      "printerRegistrationId"=NULL,"nativePrinterId"=NULL,
      "agentId"=NULL,"deviceFingerprint"=NULL,
      "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RELINKED',
      "lastValidationMessage"='Superseded by an explicit printer relink',
      "updatedAt"=now_at
      WHERE id<>p_printer_id
        AND "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId','')
        AND "nativePrinterId"=nullif(p_payload->>'nativePrinterId','')
        AND "assignedUserId"=actor."userId"
        AND "orgId" IS NOT DISTINCT FROM scope_org
        AND "licenseeId" IS NOT DISTINCT FROM scope_licensee
        AND "connectionType"='LOCAL_AGENT';
    UPDATE public."Printer" SET
      "printerRegistrationId"=nullif(p_payload->>'printerRegistrationId',''),
      "nativePrinterId"=nullif(p_payload->>'nativePrinterId',''),
      "agentId"=nullif(p_payload->>'agentId',''),
      "deviceFingerprint"=nullif(p_payload->>'deviceFingerprint',''),
      "assignedUserId"=actor."userId","isActive"=true,"isDefault"=true,
      "lastSeenAt"=now_at,"lastValidatedAt"=now_at,"lastValidationStatus"='READY',
      "lastValidationMessage"=NULL,"updatedAt"=now_at
      WHERE id=p_printer_id
      RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
        "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
        "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
        "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
        "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
        "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  ELSIF p_operation='RETIRE' THEN
    IF actor.role<>'MANUFACTURER_ADMIN' OR printer_row."connectionType"<>'LOCAL_AGENT'
       OR printer_row."printerRegistrationId" IS NULL OR coalesce(p_payload,'{}'::jsonb)<>'{}'::jsonb
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    SELECT pr.id,pr."trustStatus",pr."revokedAt" INTO maintenance_registration
      FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM scope_org
        AND pr."licenseeId" IS NOT DISTINCT FROM scope_licensee FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    maintenance_scope:=jsonb_build_array('local',maintenance_registration.id)::text;
    maintenance_snapshot:=app_rls.printing_maintenance_gate(maintenance_scope,'STATUS',actor."userId",'{}'::jsonb);
    IF maintenance_snapshot->>'state'='DISPATCH_FENCED'
       AND maintenance_registration."trustStatus"='REVOKED'
       AND maintenance_registration."revokedAt" IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public."Printer" p
         WHERE p."printerRegistrationId"=maintenance_registration.id AND p."isActive")
    THEN RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',true,'dispatchFenced',true); END IF;
    IF maintenance_snapshot->>'state'<>'DISPATCH_FENCED'
       OR maintenance_snapshot->>'requestedBy' IS DISTINCT FROM actor."userId"
       OR coalesce((maintenance_snapshot->>'upgradeInProgress')::boolean,true)
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_FENCE_REQUIRED' USING ERRCODE='55000'; END IF;
    SELECT array_agg(p.id ORDER BY p.id) INTO maintenance_printers FROM public."Printer" p
      WHERE p."printerRegistrationId"=maintenance_registration.id
        AND p."assignedUserId"=actor."userId"
        AND p."orgId" IS NOT DISTINCT FROM scope_org
        AND p."licenseeId" IS NOT DISTINCT FROM scope_licensee;
    IF maintenance_printers IS NULL OR NOT printer_row.id=ANY(maintenance_printers)
    THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.printing_maintenance_printers',to_json(maintenance_printers)::text,true),
            set_config('app.printing_operation','printing-printer-admin-maintenance_inventory',true);
    SELECT EXISTS (SELECT 1 FROM public."PrintItem" pi
      JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
      WHERE ps."printerId"=ANY(maintenance_printers) AND pi.state IN ('ISSUED','AGENT_ACKED'))
      INTO retirement_in_flight;
    PERFORM set_config('app.printing_operation','printing-printer-admin-retire',true);
    IF retirement_in_flight OR EXISTS (
      SELECT 1 FROM jsonb_each(coalesce(maintenance_snapshot->'diagnostics','{}'::jsonb)) lease
      WHERE lease.value->>'state'='ACCEPTED') OR EXISTS (
      SELECT 1 FROM public."Printer" p WHERE p.id=ANY(maintenance_printers)
        AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
    THEN RAISE EXCEPTION 'CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED' USING ERRCODE='55000'; END IF;
    UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED',"revokedAt"=coalesce("revokedAt",now_at),
      "trustReason"='Manufacturer retired connector',"updatedAt"=now_at
      WHERE id=maintenance_registration.id;
    UPDATE public."Printer" SET "isActive"=false,"isDefault"=false,
      "lastValidationStatus"='RETIRED',"lastValidationMessage"='Connector registration retired',
      "updatedAt"=now_at WHERE "printerRegistrationId"=maintenance_registration.id
      AND "assignedUserId"=actor."userId" AND "orgId" IS NOT DISTINCT FROM scope_org
      AND "licenseeId" IS NOT DISTINCT FROM scope_licensee;
    PERFORM app_rls.printing_write_audit(actor."userId",actor.role,scope_org,scope_licensee,
      'PRINTER_RETIRED','Printer',printer_row.id,jsonb_build_object('registrationId',maintenance_registration.id));
    RETURN jsonb_build_object('printerId',printer_row.id,'registrationId',maintenance_registration.id,
      'retired',true,'idempotent',false,'dispatchFenced',true);
  ELSIF p_operation='DELETE' THEN
    IF printer_row."connectionType"='LOCAL_AGENT'
       OR EXISTS (SELECT 1 FROM public."PrintJob" j
         WHERE j."printerId"=printer_row.id AND j.status IN ('PENDING','SENT','PAUSED'))
    THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
    DELETE FROM public."Printer" p WHERE p.id=p_printer_id
    RETURNING id,name,vendor,model,"connectionType","commandLanguage","ipAddress",host,port,
      "resourcePath","tlsEnabled","printerUri","deliveryMode","gatewayId","gatewayLastSeenAt",
      "gatewayStatus","gatewayLastError","nativePrinterId","agentId","deviceFingerprint",
      "printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive",
      "isDefault","lastSeenAt","lastValidatedAt","lastValidationStatus","lastValidationMessage",
      "capabilitySummary","calibrationProfile",metadata,"createdAt","updatedAt" INTO printer_row;
  END IF;

  audit_action:=CASE p_operation
    WHEN 'AUDIT_TEST' THEN 'PRINTER_TESTED'
    WHEN 'AUDIT_TEST_LABEL_ATTENTION' THEN 'PRINTER_TEST_LABEL_ATTENTION'
    WHEN 'AUDIT_TEST_LABEL_CONFIRMED' THEN 'PRINTER_TEST_LABEL_CONFIRMED'
    WHEN 'AUDIT_TEST_LABEL_QUEUED' THEN 'PRINTER_TEST_LABEL_QUEUED'
    WHEN 'AUDIT_DISCOVERY' THEN 'PRINTER_DISCOVERED'
    ELSE 'PRINTER_'||p_operation END;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,scope_org,scope_licensee,
    audit_action,'Printer',printer_row.id,
    jsonb_build_object('connectionType',printer_row."connectionType",
      'deliveryMode',printer_row."deliveryMode",
      'evidence',coalesce(p_payload->'evidence','{}'::jsonb))
  );
  RETURN to_jsonb(printer_row)||jsonb_build_object('removed',p_operation='DELETE');
END
$fn$;
CREATE OR REPLACE FUNCTION app_rls.printing_prior_job_recovery_required(p_printer_id text, p_excluded_job_id text, p_execution_state jsonb)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (SELECT 1 FROM public."PrintJob" prior_job
    WHERE prior_job."printerId"=p_printer_id AND prior_job.id IS DISTINCT FROM p_excluded_job_id
      AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
      AND NOT (prior_job.status='STOPPED' AND EXISTS (
        SELECT 1 FROM public."PrintAuditEvent" e JOIN public."Printer" p ON p.id=p_printer_id
        WHERE e."printJobId"=prior_job.id AND e."batchId"=prior_job."batchId"
          AND e."eventType"='PRINT_TERMINAL_RECONCILED' AND e.metadata->>'printerId'=p.id
          AND e.metadata->>'registrationId'=p."printerRegistrationId"))
      AND NOT coalesce((prior_job.status='STOPPED' AND p_execution_state->>'coverageVersion'='1'
        AND p_execution_state->>'activatedAt' IS NOT NULL AND coalesce((p_execution_state->'clearedJobs') ? prior_job.id,false)),false));
$function$;

-- Install as the existing printing auth-function owner before enabling the
-- upgrade challenge route. Replace mscqr_rls_cert_app with the exact application role.
CREATE OR REPLACE FUNCTION app_rls.printing_upgrade_device_binding(
  p_capability text, p_request_id text, p_printer_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public
AS $fn$
DECLARE
  printer_row record;
  registration_row record;
  session_row record;
  maintenance_status jsonb;
  stopped_fence_id text;
  session_binding_valid boolean;
BEGIN
  IF session_user <> 'mscqr_rls_cert_app' OR p_printer_id !~* '^[0-9a-f-]{36}$'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  -- The existing function validates the capability, actor and manufacturer
  -- scope, and establishes the transaction-local printing RLS context.
  maintenance_status:=app_rls.printing_printer_administration(
    p_capability,'printing-printer-admin',p_request_id,'MAINTENANCE_STATUS',p_printer_id,'{}'::jsonb);
  IF current_setting('app.printing_role',true)<>'MANUFACTURER_ADMIN'
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT p.id,p."assignedUserId",p."orgId",p."licenseeId",p."printerRegistrationId",
    p."nativePrinterId",p."agentId",p."deviceFingerprint",p."isActive"
    INTO STRICT printer_row FROM public."Printer" p
    WHERE p.id=p_printer_id AND p."assignedUserId"=current_setting('app.printing_user_id',true);
  IF NOT printer_row."isActive" OR printer_row."printerRegistrationId" IS NULL
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT r.id,r."userId",r."orgId",r."licenseeId",r."agentId",r."deviceFingerprint",
    r."publicKeyPem",r."trustStatus",r."approvedAt",r."revokedAt"
    INTO STRICT registration_row FROM public."PrinterRegistration" r
    WHERE r.id=printer_row."printerRegistrationId";
  IF registration_row."userId" IS DISTINCT FROM printer_row."assignedUserId" OR
     registration_row."orgId" IS DISTINCT FROM printer_row."orgId" OR
     registration_row."licenseeId" IS DISTINCT FROM printer_row."licenseeId" OR
     registration_row."agentId" IS DISTINCT FROM printer_row."agentId" OR
     registration_row."deviceFingerprint" IS DISTINCT FROM printer_row."deviceFingerprint" OR
     registration_row."trustStatus"<>'TRUSTED' OR registration_row."approvedAt" IS NULL OR
     registration_row."revokedAt" IS NOT NULL OR nullif(registration_row."publicKeyPem",'') IS NULL
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.printing_registration_id',registration_row.id,true),
    set_config('app.printing_operation','printing-readiness',true);
  SELECT s.id,s.metadata->>'connectorVersion' AS "connectorVersion",s."connectionState",s."agentId",s."deviceFingerprint",s."publicKeyFingerprint",s."selectedPrinterId"
    INTO session_row FROM public."PrinterAgentSession" s
    WHERE s."registrationId"=registration_row.id AND s."connectionState"='CONNECTED'
      AND s."revokedAt" IS NULL AND s."expiresAt">transaction_timestamp()
      AND s."lastSignedHeartbeatAt">transaction_timestamp()-interval '35 seconds'
    ORDER BY s."lastSignedHeartbeatAt" DESC LIMIT 1;
  IF session_row."connectorVersion" IS NULL AND maintenance_status->>'state'='DISPATCH_FENCED' AND
     NOT EXISTS (SELECT 1 FROM public."PrinterAgentSession" active
       WHERE active."registrationId"=registration_row.id AND active."connectionState"='CONNECTED'
         AND active."revokedAt" IS NULL AND active."expiresAt">transaction_timestamp())
  THEN
    -- The stopped path can use the registration when the signed installer
    -- independently verifies the certified predecessor and the device key.
    stopped_fence_id:=nullif(maintenance_status->>'requestId','');
    SELECT s.id,s.metadata->>'connectorVersion' AS "connectorVersion",s."connectionState",s."agentId",s."deviceFingerprint",
      s."publicKeyFingerprint",s."selectedPrinterId"
      INTO session_row FROM public."PrinterAgentSession" s
      WHERE s."registrationId"=registration_row.id AND s."connectionState"='DISCONNECTED'
        AND s.metadata->>'connectorVersion' ~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$'
      ORDER BY s."lastSignedHeartbeatAt" DESC LIMIT 1;
  END IF;
  session_binding_valid:=NOT (session_row."agentId" IS DISTINCT FROM registration_row."agentId" OR
     session_row."deviceFingerprint" IS DISTINCT FROM registration_row."deviceFingerprint" OR
     session_row."publicKeyFingerprint" IS DISTINCT FROM encode(sha256(convert_to(registration_row."publicKeyPem",'UTF8')),'hex') OR
     (session_row."selectedPrinterId" IS DISTINCT FROM printer_row.id AND
      session_row."selectedPrinterId" IS DISTINCT FROM printer_row."nativePrinterId") OR
     session_row."connectorVersion" IS NULL OR
     session_row."connectorVersion" !~ '^[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?$');
  IF stopped_fence_id IS NULL AND NOT session_binding_valid
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  RETURN jsonb_build_object('agentId',registration_row."agentId",
    'deviceFingerprint',registration_row."deviceFingerprint",'manufacturerId',printer_row."assignedUserId",
    'tenantId',printer_row."orgId",'printerId',printer_row.id,
    'registrationId',registration_row.id,'publicKeyPem',registration_row."publicKeyPem",
    'sourceVersion',CASE WHEN session_binding_valid THEN session_row."connectorVersion" END,
    'historicalSession',session_binding_valid AND coalesce(session_row."connectionState"='DISCONNECTED',false))
    || CASE WHEN session_binding_valid AND session_row."connectionState"='CONNECTED' THEN jsonb_build_object('sessionId',session_row.id) ELSE '{}'::jsonb END
    || CASE WHEN stopped_fence_id IS NOT NULL THEN jsonb_build_object('stoppedFenceRequestId',stopped_fence_id) ELSE '{}'::jsonb END;
END
$fn$;
REVOKE ALL ON FUNCTION app_rls.printing_upgrade_device_binding(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_rls.printing_upgrade_device_binding(text,text,text) TO "mscqr_rls_cert_app";
GRANT EXECUTE ON FUNCTION app_rls.printing_connector_event(text,text,text,text,timestamp without time zone,text,text,text,text,text,text,text,jsonb) TO "mscqr_rls_cert_app";
GRANT EXECUTE ON FUNCTION app_rls.printing_printer_administration(text,text,text,text,text,jsonb) TO "mscqr_rls_cert_app";
GRANT EXECUTE ON FUNCTION app_rls.printing_reissue_request(text,text,text,text,text,text,integer,text,text,text,text) TO "mscqr_rls_cert_app";
GRANT EXECUTE ON FUNCTION app_rls.printing_upgrade_handoff(text,text,jsonb) TO "mscqr_rls_cert_app";
GRANT EXECUTE ON FUNCTION app_rls.printing_upgrade_protect_unknown(text,text,text,text,text,jsonb) TO "mscqr_rls_cert_app";
RESET ROLE;
DO $$ BEGIN
  IF NOT pg_has_role(session_user,'mscqr_rls_cert_owner','SET') THEN RAISE EXCEPTION 'administrative executor lacks SET authority for mscqr_rls_cert_owner'; END IF;
END $$;
SET ROLE "mscqr_rls_cert_owner";
REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_rls_cert_auth_owner";
RESET ROLE;
TRUNCATE mscqr_rls_install.expected_routine;
INSERT INTO mscqr_rls_install.expected_routine(
  schema_name,routine_name,identity_arguments,result_type,routine_kind,owner_name,language_name,volatility,
  security_definer,leakproof,strict,parallel_mode,configuration,source_body,acl_rows
)
SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_function_result(p.oid),p.prokind::text,
  owner_role.rolname,l.lanname,p.provolatile::text,p.prosecdef,p.proleakproof,p.proisstrict,p.proparallel::text,
  p.proconfig,p.prosrc,
  COALESCE((
    SELECT jsonb_agg(jsonb_build_array(COALESCE(grantee.rolname,'PUBLIC'),grantor.rolname,acl.privilege_type,acl.is_grantable)
      ORDER BY COALESCE(grantee.rolname,'PUBLIC'),grantor.rolname,acl.privilege_type,acl.is_grantable)
    FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
    LEFT JOIN pg_roles grantee ON grantee.oid=acl.grantee
    JOIN pg_roles grantor ON grantor.oid=acl.grantor
  ),'[]'::jsonb)
FROM pg_proc p
JOIN pg_namespace n ON n.oid=p.pronamespace
JOIN pg_roles owner_role ON owner_role.oid=p.proowner
JOIN pg_language l ON l.oid=p.prolang
WHERE n.nspname IN ('app_rls','app_auth','app_public','app_ops');
COMMIT;
