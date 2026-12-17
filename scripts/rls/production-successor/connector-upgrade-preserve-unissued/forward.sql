SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
GRANT CREATE ON SCHEMA app_rls TO mscqr_prd_rls_phase2_auth_owner;
SET LOCAL ROLE mscqr_prd_rls_phase2_auth_owner;
CREATE OR REPLACE FUNCTION app_rls.printing_maintenance_gate(p_scope text, p_operation text, p_actor text, p_details jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE checkpoint_key text; current_value jsonb;
BEGIN
  IF session_user NOT IN ('mscqr_prd_rls_phase2_app','mscqr_prd_rls_phase2_worker')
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
  IF session_user <> 'mscqr_prd_rls_phase2_app' OR p_journal_sha256 IS NULL OR p_journal_sha256 !~ '^[a-f0-9]{64}$' OR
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
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
REVOKE CREATE ON SCHEMA app_rls FROM mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
