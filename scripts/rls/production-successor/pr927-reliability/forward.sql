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
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.batch_reservable_qr_summaries(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text,batch_ids text[])
RETURNS TABLE(batch_id text,item_count bigint,start_code text,end_code text,accounting jsonb)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE
  fingerprint text;
  focus_id text := NULLIF(btrim(focus_batch_id),'');
  allowed_count bigint;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR batch_ids IS NULL OR cardinality(batch_ids) NOT BETWEEN 1 AND 500
     OR cardinality(batch_ids)<>(SELECT count(DISTINCT id) FROM unnest(batch_ids) id)
     OR EXISTS (SELECT 1 FROM unnest(batch_ids) id
       WHERE id IS NULL OR id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;

  IF focus_id IS NULL THEN
    SELECT count(*) INTO allowed_count FROM public."Batch" b
    WHERE b."id"=ANY(batch_ids) AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=b."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
)));
  ELSE
    WITH focus AS MATERIALIZED (
      SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id") AS source_id
      FROM public."Batch" f WHERE f."id"=focus_id AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND f."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND f."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=f."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
)))
    )
    SELECT count(*) INTO allowed_count FROM public."Batch" b JOIN focus f ON b."licenseeId"=f."licenseeId"
    WHERE b."id"=ANY(batch_ids)
      AND (b."id"=f.source_id OR b."parentBatchId"=f.source_id OR b."rootBatchId"=f.source_id);
  END IF;
  IF allowed_count<>cardinality(batch_ids) THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  RETURN QUERY
  SELECT ids.id,count(*) FILTER (WHERE available),min(serial) FILTER (WHERE available),max(serial) FILTER (WHERE available),
    jsonb_build_object(
      'totalAllocated',count(bucket),
      'available',count(*) FILTER (WHERE bucket='available'),
      'reservedInProgress',count(*) FILTER (WHERE bucket='reservedInProgress'),
      'confirmedPrinted',count(*) FILTER (WHERE bucket='confirmedPrinted'),
      'awaitingRecovery',count(*) FILTER (WHERE bucket='awaitingRecovery'),
      'retiredBlocked',count(*) FILTER (WHERE bucket='retiredBlocked'),
      'needsReconciliation',count(*) FILTER (WHERE bucket='needsReconciliation'),
      'scanned',count(*) FILTER (WHERE status='SCANNED'),
      'redeemed',count(*) FILTER (WHERE status='REDEEMED'),
      'statusCounts',jsonb_build_object(
        'dormant',count(*) FILTER (WHERE status='DORMANT'),
        'active',count(*) FILTER (WHERE status='ACTIVE'),
        'activated',count(*) FILTER (WHERE status='ACTIVATED'),
        'allocated',count(*) FILTER (WHERE status='ALLOCATED'),
        'printed',count(*) FILTER (WHERE status='PRINTED'),
        'redeemed',count(*) FILTER (WHERE status='REDEEMED'),
        'blocked',count(*) FILTER (WHERE status='BLOCKED'),
        'scanned',count(*) FILTER (WHERE status='SCANNED')),
      'activePrintRun',EXISTS (
        SELECT 1 FROM public."PrintJob" active_job
        JOIN public."PrintSession" active_session ON active_session."printJobId"=active_job.id
        JOIN public."Batch" active_batch ON active_batch.id=active_job."batchId"
        WHERE active_job."batchId"=ids.id AND active_job."manufacturerId"=active_batch."manufacturerId"
          AND active_job.status IN ('PENDING','SENT','PAUSED')
          AND active_session.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
      ))
  FROM (SELECT DISTINCT unnest(batch_ids) AS id) ids
  -- Stream the protected rows into the aggregate without a materialized inventory CTE.
  LEFT JOIN (
    SELECT *,CASE
      WHEN status='BLOCKED' THEN 'retiredBlocked'
      WHEN current_binding AND status IN ('PRINTED','SCANNED','REDEEMED') AND
        item_state IN ('PRINT_CONFIRMED','CLOSED') AND "printConfirmedAt" IS NOT NULL THEN 'confirmedPrinted'
      WHEN available THEN 'available'
      WHEN current_binding AND status='ACTIVATED' AND item_state IN ('RESERVED','ISSUED','AGENT_ACKED')
        AND session_status IN ('ACTIVE','PAUSED','RESUME_PENDING','RETRY_WAITING')
        AND job_status IN ('PENDING','SENT','PAUSED')
        AND job_pipeline<>'NEEDS_OPERATOR_ACTION' AND item_pipeline<>'NEEDS_OPERATOR_ACTION'
        AND ("confirmationDeadlineAt" IS NULL OR "confirmationDeadlineAt">=transaction_timestamp()) THEN 'reservedInProgress'
      WHEN "printConfirmedAt" IS NULL AND (has_evidence OR item_state IN ('FROZEN','ISSUED','AGENT_ACKED')
        OR job_pipeline='NEEDS_OPERATOR_ACTION') THEN 'awaitingRecovery'
      ELSE 'needsReconciliation' END AS bucket
    FROM (
      SELECT qcode."batchId",qcode.status,coalesce(qcode."displayCode",qcode.code) AS serial,
        pi.state AS item_state,ps.status AS session_status,pj.status AS job_status,pj."pipelineState" AS job_pipeline,
        pi."printConfirmedAt",pi."confirmationDeadlineAt",pi."pipelineState" AS item_pipeline,
        (pi."issuedAt" IS NOT NULL OR pi."dispatchedAt" IS NOT NULL OR pi."agentAckedAt" IS NOT NULL OR
          pi."deviceJobRef" IS NOT NULL OR coalesce(pi."dispatchMetadata",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb) OR
          coalesce(pi."confirmationEvidence",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb)) AS has_evidence,
        (qcode."printJobId"=pj.id AND ps."batchId"=qcode."batchId" AND pj."batchId"=qcode."batchId") AS current_binding,
        (qcode.status='ALLOCATED' AND qcode."printJobId" IS NULL
        AND (pi.id IS NULL OR (pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
          AND pi."deviceJobRef" IS NULL AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND ps."batchId"=qcode."batchId" AND pj."batchId"=qcode."batchId" AND pi."printConfirmedAt" IS NULL
          AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND ((pi.state IN ('FAILED','FROZEN') AND ps.status IN ('CANCELLED','FAILED') AND pj.status IN ('CANCELLED','FAILED')
            AND (pi."deadLetterReason" IN ('operator_abandoned_unconfirmed_run','pre_dispatch_failure','connector_payload_validation_failed_before_dispatch','printer_agent_payload_failed_before_dispatch')
              OR pi."failureReason" ILIKE ANY(ARRAY['%operator closed unconfirmed failed print run%','%operator abandoned unconfirmed print run%','%before any printer acknowledgement%','%pre-dispatch%','%pre dispatch%'])))
            OR (pi.state='CANCELLED' AND ps.status='STOPPED' AND pj.status IN ('STOPPED','PARTIALLY_COMPLETED')))))) AS available
      FROM public."QRCode" qcode
      LEFT JOIN public."PrintItem" pi ON pi."qrCodeId"=qcode."id"
      LEFT JOIN public."PrintSession" ps ON ps."id"=pi."printSessionId"
      LEFT JOIN public."PrintJob" pj ON pj."id"=ps."printJobId"
      WHERE qcode."batchId"=ANY(batch_ids)
    ) inventory
  ) classified ON classified."batchId"=ids.id
  GROUP BY ids.id;
END
$function$;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.operational_manufacturer_memberships()
RETURNS TABLE ("licenseeId" text, "orgId" text, "isPrimary" boolean, "updatedAt" timestamp without time zone)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls ROWS 100 AS $fn$
BEGIN
  RETURN QUERY
  SELECT ml."licenseeId",l."orgId",ml."isPrimary",ml."updatedAt"
  FROM public."ManufacturerLicenseeLink" ml
  JOIN public."Licensee" l ON l."id"=ml."licenseeId"
  JOIN public."Organization" o ON o."id"=l."orgId"
  WHERE ml."manufacturerId"=app_rls.current_user_id()
    AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
END
$fn$;
REVOKE ALL ON FUNCTION app_rls.operational_manufacturer_memberships() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_rls.operational_manufacturer_memberships() TO mscqr_prd_rls_phase2_auth_owner;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_batch_allowed(candidate_batch_id text,focus_batch_id text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE focus_id text := NULLIF(btrim(focus_batch_id),''); focus_licensee_id text; source_batch_id text;
BEGIN
  IF candidate_batch_id IS NULL OR candidate_batch_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN RETURN FALSE; END IF;
  IF focus_id IS NULL THEN
    RETURN EXISTS (SELECT 1 FROM public."Batch" b WHERE b."id"=candidate_batch_id AND (
      ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id())
      OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))
    ));
  END IF;
  SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id") INTO focus_licensee_id,source_batch_id
  FROM public."Batch" f WHERE f."id"=focus_id AND (
    ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND f."licenseeId"=app_rls.current_licensee_id())
    OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND f."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=f."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))
  );
  IF NOT FOUND THEN RETURN FALSE; END IF;
  RETURN EXISTS (SELECT 1 FROM public."Batch" b WHERE b."id"=candidate_batch_id AND b."licenseeId"=focus_licensee_id
    AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id));
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_rows(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text,page_limit integer,page_offset integer)
RETURNS TABLE(row_data jsonb) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE fingerprint text; focus_licensee_id text; source_batch_id text;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR page_limit IS NULL OR page_offset IS NULL
     OR page_limit NOT BETWEEN 0 AND 500 OR page_offset<0
     OR (focus_batch_id IS NULL AND page_limit=0)
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  IF focus_batch_id IS NOT NULL THEN
    SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id")
      INTO focus_licensee_id,source_batch_id
    FROM public."Batch" f WHERE f."id"=focus_batch_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  END IF;
  RETURN QUERY
  WITH page AS MATERIALIZED (
  SELECT b."id" AS id,b."manufacturerId" AS manufacturer_id,
    b."updatedAt" AS updated_at,b."createdAt" AS created_at,
    to_jsonb(b) || jsonb_build_object(
    'licensee',jsonb_build_object('id',l."id",'name',l."name",'prefix',l."prefix"),
    'manufacturer',CASE WHEN m."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',m."id",'name',m."name",'email',m."email") END
  ) || CASE WHEN focus_batch_id IS NULL THEN jsonb_build_object(
    'parentBatch',CASE WHEN parent_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',parent_b."id",'name',parent_b."name") END,
    'rootBatch',CASE WHEN root_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',root_b."id",'name',root_b."name") END
  ) ELSE '{}'::jsonb END AS data
  FROM public."Batch" b
  JOIN public."Licensee" l ON l."id"=b."licenseeId"
  LEFT JOIN public."User" m ON m."id"=b."manufacturerId"
  LEFT JOIN public."Batch" parent_b ON parent_b."id"=b."parentBatchId"
  LEFT JOIN public."Batch" root_b ON root_b."id"=b."rootBatchId"
  WHERE (focus_batch_id IS NULL AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))))
     OR (focus_batch_id IS NOT NULL AND b."licenseeId"=focus_licensee_id
       AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id))
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN b."updatedAt" END DESC,
           CASE WHEN focus_batch_id IS NULL THEN b."createdAt" END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."createdAt" END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."id" END ASC
  LIMIT CASE WHEN focus_batch_id IS NULL THEN page_limit ELSE 2147483647 END
  OFFSET CASE WHEN focus_batch_id IS NULL THEN page_offset ELSE 0 END
  ), parent_counts AS (
    SELECT qr."batchId" AS batch_id,count(*) AS total
    FROM page p JOIN public."QRCode" qr ON qr."batchId"=p.id
    WHERE p.manufacturer_id IS NULL
    GROUP BY qr."batchId"
  ), child_groups AS (
    SELECT array_agg(child.id ORDER BY child.id) AS batch_ids
    FROM (
      SELECT p.id,(row_number() OVER (ORDER BY p.id)-1)/500 AS chunk
      FROM page p WHERE p.manufacturer_id IS NOT NULL
    ) child GROUP BY child.chunk
  ), child_summaries AS (
    SELECT summary.*
    FROM child_groups g CROSS JOIN LATERAL app_rls.batch_reservable_qr_summaries(
      audit_id,requested_licensee_id,route_surface,focus_batch_id,fingerprint,g.batch_ids
    ) summary
  )
  SELECT p.data || jsonb_build_object('_count',jsonb_build_object('qrCodes',
    CASE WHEN p.manufacturer_id IS NULL THEN coalesce(pc.total,0)
      ELSE (cs.accounting->>'totalAllocated')::bigint END
  )) || CASE WHEN cs.batch_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(
    '_reservableSummary',jsonb_build_object('count',cs.item_count,'startCode',cs.start_code,
      'endCode',cs.end_code,'accounting',cs.accounting-'statusCounts','statusCounts',cs.accounting->'statusCounts')
  ) END
  FROM page p LEFT JOIN parent_counts pc ON pc.batch_id=p.id
  LEFT JOIN child_summaries cs ON cs.batch_id=p.id
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN p.updated_at END DESC,
           CASE WHEN focus_batch_id IS NULL THEN p.created_at END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.created_at END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.id END ASC;
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_total(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text)
RETURNS TABLE(total bigint) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE fingerprint text; focus_licensee_id text; source_batch_id text;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  IF focus_batch_id IS NOT NULL THEN
    SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id")
      INTO focus_licensee_id,source_batch_id
    FROM public."Batch" f WHERE f."id"=focus_batch_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  END IF;
  RETURN QUERY SELECT count(*) FROM public."Batch" b
  WHERE (focus_batch_id IS NULL AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))))
     OR (focus_batch_id IS NOT NULL AND b."licenseeId"=focus_licensee_id
       AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id));
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.batch_reservable_qr_summaries(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text,batch_ids text[])
RETURNS TABLE(batch_id text,item_count bigint,start_code text,end_code text,accounting jsonb)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE
  fingerprint text;
  focus_id text := NULLIF(btrim(focus_batch_id),'');
  allowed_count bigint;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR batch_ids IS NULL OR cardinality(batch_ids) NOT BETWEEN 1 AND 500
     OR cardinality(batch_ids)<>(SELECT count(DISTINCT id) FROM unnest(batch_ids) id)
     OR EXISTS (SELECT 1 FROM unnest(batch_ids) id
       WHERE id IS NULL OR id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;

  IF focus_id IS NULL THEN
    SELECT count(*) INTO allowed_count FROM public."Batch" b
    WHERE b."id"=ANY(batch_ids) AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
)));
  ELSE
    WITH focus AS MATERIALIZED (
      SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id") AS source_id
      FROM public."Batch" f WHERE f."id"=focus_id AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND f."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND f."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=f."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
)))
    )
    SELECT count(*) INTO allowed_count FROM public."Batch" b JOIN focus f ON b."licenseeId"=f."licenseeId"
    WHERE b."id"=ANY(batch_ids)
      AND (b."id"=f.source_id OR b."parentBatchId"=f.source_id OR b."rootBatchId"=f.source_id);
  END IF;
  IF allowed_count<>cardinality(batch_ids) THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  RETURN QUERY
  SELECT ids.id,count(*) FILTER (WHERE available),min(serial) FILTER (WHERE available),max(serial) FILTER (WHERE available),
    jsonb_build_object(
      'totalAllocated',count(bucket),
      'available',count(*) FILTER (WHERE bucket='available'),
      'reservedInProgress',count(*) FILTER (WHERE bucket='reservedInProgress'),
      'confirmedPrinted',count(*) FILTER (WHERE bucket='confirmedPrinted'),
      'awaitingRecovery',count(*) FILTER (WHERE bucket='awaitingRecovery'),
      'retiredBlocked',count(*) FILTER (WHERE bucket='retiredBlocked'),
      'needsReconciliation',count(*) FILTER (WHERE bucket='needsReconciliation'),
      'scanned',count(*) FILTER (WHERE status='SCANNED'),
      'redeemed',count(*) FILTER (WHERE status='REDEEMED'),
      'statusCounts',jsonb_build_object(
        'dormant',count(*) FILTER (WHERE status='DORMANT'),
        'active',count(*) FILTER (WHERE status='ACTIVE'),
        'activated',count(*) FILTER (WHERE status='ACTIVATED'),
        'allocated',count(*) FILTER (WHERE status='ALLOCATED'),
        'printed',count(*) FILTER (WHERE status='PRINTED'),
        'redeemed',count(*) FILTER (WHERE status='REDEEMED'),
        'blocked',count(*) FILTER (WHERE status='BLOCKED'),
        'scanned',count(*) FILTER (WHERE status='SCANNED')),
      'activePrintRun',EXISTS (
        SELECT 1 FROM public."PrintJob" active_job
        JOIN public."PrintSession" active_session ON active_session."printJobId"=active_job.id
        JOIN public."Batch" active_batch ON active_batch.id=active_job."batchId"
        WHERE active_job."batchId"=ids.id AND active_job."manufacturerId"=active_batch."manufacturerId"
          AND active_job.status IN ('PENDING','SENT','PAUSED')
          AND active_session.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
      ))
  FROM (SELECT DISTINCT unnest(batch_ids) AS id) ids
  -- Stream the protected rows into the aggregate without a materialized inventory CTE.
  LEFT JOIN (
    SELECT *,CASE
      WHEN status='BLOCKED' THEN 'retiredBlocked'
      WHEN current_binding AND status IN ('PRINTED','SCANNED','REDEEMED') AND
        item_state IN ('PRINT_CONFIRMED','CLOSED') AND "printConfirmedAt" IS NOT NULL THEN 'confirmedPrinted'
      WHEN available THEN 'available'
      WHEN current_binding AND status='ACTIVATED' AND item_state IN ('RESERVED','ISSUED','AGENT_ACKED')
        AND session_status IN ('ACTIVE','PAUSED','RESUME_PENDING','RETRY_WAITING')
        AND job_status IN ('PENDING','SENT','PAUSED')
        AND job_pipeline<>'NEEDS_OPERATOR_ACTION' AND item_pipeline<>'NEEDS_OPERATOR_ACTION'
        AND ("confirmationDeadlineAt" IS NULL OR "confirmationDeadlineAt">=transaction_timestamp()) THEN 'reservedInProgress'
      WHEN "printConfirmedAt" IS NULL AND (has_evidence OR item_state IN ('FROZEN','ISSUED','AGENT_ACKED')
        OR job_pipeline='NEEDS_OPERATOR_ACTION') THEN 'awaitingRecovery'
      ELSE 'needsReconciliation' END AS bucket
    FROM (
      SELECT qcode."batchId",qcode.status,coalesce(qcode."displayCode",qcode.code) AS serial,
        pi.state AS item_state,ps.status AS session_status,pj.status AS job_status,pj."pipelineState" AS job_pipeline,
        pi."printConfirmedAt",pi."confirmationDeadlineAt",pi."pipelineState" AS item_pipeline,
        (pi."issuedAt" IS NOT NULL OR pi."dispatchedAt" IS NOT NULL OR pi."agentAckedAt" IS NOT NULL OR
          pi."deviceJobRef" IS NOT NULL OR coalesce(pi."dispatchMetadata",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb) OR
          coalesce(pi."confirmationEvidence",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb)) AS has_evidence,
        (qcode."printJobId"=pj.id AND ps."batchId"=qcode."batchId" AND pj."batchId"=qcode."batchId") AS current_binding,
        (qcode.status='ALLOCATED' AND qcode."printJobId" IS NULL
        AND (pi.id IS NULL OR (pi."issuedAt" IS NULL AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
          AND pi."deviceJobRef" IS NULL AND coalesce(pi."dispatchMetadata",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND ps."batchId"=qcode."batchId" AND pj."batchId"=qcode."batchId" AND pi."printConfirmedAt" IS NULL
          AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND ((pi.state IN ('FAILED','FROZEN') AND ps.status IN ('CANCELLED','FAILED') AND pj.status IN ('CANCELLED','FAILED')
            AND (pi."deadLetterReason" IN ('operator_abandoned_unconfirmed_run','pre_dispatch_failure','connector_payload_validation_failed_before_dispatch','printer_agent_payload_failed_before_dispatch')
              OR pi."failureReason" ILIKE ANY(ARRAY['%operator closed unconfirmed failed print run%','%operator abandoned unconfirmed print run%','%before any printer acknowledgement%','%pre-dispatch%','%pre dispatch%'])))
            OR (pi.state='CANCELLED' AND ps.status='STOPPED' AND pj.status IN ('STOPPED','PARTIALLY_COMPLETED')))))) AS available
      FROM public."QRCode" qcode
      LEFT JOIN public."PrintItem" pi ON pi."qrCodeId"=qcode."id"
      LEFT JOIN public."PrintSession" ps ON ps."id"=pi."printSessionId"
      LEFT JOIN public."PrintJob" pj ON pj."id"=ps."printJobId"
      WHERE qcode."batchId"=ANY(batch_ids)
    ) inventory
  ) classified ON classified."batchId"=ids.id
  GROUP BY ids.id;
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.batch_scope_fingerprint(requested_licensee_id text,route_surface text,focus_batch_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE
  selector text := NULLIF(btrim(requested_licensee_id),'');
  focus_id text := NULLIF(btrim(focus_batch_id),'');
  actor_licensee_id text;
  actor_organization_id text;
  membership_count bigint;
  primary_count bigint;
  membership_fingerprint text;
  actor_licensee_linked boolean;
  actor_organization_linked boolean;
  selector_linked boolean;
BEGIN
  IF NOT ((current_user='mscqr_prd_rls_phase2_auth_owner' AND (SELECT app_rls.operational_read_session_valid()) AND clock_timestamp()<(SELECT app_rls.operational_read_session_deadline())) AND app_rls.attributed_request() AND app_rls.current_purpose()='batch-operational-read' AND app_rls.current_request_id() ~ '^[A-Za-z0-9._:-]{1,128}$' AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')) AND app_rls.current_assurance() IN ('password-verified','mfa-verified','step-up-verified','dual-approved-break-glass')) OR (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_assurance() IN ('mfa-verified','step-up-verified','dual-approved-break-glass'))))
     OR app_rls.current_user_id() IS NULL OR app_rls.current_role() IS NULL
     OR route_surface IS NULL
     OR (requested_licensee_id IS NOT NULL AND btrim(requested_licensee_id)='')
     OR (focus_batch_id IS NOT NULL AND btrim(focus_batch_id)='')
     OR route_surface NOT IN ('GET /api/qr/batches','GET /api/qr/batches/:id/allocation-map')
     OR (route_surface='GET /api/qr/batches' AND focus_id IS NOT NULL)
     OR (route_surface='GET /api/qr/batches/:id/allocation-map' AND focus_id IS NULL)
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  IF (selector IS NOT NULL AND selector !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
     OR (focus_id IS NOT NULL AND focus_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;

  SELECT u."licenseeId",u."orgId" INTO actor_licensee_id,actor_organization_id
  FROM public."User" u
  WHERE u."id"=app_rls.current_user_id() AND u."role"::text=app_rls.current_role()
    AND u."isActive"=TRUE AND u."status"='ACTIVE'
    AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'batch operational access denied'; END IF;

  IF app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
    IF app_rls.current_licensee_id() IS NULL OR app_rls.current_organization_id() IS NULL
       OR app_rls.current_manufacturer_id() IS NOT NULL
       OR actor_licensee_id IS DISTINCT FROM app_rls.current_licensee_id()
       OR actor_organization_id IS DISTINCT FROM app_rls.current_organization_id()
       OR (selector IS NOT NULL AND selector IS DISTINCT FROM app_rls.current_licensee_id())
       OR NOT EXISTS (
         SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o."id"=l."orgId"
         WHERE l."id"=app_rls.current_licensee_id() AND l."orgId"=app_rls.current_organization_id()
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
       )
    THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
    RETURN md5(concat_ws('|','tenant',app_rls.current_user_id(),app_rls.current_role(),app_rls.current_licensee_id(),app_rls.current_organization_id(),route_surface,coalesce(focus_id,'list')));
  END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    IF app_rls.current_manufacturer_id() IS DISTINCT FROM app_rls.current_user_id()
       OR app_rls.current_organization_id() IS NOT NULL
       OR app_rls.current_licensee_id() IS DISTINCT FROM selector
    THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
    SELECT count(*),count(*) FILTER (WHERE ml."isPrimary"),string_agg(ml."licenseeId"||':'||ml."isPrimary"::text||':'||extract(epoch FROM ml."updatedAt")::text,',' ORDER BY ml."licenseeId"),
           bool_or(ml."licenseeId"=actor_licensee_id),bool_or(ml."orgId"=actor_organization_id),bool_or(ml."licenseeId"=selector)
      INTO membership_count,primary_count,membership_fingerprint,actor_licensee_linked,actor_organization_linked,selector_linked
    FROM app_rls.operational_manufacturer_memberships() ml;
    IF membership_count NOT BETWEEN 1 AND 100 OR primary_count>1
       OR (actor_licensee_id IS NOT NULL AND NOT coalesce(actor_licensee_linked,FALSE))
       OR (actor_organization_id IS NOT NULL AND NOT coalesce(actor_organization_linked,FALSE))
       OR (selector IS NOT NULL AND NOT coalesce(selector_linked,FALSE))
    THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
    RETURN md5(concat_ws('|','manufacturer',app_rls.current_user_id(),app_rls.current_role(),coalesce(selector,'all'),membership_fingerprint,route_surface,coalesce(focus_id,'list')));
  END IF;

  IF NOT app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR selector IS NULL OR app_rls.current_licensee_id() IS DISTINCT FROM selector
     OR app_rls.current_manufacturer_id() IS NOT NULL OR app_rls.current_organization_id() IS NOT NULL
     OR NOT EXISTS (
       SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o."id"=l."orgId"
       WHERE l."id"=selector AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
     )
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  RETURN md5(concat_ws('|','platform',app_rls.current_user_id(),app_rls.current_role(),selector,route_surface,coalesce(focus_id,'list')));
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.dashboard_scope_fingerprint(requested_licensee_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE
  selector text := NULLIF(btrim(requested_licensee_id),'');
  actor_licensee_id text;
  actor_organization_id text;
  membership_count bigint;
  primary_count bigint;
  membership_fingerprint text;
  actor_licensee_linked boolean;
  actor_organization_linked boolean;
  selector_linked boolean;
BEGIN
  IF NOT app_rls.attributed_request()
     OR app_rls.current_purpose()<>'dashboard-snapshot-read'
     OR app_rls.current_user_id() IS NULL
     OR app_rls.current_role() IS NULL
     OR app_rls.current_request_id() !~ '^[A-Za-z0-9._:-]{1,128}$'
  THEN RAISE EXCEPTION 'dashboard access denied: missing verified request context'; END IF;
  IF selector IS NOT NULL AND selector !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  THEN RAISE EXCEPTION 'dashboard access denied: invalid licensee selector'; END IF;
  IF (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_assurance() NOT IN ('mfa-verified','step-up-verified','dual-approved-break-glass'))
     OR ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')) AND app_rls.current_assurance() NOT IN ('password-verified','mfa-verified','step-up-verified','dual-approved-break-glass'))
     OR NOT (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER'))
  THEN RAISE EXCEPTION 'dashboard access denied: actor role or assurance'; END IF;

  SELECT u."licenseeId",u."orgId" INTO actor_licensee_id,actor_organization_id
  FROM public."User" u
  WHERE u."id"=app_rls.current_user_id()
    AND u."role"::text=app_rls.current_role()
    AND u."isActive"=TRUE AND u."status"='ACTIVE'
    AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'dashboard access denied: actor row'; END IF;

  IF app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
    IF app_rls.current_licensee_id() IS NULL OR app_rls.current_organization_id() IS NULL
       OR app_rls.current_manufacturer_id() IS NOT NULL
    THEN RAISE EXCEPTION 'dashboard access denied: tenant derived context'; END IF;
    IF actor_licensee_id IS DISTINCT FROM app_rls.current_licensee_id()
       OR actor_organization_id IS DISTINCT FROM app_rls.current_organization_id()
    THEN RAISE EXCEPTION 'dashboard access denied: tenant actor relationship'; END IF;
    IF selector IS NOT NULL AND selector IS DISTINCT FROM app_rls.current_licensee_id()
    THEN RAISE EXCEPTION 'dashboard access denied: tenant selector'; END IF;
    IF NOT EXISTS (
         SELECT 1 FROM public."Licensee" l
         WHERE l."id"=app_rls.current_licensee_id() AND l."orgId"=app_rls.current_organization_id()
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL
       )
    THEN RAISE EXCEPTION 'dashboard access denied: tenant live licensee'; END IF;
    IF NOT EXISTS (
         SELECT 1 FROM public."Organization" o
         WHERE o."id"=app_rls.current_organization_id() AND o."isActive"=TRUE
       )
    THEN RAISE EXCEPTION 'dashboard access denied: tenant live organization'; END IF;
    RETURN md5(concat_ws('|','tenant',app_rls.current_user_id(),app_rls.current_role(),app_rls.current_licensee_id(),app_rls.current_organization_id()));
  END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    IF app_rls.current_manufacturer_id() IS DISTINCT FROM app_rls.current_user_id()
       OR app_rls.current_organization_id() IS NOT NULL
       OR app_rls.current_licensee_id() IS DISTINCT FROM selector
    THEN RAISE EXCEPTION 'dashboard access denied: manufacturer scope'; END IF;
    SELECT count(*),count(*) FILTER (WHERE ml."isPrimary"),string_agg(ml."licenseeId"||':'||ml."isPrimary"::text||':'||extract(epoch FROM ml."updatedAt")::text,',' ORDER BY ml."licenseeId"),
           bool_or(ml."licenseeId"=actor_licensee_id),bool_or(ml."orgId"=actor_organization_id),bool_or(ml."licenseeId"=selector)
      INTO membership_count,primary_count,membership_fingerprint,actor_licensee_linked,actor_organization_linked,selector_linked
    FROM app_rls.operational_manufacturer_memberships() ml;
    IF membership_count NOT BETWEEN 1 AND 100 OR primary_count>1
       OR (actor_licensee_id IS NOT NULL AND NOT coalesce(actor_licensee_linked,FALSE))
       OR (actor_organization_id IS NOT NULL AND NOT coalesce(actor_organization_linked,FALSE))
       OR (selector IS NOT NULL AND NOT coalesce(selector_linked,FALSE))
    THEN RAISE EXCEPTION 'dashboard access denied'; END IF;
    RETURN md5(concat_ws('|','manufacturer',app_rls.current_user_id(),app_rls.current_role(),coalesce(selector,'all'),membership_fingerprint));
  END IF;

  IF app_rls.current_manufacturer_id() IS NOT NULL OR app_rls.current_organization_id() IS NOT NULL
     OR app_rls.current_licensee_id() IS DISTINCT FROM selector
     OR (selector IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o."id"=l."orgId"
       WHERE l."id"=selector AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
     ))
  THEN RAISE EXCEPTION 'dashboard access denied: platform scope'; END IF;
  RETURN md5(concat_ws('|','platform',app_rls.current_user_id(),app_rls.current_role(),coalesce(selector,'global')));
END
$function$;
CREATE OR REPLACE FUNCTION app_rls.dashboard_snapshot_data(audit_id text,requested_licensee_id text,route_surface text,expected_scope_fingerprint text)
RETURNS TABLE(
  total_qr_codes bigint,active_licensees bigint,manufacturers bigint,total_batches bigint,
  dormant bigint,active bigint,activated bigint,allocated bigint,printed bigint,redeemed bigint,blocked bigint,scanned bigint,
  rollup_authoritative boolean
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE
  fingerprint text;
BEGIN
  fingerprint := app_rls.authorize_dashboard_snapshot(audit_id,requested_licensee_id,route_surface);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint THEN RAISE EXCEPTION 'dashboard access denied: scope fingerprint'; END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=l."id"
    ) AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  ELSIF app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL THEN
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    WHERE l."isActive"=TRUE;
  ELSE
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE l."id"=app_rls.current_licensee_id()
      AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    SELECT count(*) INTO manufacturers
    FROM public."User" u
    WHERE u."id"=app_rls.current_user_id()
      AND u."role" IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."isActive"=TRUE;
    SELECT count(*) INTO total_batches
    FROM public."Batch" b
    WHERE b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
        SELECT 1 FROM public."ManufacturerLicenseeLink" ml
        JOIN public."Licensee" l ON l."id"=ml."licenseeId"
        JOIN public."Organization" o ON o."id"=l."orgId"
        WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=b."licenseeId"
          AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
          AND (app_rls.current_licensee_id() IS NULL OR ml."licenseeId"=app_rls.current_licensee_id())
      );
  ELSE
    SELECT count(*) INTO manufacturers
    FROM public."User" u
    WHERE u."role" IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."isActive"=TRUE
      AND (
        (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL)
        OR ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND app_rls.current_licensee_id() IS NOT NULL AND (
          u."licenseeId"=app_rls.current_licensee_id()
          OR EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=u."id" AND ml."licenseeId"=app_rls.current_licensee_id())
        ))
      );
    SELECT count(*) INTO total_batches
    FROM public."Batch" b
    WHERE (app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') AND b."licenseeId"=app_rls.current_licensee_id())
       OR (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (app_rls.current_licensee_id() IS NULL OR b."licenseeId"=app_rls.current_licensee_id()));
  END IF;

  rollup_authoritative:=FALSE;
  SELECT count(*),count(*) FILTER (WHERE qcode."status"='DORMANT'),count(*) FILTER (WHERE qcode."status"='ACTIVE'),
         count(*) FILTER (WHERE qcode."status"='ACTIVATED'),count(*) FILTER (WHERE qcode."status"='ALLOCATED'),
         count(*) FILTER (WHERE qcode."status"='PRINTED'),count(*) FILTER (WHERE qcode."status"='REDEEMED'),
         count(*) FILTER (WHERE qcode."status"='BLOCKED'),count(*) FILTER (WHERE qcode."status"='SCANNED')
    INTO total_qr_codes,dormant,active,activated,allocated,printed,redeemed,blocked,scanned
  FROM (
    SELECT qcode."status" FROM public."QRCode" qcode
    WHERE app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') AND qcode."licenseeId"=app_rls.current_licensee_id()
    UNION ALL
    SELECT qcode."status" FROM public."QRCode" qcode
    WHERE app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND EXISTS (
      SELECT 1 FROM public."Batch" b WHERE b."id"=qcode."batchId" AND b."manufacturerId"=app_rls.current_user_id()
    ) AND EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      JOIN public."Licensee" l ON l."id"=ml."licenseeId"
      JOIN public."Organization" o ON o."id"=l."orgId"
      WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=qcode."licenseeId"
        AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
        AND (app_rls.current_licensee_id() IS NULL OR ml."licenseeId"=app_rls.current_licensee_id())
    )
    UNION ALL
    SELECT qcode."status" FROM public."QRCode" qcode
    WHERE app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL
    UNION ALL
    SELECT qcode."status" FROM public."QRCode" qcode
    WHERE app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NOT NULL
      AND qcode."licenseeId"=app_rls.current_licensee_id()
  ) qcode;
  IF NOT coalesce(clock_timestamp()<app_rls.operational_read_session_deadline(),FALSE) THEN
    RAISE EXCEPTION 'dashboard access denied: session expired during snapshot';
  END IF;
  RETURN NEXT;
END
$function$;
RESET ROLE;
-- Execute in a single governed transaction. Mirror the existing B01 owner transition.
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
DO $$ BEGIN
  IF has_schema_privilege('mscqr_prd_rls_phase2_auth_owner','app_rls','CREATE') THEN
    RAISE EXCEPTION 'Unexpected auth owner schema privilege';
  END IF;
END $$;
GRANT CREATE ON SCHEMA "app_rls" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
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
        WHEN actor.role IN ('LICENSEE_ADMIN','MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')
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
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA "app_rls" FROM "mscqr_prd_rls_phase2_auth_owner";
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.dashboard_snapshot_data(audit_id text,requested_licensee_id text,route_surface text,expected_scope_fingerprint text)
RETURNS TABLE(
  total_qr_codes bigint,active_licensees bigint,manufacturers bigint,total_batches bigint,
  dormant bigint,active bigint,activated bigint,allocated bigint,printed bigint,redeemed bigint,blocked bigint,scanned bigint,
  rollup_authoritative boolean
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE
  fingerprint text;
BEGIN
  fingerprint := app_rls.authorize_dashboard_snapshot(audit_id,requested_licensee_id,route_surface);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint THEN RAISE EXCEPTION 'dashboard access denied: scope fingerprint'; END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=l."id"
    ) AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  ELSIF app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL THEN
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    WHERE l."isActive"=TRUE;
  ELSE
    SELECT count(*) INTO active_licensees
    FROM public."Licensee" l
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE l."id"=app_rls.current_licensee_id()
      AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    SELECT count(*) INTO manufacturers
    FROM public."User" u
    WHERE u."id"=app_rls.current_user_id()
      AND u."role" IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."isActive"=TRUE;
    SELECT count(*) INTO total_batches
    FROM public."Batch" b
    WHERE b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
        SELECT 1 FROM app_rls.operational_manufacturer_memberships() ml
        WHERE ml."licenseeId"=b."licenseeId"
          AND (app_rls.current_licensee_id() IS NULL OR ml."licenseeId"=app_rls.current_licensee_id())
      );
  ELSE
    SELECT count(*) INTO manufacturers
    FROM public."User" u
    WHERE u."role" IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."isActive"=TRUE
      AND (
        (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL)
        OR ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND app_rls.current_licensee_id() IS NOT NULL AND (
          u."licenseeId"=app_rls.current_licensee_id()
          OR EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=u."id" AND ml."licenseeId"=app_rls.current_licensee_id())
        ))
      );
    SELECT count(*) INTO total_batches
    FROM public."Batch" b
    WHERE (app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') AND b."licenseeId"=app_rls.current_licensee_id())
       OR (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (app_rls.current_licensee_id() IS NULL OR b."licenseeId"=app_rls.current_licensee_id()));
  END IF;

  rollup_authoritative:=FALSE;
  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    SELECT count(*),count(*) FILTER (WHERE qcode."status"='DORMANT'),count(*) FILTER (WHERE qcode."status"='ACTIVE'),
           count(*) FILTER (WHERE qcode."status"='ACTIVATED'),count(*) FILTER (WHERE qcode."status"='ALLOCATED'),
           count(*) FILTER (WHERE qcode."status"='PRINTED'),count(*) FILTER (WHERE qcode."status"='REDEEMED'),
           count(*) FILTER (WHERE qcode."status"='BLOCKED'),count(*) FILTER (WHERE qcode."status"='SCANNED')
      INTO total_qr_codes,dormant,active,activated,allocated,printed,redeemed,blocked,scanned
    FROM public."QRCode" qcode
    WHERE EXISTS (
      SELECT 1 FROM public."Batch" b WHERE b."id"=qcode."batchId" AND b."manufacturerId"=app_rls.current_user_id()
    ) AND EXISTS (
      SELECT 1 FROM app_rls.operational_manufacturer_memberships() ml
      WHERE ml."licenseeId"=qcode."licenseeId"
        AND (app_rls.current_licensee_id() IS NULL OR ml."licenseeId"=app_rls.current_licensee_id())
    );
  ELSIF app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL THEN
    SELECT count(*),count(*) FILTER (WHERE qcode."status"='DORMANT'),count(*) FILTER (WHERE qcode."status"='ACTIVE'),
           count(*) FILTER (WHERE qcode."status"='ACTIVATED'),count(*) FILTER (WHERE qcode."status"='ALLOCATED'),
           count(*) FILTER (WHERE qcode."status"='PRINTED'),count(*) FILTER (WHERE qcode."status"='REDEEMED'),
           count(*) FILTER (WHERE qcode."status"='BLOCKED'),count(*) FILTER (WHERE qcode."status"='SCANNED')
      INTO total_qr_codes,dormant,active,activated,allocated,printed,redeemed,blocked,scanned
    FROM public."QRCode" qcode;
  ELSIF app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    SELECT count(*),count(*) FILTER (WHERE qcode."status"='DORMANT'),count(*) FILTER (WHERE qcode."status"='ACTIVE'),
           count(*) FILTER (WHERE qcode."status"='ACTIVATED'),count(*) FILTER (WHERE qcode."status"='ALLOCATED'),
           count(*) FILTER (WHERE qcode."status"='PRINTED'),count(*) FILTER (WHERE qcode."status"='REDEEMED'),
           count(*) FILTER (WHERE qcode."status"='BLOCKED'),count(*) FILTER (WHERE qcode."status"='SCANNED')
      INTO total_qr_codes,dormant,active,activated,allocated,printed,redeemed,blocked,scanned
    FROM public."QRCode" qcode
    WHERE qcode."licenseeId"=app_rls.current_licensee_id();
  ELSE
    RAISE EXCEPTION 'dashboard access denied: actor role';
  END IF;
  IF NOT coalesce(clock_timestamp()<app_rls.operational_read_session_deadline(),FALSE) THEN
    RAISE EXCEPTION 'dashboard access denied: session expired during snapshot';
  END IF;
  RETURN NEXT;
END
$function$;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.dashboard_verified_scope(requested_licensee_id text, OUT fingerprint text, OUT selected_org text) RETURNS record
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE
  selector text := NULLIF(btrim(requested_licensee_id),'');
  actor_licensee_id text;
  actor_organization_id text;
  membership_count bigint;
  primary_count bigint;
  membership_fingerprint text;
  actor_licensee_linked boolean;
  actor_organization_linked boolean;
  selector_linked boolean;
BEGIN
  IF NOT app_rls.attributed_request()
     OR app_rls.current_purpose()<>'dashboard-snapshot-read'
     OR app_rls.current_user_id() IS NULL
     OR app_rls.current_role() IS NULL
     OR app_rls.current_request_id() !~ '^[A-Za-z0-9._:-]{1,128}$'
  THEN RAISE EXCEPTION 'dashboard access denied: missing verified request context'; END IF;
  IF selector IS NOT NULL AND selector !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  THEN RAISE EXCEPTION 'dashboard access denied: invalid licensee selector'; END IF;
  IF (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_assurance() NOT IN ('mfa-verified','step-up-verified','dual-approved-break-glass'))
     OR ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')) AND app_rls.current_assurance() NOT IN ('password-verified','mfa-verified','step-up-verified','dual-approved-break-glass'))
     OR NOT (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER'))
  THEN RAISE EXCEPTION 'dashboard access denied: actor role or assurance'; END IF;

  SELECT u."licenseeId",u."orgId" INTO actor_licensee_id,actor_organization_id
  FROM public."User" u
  WHERE u."id"=app_rls.current_user_id()
    AND u."role"::text=app_rls.current_role()
    AND u."isActive"=TRUE AND u."status"='ACTIVE'
    AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'dashboard access denied: actor row'; END IF;

  IF app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') THEN
    IF app_rls.current_licensee_id() IS NULL OR app_rls.current_organization_id() IS NULL
       OR app_rls.current_manufacturer_id() IS NOT NULL
    THEN RAISE EXCEPTION 'dashboard access denied: tenant derived context'; END IF;
    IF actor_licensee_id IS DISTINCT FROM app_rls.current_licensee_id()
       OR actor_organization_id IS DISTINCT FROM app_rls.current_organization_id()
    THEN RAISE EXCEPTION 'dashboard access denied: tenant actor relationship'; END IF;
    IF selector IS NOT NULL AND selector IS DISTINCT FROM app_rls.current_licensee_id()
    THEN RAISE EXCEPTION 'dashboard access denied: tenant selector'; END IF;
    IF NOT EXISTS (
         SELECT 1 FROM public."Licensee" l
         WHERE l."id"=app_rls.current_licensee_id() AND l."orgId"=app_rls.current_organization_id()
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL
       )
    THEN RAISE EXCEPTION 'dashboard access denied: tenant live licensee'; END IF;
    IF NOT EXISTS (
         SELECT 1 FROM public."Organization" o
         WHERE o."id"=app_rls.current_organization_id() AND o."isActive"=TRUE
       )
    THEN RAISE EXCEPTION 'dashboard access denied: tenant live organization'; END IF;
    fingerprint := md5(concat_ws('|','tenant',app_rls.current_user_id(),app_rls.current_role(),app_rls.current_licensee_id(),app_rls.current_organization_id())); RETURN;
  END IF;

  IF app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    IF app_rls.current_manufacturer_id() IS DISTINCT FROM app_rls.current_user_id()
       OR app_rls.current_organization_id() IS NOT NULL
       OR app_rls.current_licensee_id() IS DISTINCT FROM selector
    THEN RAISE EXCEPTION 'dashboard access denied: manufacturer scope'; END IF;
    SELECT count(*),count(*) FILTER (WHERE ml."isPrimary"),string_agg(ml."licenseeId"||':'||ml."isPrimary"::text||':'||extract(epoch FROM ml."updatedAt")::text,',' ORDER BY ml."licenseeId"),
           bool_or(ml."licenseeId"=actor_licensee_id),bool_or(ml."orgId"=actor_organization_id),bool_or(ml."licenseeId"=selector),
           min(ml."orgId") FILTER (WHERE ml."licenseeId"=selector)
      INTO membership_count,primary_count,membership_fingerprint,actor_licensee_linked,actor_organization_linked,selector_linked,selected_org
    FROM app_rls.operational_manufacturer_memberships() ml;
    IF membership_count NOT BETWEEN 1 AND 100 OR primary_count>1
       OR (actor_licensee_id IS NOT NULL AND NOT coalesce(actor_licensee_linked,FALSE))
       OR (actor_organization_id IS NOT NULL AND NOT coalesce(actor_organization_linked,FALSE))
       OR (selector IS NOT NULL AND NOT coalesce(selector_linked,FALSE))
    THEN RAISE EXCEPTION 'dashboard access denied'; END IF;
    fingerprint := md5(concat_ws('|','manufacturer',app_rls.current_user_id(),app_rls.current_role(),coalesce(selector,'all'),membership_fingerprint)); RETURN;
  END IF;

  IF app_rls.current_manufacturer_id() IS NOT NULL OR app_rls.current_organization_id() IS NOT NULL
     OR app_rls.current_licensee_id() IS DISTINCT FROM selector
     OR (selector IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o."id"=l."orgId"
       WHERE l."id"=selector AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
     ))
  THEN RAISE EXCEPTION 'dashboard access denied: platform scope'; END IF;
  fingerprint := md5(concat_ws('|','platform',app_rls.current_user_id(),app_rls.current_role(),coalesce(selector,'global'))); RETURN;
END
$function$;

CREATE OR REPLACE FUNCTION app_rls.dashboard_scope_fingerprint(requested_licensee_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
BEGIN
  RETURN (SELECT s.fingerprint FROM app_rls.dashboard_verified_scope(requested_licensee_id) s);
END
$function$;

CREATE OR REPLACE FUNCTION app_rls.authorize_dashboard_snapshot(audit_id text,requested_licensee_id text,route_surface text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls AS $function$
DECLARE
  fingerprint text;
  audit_organization_id text := app_rls.current_organization_id();
BEGIN
  IF audit_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR route_surface NOT IN ('GET /api/dashboard/stats','GET /api/events/dashboard')
  THEN RAISE EXCEPTION 'dashboard access denied: request attribution'; END IF;
  -- Derive the selected manufacturer's audit organization from the same live membership rows.
  SELECT s.fingerprint,coalesce(s.selected_org,audit_organization_id)
    INTO STRICT fingerprint,audit_organization_id
    FROM app_rls.dashboard_verified_scope(requested_licensee_id) s;
  IF app_rls.current_licensee_id() IS NOT NULL AND audit_organization_id IS NULL THEN
    SELECT l."orgId" INTO audit_organization_id
    FROM public."Licensee" l JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE l."id"=app_rls.current_licensee_id()
      AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
    IF NOT FOUND THEN RAISE EXCEPTION 'dashboard access denied: audit organization'; END IF;
  END IF;
  INSERT INTO public."AuditLog"
    ("id","userId","orgId","licenseeId","action","entityType","entityId","details")
  VALUES (
    lower(audit_id),app_rls.current_user_id(),audit_organization_id,app_rls.current_licensee_id(),
    'DASHBOARD_SNAPSHOT_READ','DashboardSnapshot',coalesce(app_rls.current_licensee_id(),app_rls.current_user_id()),
    jsonb_build_object(
      'actorId',app_rls.current_user_id(),'role',app_rls.current_role(),'assurance',app_rls.current_assurance(),
      'requestId',app_rls.current_request_id(),'purposeCode',app_rls.current_purpose(),'route',route_surface,
      'scopeFingerprint',fingerprint,'outcome','SUCCESS','workflowIds',jsonb_build_array(
        'workflow-internal-backend-src-services-dashboard-snapshot-service-ts-compute-dashboard-snapshot',
        'workflow-internal-backend-src-services-dashboard-snapshot-service-ts-load-inventory-aggregate'
      )
    )
  ) ON CONFLICT ("id") DO NOTHING;
  IF NOT EXISTS (
    SELECT 1 FROM public."AuditLog" a
    WHERE a."id"=lower(audit_id) AND a."userId"=app_rls.current_user_id()
      AND a."orgId" IS NOT DISTINCT FROM audit_organization_id
      AND a."licenseeId" IS NOT DISTINCT FROM app_rls.current_licensee_id()
      AND a."action"='DASHBOARD_SNAPSHOT_READ' AND a."entityType"='DashboardSnapshot'
      AND a."entityId"=coalesce(app_rls.current_licensee_id(),app_rls.current_user_id())
      AND a."details"->>'actorId'=app_rls.current_user_id()
      AND a."details"->>'role'=app_rls.current_role()
      AND a."details"->>'assurance'=app_rls.current_assurance()
      AND a."details"->>'requestId'=app_rls.current_request_id()
      AND a."details"->>'purposeCode'='dashboard-snapshot-read'
      AND a."details"->>'route'=route_surface
      AND a."details"->>'scopeFingerprint'=fingerprint
      AND a."details"->>'outcome'='SUCCESS'
      AND a."details"->'workflowIds'=jsonb_build_array(
        'workflow-internal-backend-src-services-dashboard-snapshot-service-ts-compute-dashboard-snapshot',
        'workflow-internal-backend-src-services-dashboard-snapshot-service-ts-load-inventory-aggregate'
      )
  ) THEN RAISE EXCEPTION 'dashboard access denied: audit persistence'; END IF;
  RETURN fingerprint;
END
$function$;

REVOKE ALL ON FUNCTION app_rls.dashboard_verified_scope(text) FROM PUBLIC,mscqr_prd_rls_phase2_app;
GRANT EXECUTE ON FUNCTION app_rls.dashboard_verified_scope(text) TO mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
GRANT CREATE ON SCHEMA app_rls TO mscqr_prd_rls_phase2_auth_owner;
SET LOCAL ROLE mscqr_prd_rls_phase2_auth_owner;
CREATE OR REPLACE FUNCTION app_rls.b03_list_support_tickets(
  p_licensee_id text,p_status text,p_priority text,p_search text,
  p_limit integer,p_offset integer,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE result jsonb;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true) NOT IN ('support-ticket-read','support-ticket-update')
     OR p_licensee_id IS NULL
     OR p_limit NOT BETWEEN 1 AND 200 OR p_offset NOT BETWEEN 0 AND 2000
     OR (p_licensee_id <> '__platform_all__' AND p_licensee_id !~ '^[0-9a-fA-F-]{36}$')
     OR (p_status IS NOT NULL AND p_status NOT IN ('OPEN','IN_PROGRESS','WAITING_CUSTOMER','RESOLVED','CLOSED'))
     OR (p_priority IS NOT NULL AND p_priority NOT IN ('P1','P2','P3','P4'))
     OR length(coalesce(p_search,''))>120 THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM app_rls.require_recent_mfa_session(
    current_setting('app.auth_session_id',true),clock_timestamp()::timestamp without time zone,30
  );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-ticket-read',true),
          set_config('app.b03_licensee_id',CASE WHEN p_licensee_id='__platform_all__' THEN '' ELSE p_licensee_id END,true);
  WITH visible AS MATERIALIZED (
    SELECT t.id,t."incidentId",t."referenceCode",t."licenseeId",t."customerEmail",t.subject,
      t.status::text AS status,t.priority::text AS priority,t."assignedToUserId",
      t."slaDueAt",t."firstResponseAt",t."resolvedAt",t."createdAt",t."updatedAt",
      i."qrCodeValue",i.status::text AS "incidentStatus",i.severity::text AS "incidentSeverity",
      i."slaDueAt" AS "incidentSlaDueAt",h."currentStage"::text AS "handoffStage",
      h."slaDueAt" AS "handoffSlaDueAt",u.name AS "assignedToName"
    FROM public."SupportTicket" t
    JOIN public."Incident" i ON i.id=t."incidentId"
    LEFT JOIN public."IncidentHandoff" h ON h."incidentId"=i.id
    LEFT JOIN public."User" u ON u.id=t."assignedToUserId"
    WHERE (p_licensee_id='__platform_all__' OR t."licenseeId"=p_licensee_id)
      AND (p_status IS NULL OR t.status::text=p_status)
      AND (p_priority IS NULL OR t.priority::text=p_priority)
      AND (coalesce(p_search,'')='' OR position(lower(p_search) in lower(t."referenceCode"))>0
        OR position(lower(p_search) in lower(t.subject))>0
        OR position(upper(p_search) in upper(i."qrCodeValue"))>0)
  ), page AS (
    SELECT * FROM visible ORDER BY "createdAt" DESC,id DESC LIMIT p_limit OFFSET p_offset
  )
  SELECT jsonb_build_object(
    'tickets',coalesce((SELECT jsonb_agg(jsonb_build_object(
      'id',p.id,'incidentId',p."incidentId",'referenceCode',p."referenceCode",
      'licenseeId',p."licenseeId",'customerEmail',p."customerEmail",'subject',p.subject,
      'status',p.status,'priority',p.priority,'assignedToUserId',p."assignedToUserId",
      'slaDueAt',p."slaDueAt",'firstResponseAt',p."firstResponseAt",'resolvedAt',p."resolvedAt",
      'createdAt',p."createdAt",'updatedAt',p."updatedAt",
      'incident',jsonb_build_object('id',p."incidentId",'qrCodeValue',p."qrCodeValue",
        'status',p."incidentStatus",'severity',p."incidentSeverity",'slaDueAt',p."incidentSlaDueAt",
        'handoff',CASE WHEN p."handoffStage" IS NULL THEN NULL ELSE jsonb_build_object(
          'currentStage',p."handoffStage",'slaDueAt',p."handoffSlaDueAt") END),
      'assignedToUser',CASE WHEN p."assignedToUserId" IS NULL THEN NULL ELSE
        jsonb_build_object('id',p."assignedToUserId",'name',p."assignedToName") END
    ) ORDER BY p."createdAt" DESC,p.id DESC) FROM page p),'[]'::jsonb),
    'total',(SELECT count(*)::integer FROM visible),
    'limit',p_limit,'offset',p_offset
  ) INTO result;
  RETURN result;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_get_support_ticket(
  p_ticket_id text,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE result jsonb;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true) NOT IN ('support-ticket-read','support-ticket-update')
     OR p_ticket_id !~ '^[0-9a-fA-F-]{36}$' THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM app_rls.require_recent_mfa_session(
    current_setting('app.auth_session_id',true),clock_timestamp()::timestamp without time zone,30
  );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-ticket-detail',true),
          set_config('app.b03_support_ticket_id',p_ticket_id,true);
  SELECT jsonb_build_object(
    'id',t.id,'incidentId',t."incidentId",'referenceCode',t."referenceCode",
    'licenseeId',t."licenseeId",'customerEmail',t."customerEmail",'subject',t.subject,
    'status',t.status::text,'priority',t.priority::text,'assignedToUserId',t."assignedToUserId",
    'slaDueAt',t."slaDueAt",'firstResponseAt',t."firstResponseAt",'resolvedAt',t."resolvedAt",
    'createdAt',t."createdAt",'updatedAt',t."updatedAt",
    'incident',jsonb_build_object('id',i.id,'qrCodeValue',i."qrCodeValue",
      'status',i.status::text,'severity',i.severity::text,'slaDueAt',i."slaDueAt",
      'handoff',CASE WHEN h.id IS NULL THEN NULL ELSE jsonb_build_object(
        'currentStage',h."currentStage"::text,'slaDueAt',h."slaDueAt") END),
    'assignedToUser',CASE WHEN u.id IS NULL THEN NULL ELSE jsonb_build_object('id',u.id,'name',u.name) END,
    'messages',coalesce((SELECT jsonb_agg(jsonb_build_object(
      'id',m.id,'actorType',m."actorType"::text,'actorUserId',m."actorUserId",
      'message',m.message,'isInternal',m."isInternal",'createdAt',m."createdAt",
      'actorUser',CASE WHEN author.id IS NULL THEN NULL ELSE jsonb_build_object('id',author.id,'name',author.name) END
    ) ORDER BY m."createdAt",m.id)
      FROM public."SupportTicketMessage" m LEFT JOIN public."User" author ON author.id=m."actorUserId"
      WHERE m."ticketId"=t.id),'[]'::jsonb)
  ) INTO result
  FROM public."SupportTicket" t
  JOIN public."Incident" i ON i.id=t."incidentId"
  LEFT JOIN public."IncidentHandoff" h ON h."incidentId"=i.id
  LEFT JOIN public."User" u ON u.id=t."assignedToUserId"
  WHERE t.id=p_ticket_id;
  RETURN result;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_update_support_ticket(
  p_ticket_id text,p_status text,p_assigned_to_user_id text,p_set_assignee boolean,
  p_changed_at timestamp without time zone,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE ticket record;
DECLARE audit_id text:=gen_random_uuid()::text;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true)<>'support-ticket-update'
     OR p_ticket_id !~ '^[0-9a-fA-F-]{36}$'
     OR (p_status IS NOT NULL AND p_status NOT IN ('OPEN','IN_PROGRESS','WAITING_CUSTOMER','RESOLVED','CLOSED'))
     OR (p_set_assignee AND p_assigned_to_user_id IS NOT NULL AND p_assigned_to_user_id !~ '^[0-9a-fA-F-]{36}$')
     OR p_changed_at IS NULL OR abs(extract(epoch FROM (p_changed_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM app_rls.require_recent_mfa_session(
    current_setting('app.auth_session_id',true),clock_timestamp()::timestamp without time zone,30
  );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-ticket-update',true),
          set_config('app.b03_support_ticket_id',p_ticket_id,true);
  SELECT t.id,t."licenseeId" INTO ticket FROM public."SupportTicket" t WHERE t.id=p_ticket_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF p_set_assignee AND p_assigned_to_user_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public."User" u WHERE u.id=p_assigned_to_user_id
      AND u.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL
  ) THEN RAISE EXCEPTION 'B03_SUPPORT_TICKET_ASSIGNEE_DENIED' USING ERRCODE='42501'; END IF;
  UPDATE public."SupportTicket" t SET
    status=coalesce(p_status,t.status::text)::public."SupportTicketStatus",
    "assignedToUserId"=CASE WHEN p_set_assignee THEN p_assigned_to_user_id ELSE t."assignedToUserId" END,
    "resolvedAt"=CASE WHEN p_status IN ('RESOLVED','CLOSED') THEN p_changed_at
      WHEN p_status IS NOT NULL THEN NULL ELSE t."resolvedAt" END,
    "updatedAt"=p_changed_at
  WHERE t.id=p_ticket_id;
  PERFORM set_config('app.b03_licensee_id',coalesce(ticket."licenseeId",''),true);
  INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details,"createdAt")
  VALUES (audit_id,actor.user_id,actor.organization_id,ticket."licenseeId",'SUPPORT_TICKET_UPDATED',
    'SupportTicket',p_ticket_id,jsonb_build_object('status',p_status,'assignedToUserId',p_assigned_to_user_id),p_changed_at);
  RETURN app_rls.b03_get_support_ticket(p_ticket_id,p_request_id);
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_add_support_ticket_message(
  p_ticket_id text,p_message text,p_is_internal boolean,
  p_created_at timestamp without time zone,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE ticket record;
DECLARE message_id text:=gen_random_uuid()::text;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true)<>'support-ticket-message'
     OR p_ticket_id !~ '^[0-9a-fA-F-]{36}$'
     OR length(btrim(coalesce(p_message,''))) NOT BETWEEN 2 AND 4000
     OR p_created_at IS NULL OR abs(extract(epoch FROM (p_created_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM app_rls.require_recent_mfa_session(
    current_setting('app.auth_session_id',true),clock_timestamp()::timestamp without time zone,30
  );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-ticket-message',true),
          set_config('app.b03_support_ticket_id',p_ticket_id,true);
  SELECT t.id,t."licenseeId" INTO ticket FROM public."SupportTicket" t WHERE t.id=p_ticket_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM set_config('app.b03_licensee_id',coalesce(ticket."licenseeId",''),true);
  INSERT INTO public."SupportTicketMessage"(
    id,"ticketId","actorType","actorUserId",message,"isInternal","createdAt"
  ) VALUES (message_id,p_ticket_id,'ADMIN',actor.user_id,btrim(p_message),p_is_internal,p_created_at);
  INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details,"createdAt")
  VALUES (gen_random_uuid()::text,actor.user_id,actor.organization_id,ticket."licenseeId",
    'SUPPORT_TICKET_MESSAGE_ADDED','SupportTicket',p_ticket_id,
    jsonb_build_object('isInternal',p_is_internal,'messageLength',length(btrim(p_message))),p_created_at);
  RETURN jsonb_build_object(
    'id',message_id,'ticketId',p_ticket_id,'actorType','ADMIN','actorUserId',actor.user_id,
    'message',btrim(p_message),'isInternal',p_is_internal,'createdAt',p_created_at,
    'actorUser',jsonb_build_object('id',actor.user_id,'name',(SELECT u.name FROM public."User" u WHERE u.id=actor.user_id))
  );
END
$fn$;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
REVOKE CREATE ON SCHEMA app_rls FROM mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
GRANT CREATE ON SCHEMA app_rls TO mscqr_prd_rls_phase2_auth_owner;
SET LOCAL ROLE mscqr_prd_rls_phase2_auth_owner;
CREATE OR REPLACE FUNCTION app_rls.printing_worker_reconcile(
  p_operation text,p_request_id text,p_limit integer
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE affected integer:=0; now_at timestamp without time zone:=transaction_timestamp();
  job_row record; session_row record; item_row record; job_expired boolean; job_uncertain boolean;
BEGIN
  IF (session_user<>'mscqr_prd_rls_phase2_worker' OR p_operation NOT IN ('EXPIRE_CONFIRMATIONS','RECONCILE_BATCHES','RECOVER_UNSUBMITTED')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_limit NOT BETWEEN 1 AND 1000) IS NOT FALSE THEN RAISE EXCEPTION 'PRINTING_WORKER_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-worker-'||lower(p_operation),true),
          set_config('app.printing_request_id',p_request_id,true);
  IF p_operation='RECOVER_UNSUBMITTED' THEN
    FOR job_row IN SELECT DISTINCT j.id,j."printerId" FROM public."PrintJob" j
      JOIN public."PrintSession" ps ON ps."printJobId"=j.id
      JOIN public."PrintItem" pi ON pi."printSessionId"=ps.id
      WHERE j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
        AND pi.state='ISSUED' AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
        AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
        AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at
      ORDER BY j.id LIMIT p_limit
    LOOP
      IF job_row."printerId" IS NOT NULL AND NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||job_row."printerId",0))
      THEN CONTINUE; END IF;
      PERFORM set_config('app.printing_job_id',job_row.id,true);
      PERFORM 1 FROM public."PrintJob" j WHERE j.id=job_row.id AND j.status IN ('PENDING','SENT') FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN CONTINUE; END IF;
      FOR item_row IN SELECT pi.id,pi."qrCodeId",pi."dispatchMetadata",pi."printSessionId" FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printJobId"=job_row.id AND pi.state='ISSUED' AND pi."dispatchedAt" IS NULL
          AND pi."agentAckedAt" IS NULL AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
          AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at
        ORDER BY pi.id FOR UPDATE OF pi SKIP LOCKED LIMIT (p_limit-affected)
      LOOP
        PERFORM set_config('app.printing_item_id',item_row.id,true);
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',item_row."dispatchMetadata"->>'attemptId',
            'journalState','UNKNOWN','recoveredAt',now_at),"updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',
          jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId','reason','no_backend_dispatch_intent'),
          (SELECT j."manufacturerId" FROM public."PrintJob" j WHERE j.id=job_row.id),now_at);
        INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
        SELECT gen_random_uuid()::text,j."batchId",j.id,item_row."qrCodeId",'WORKER_RECOVER_UNSUBMITTED',
          j."manufacturerId",jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at
        FROM public."PrintJob" j WHERE j.id=job_row.id;
        affected:=affected+1;
      END LOOP;
      EXIT WHEN affected>=p_limit;
    END LOOP;
  ELSIF p_operation='EXPIRE_CONFIRMATIONS' THEN
    -- Keep the acknowledged item confirmable; timeout alone cannot prove physical failure.
    FOR job_row IN SELECT j.id,j."printerId",j."batchId",j."manufacturerId" FROM public."PrintJob" j
      WHERE j.status IN ('PENDING','SENT','PAUSED') AND EXISTS (
        SELECT 1 FROM public."PrintSession" ps JOIN public."PrintItem" pi ON pi."printSessionId"=ps.id
        WHERE ps."printJobId"=j.id AND (
          (pi.state='AGENT_ACKED' AND (pi."confirmationDeadlineAt"<now_at OR
            (pi."confirmationDeadlineAt" IS NULL AND pi."agentAckedAt"<now_at-interval '10 minutes')))
          OR (pi.state='ISSUED' AND pi."dispatchedAt" IS NOT NULL AND pi."agentAckedAt" IS NULL
            AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
            AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at))
          AND pi."pipelineState"<>'NEEDS_OPERATOR_ACTION'
      ) ORDER BY j.id LIMIT p_limit
    LOOP
      IF job_row."printerId" IS NOT NULL AND NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||job_row."printerId",0))
      THEN CONTINUE; END IF;
      PERFORM 1 FROM public."PrintJob" j WHERE j.id=job_row.id AND j."printerId" IS NOT DISTINCT FROM job_row."printerId"
        AND j.status IN ('PENDING','SENT','PAUSED') FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN CONTINUE; END IF;
      PERFORM set_config('app.printing_job_id',job_row.id,true);
      SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
        WHERE ps."printJobId"=job_row.id FOR UPDATE;
      job_expired:=false;
      job_uncertain:=false;
      FOR item_row IN SELECT pi.id,pi.state,pi."qrCodeId",pi."dispatchMetadata" FROM public."PrintItem" pi
        WHERE pi."printSessionId"=session_row.id AND (
          (pi.state='AGENT_ACKED' AND (pi."confirmationDeadlineAt"<now_at OR
            (pi."confirmationDeadlineAt" IS NULL AND pi."agentAckedAt"<now_at-interval '10 minutes')))
          OR (pi.state='ISSUED' AND pi."dispatchedAt" IS NOT NULL AND pi."agentAckedAt" IS NULL
            AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
            AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at))
          AND pi."pipelineState"<>'NEEDS_OPERATOR_ACTION'
        ORDER BY coalesce(pi."confirmationDeadlineAt",pi."agentAckedAt"+interval '10 minutes',
          (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp),pi.id
        FOR UPDATE SKIP LOCKED LIMIT (p_limit-affected)
      LOOP
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=CASE WHEN item_row.state='ISSUED' THEN 'physical_outcome_unconfirmed'
            ELSE 'confirmation_deadline_expired' END,"updatedAt"=now_at
          WHERE id=item_row.id;
        IF item_row.state='ISSUED' THEN
          job_uncertain:=true;
          INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
          VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
            'WORKER_DISPATCH_OUTCOME_UNCERTAIN',job_row."manufacturerId",
            jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
        END IF;
        affected:=affected+1;
        job_expired:=true;
      END LOOP;
      IF job_expired THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",
            CASE WHEN job_uncertain THEN 'physical_outcome_unconfirmed' ELSE 'confirmation_deadline_expired' END),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",
            CASE WHEN job_uncertain THEN 'physical_outcome_unconfirmed' ELSE 'confirmation_deadline_expired' END),
          "updatedAt"=now_at WHERE id=job_row.id;
      END IF;
      EXIT WHEN affected>=p_limit;
    END LOOP;
  ELSE
    WITH target AS (
      SELECT b.id FROM public."Batch" b
       WHERE b."lifecycleState" IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
       ORDER BY b."updatedAt",b.id FOR UPDATE SKIP LOCKED LIMIT p_limit
    ), state AS (
      SELECT t.id,
        bool_or(j.status='CONFIRMED') AS confirmed_job,
        bool_or(j.status IN ('PENDING','SENT','PAUSED')) AS active_job
      FROM target t LEFT JOIN public."PrintJob" j ON j."batchId"=t.id GROUP BY t.id
    )
    UPDATE public."Batch" b SET "lifecycleState"=CASE
      WHEN s.confirmed_job THEN 'PRINT_CONFIRMED'::public."BatchLifecycleState"
      WHEN s.active_job THEN 'PRINT_ACKNOWLEDGED'::public."BatchLifecycleState"
      ELSE b."lifecycleState" END,"updatedAt"=now_at
      FROM state s WHERE b.id=s.id AND b."lifecycleState" IS DISTINCT FROM CASE
      WHEN s.confirmed_job THEN 'PRINT_CONFIRMED'::public."BatchLifecycleState"
      WHEN s.active_job THEN 'PRINT_ACKNOWLEDGED'::public."BatchLifecycleState"
      ELSE b."lifecycleState" END;
    GET DIAGNOSTICS affected=ROW_COUNT;
  END IF;
  RETURN affected;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_claim_support_response_emails(
  p_attempted_at timestamp without time zone,p_batch_size integer
) RETURNS TABLE(id text,"organizationId" text,"licenseeId" text,"reporterUserId" text,title text,body text,data jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE stale record;
DECLARE candidate record;
DECLARE current_report record;
BEGIN
  IF (session_user<>'mscqr_prd_rls_phase2_worker'
     OR current_setting('app.system_identity',true)<>'identity-worker'
     OR current_setting('app.job_type',true)<>'SUPPORT_RESPONSE_EMAIL'
     OR current_setting('app.request_id',true) !~* '^[0-9a-f-]{36}$'
     OR p_batch_size NOT BETWEEN 1 AND 10
     OR p_attempted_at IS NULL OR abs(extract(epoch FROM (clock_timestamp()-p_attempted_at)))>60) IS NOT FALSE THEN
    RAISE EXCEPTION 'B03_SUPPORT_EMAIL_WORKER_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-email-claim',true);
  FOR stale IN WITH stale_ids AS (
    SELECT n.id FROM public."Notification" n
    WHERE n.channel='EMAIL' AND n.type='support_issue_response'
      AND n.data->>'emailState'='CLAIMED'
      AND n."updatedAt"<p_attempted_at-interval '15 minutes'
    ORDER BY n."updatedAt",n.id FOR UPDATE SKIP LOCKED LIMIT p_batch_size
  ), expired AS (
    UPDATE public."Notification" n SET
      data=n.data||jsonb_build_object('emailState','UNKNOWN','errorCode','CLAIM_EXPIRED'),
      "updatedAt"=p_attempted_at
    FROM stale_ids s WHERE n.id=s.id
    RETURNING n.id,n.body,n.data,n."licenseeId"
  ) SELECT * FROM expired LOOP
    PERFORM set_config('app.b03_support_report_id',stale.data->>'supportReportId',true),
            set_config('app.b03_licensee_id',coalesce(stale."licenseeId",''),true);
    UPDATE public."SupportIssueReport" r SET
      "emailDeliveryStatus"='UNKNOWN',"emailErrorCode"='CLAIM_EXPIRED',"updatedAt"=p_attempted_at
    WHERE r.id=stale.data->>'supportReportId' AND r."responseMessage"=stale.body
      AND r."respondedAt"=(stale.data->>'respondedAt')::timestamp without time zone;
  END LOOP;
  FOR candidate IN
    SELECT n.id,n.body,n.data FROM public."Notification" n
    WHERE n.channel='EMAIL' AND n.type='support_issue_response' AND n."emailedAt" IS NULL
      AND n.data->>'emailState' IN ('QUEUED','FAILED')
      AND coalesce((n.data->>'attempts')::integer,0)<5
      AND (n.data->>'emailState'='QUEUED' OR n."updatedAt"+interval '5 minutes'<=p_attempted_at)
    ORDER BY n."createdAt",n.id FOR UPDATE SKIP LOCKED LIMIT p_batch_size
  LOOP
    PERFORM set_config('app.b03_support_report_id',candidate.data->>'supportReportId',true);
    SELECT r."respondedAt",r."responseMessage" INTO current_report
      FROM public."SupportIssueReport" r WHERE r.id=candidate.data->>'supportReportId' FOR UPDATE;
    IF NOT FOUND OR current_report."respondedAt" IS DISTINCT FROM
        (candidate.data->>'respondedAt')::timestamp without time zone
        OR current_report."responseMessage" IS DISTINCT FROM candidate.body THEN
      UPDATE public."Notification" n SET
        data=n.data||jsonb_build_object('emailState','CANCELLED','errorCode','SUPERSEDED'),
        "updatedAt"=p_attempted_at WHERE n.id=candidate.id;
      CONTINUE;
    END IF;
    RETURN QUERY UPDATE public."Notification" n SET
      data=n.data||jsonb_build_object('emailState','CLAIMED',
        'claimToken',current_setting('app.request_id',true),
        'attempts',coalesce((n.data->>'attempts')::integer,0)+1),
      "updatedAt"=p_attempted_at
    WHERE n.id=candidate.id
    RETURNING n.id,n."orgId",n."licenseeId",n."userId",n.title,n.body,n.data;
  END LOOP;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_complete_support_response_email(
  p_notification_id text,p_claim_token text,p_status text,p_error_code text,p_provider_message_id text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE notification record;
BEGIN
  IF (session_user<>'mscqr_prd_rls_phase2_worker'
     OR current_setting('app.system_identity',true)<>'identity-worker'
     OR current_setting('app.job_type',true)<>'SUPPORT_RESPONSE_EMAIL'
     OR current_setting('app.request_id',true) !~* '^[0-9a-f-]{36}$'
     OR p_status NOT IN ('SENT','FAILED','UNKNOWN','DRY_RUN')
     OR p_claim_token !~* '^[0-9a-f-]{36}$'
     OR length(coalesce(p_error_code,''))>80
     OR length(coalesce(p_provider_message_id,''))>191) IS NOT FALSE THEN
    RAISE EXCEPTION 'B03_SUPPORT_EMAIL_WORKER_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-email-complete',true),
          set_config('app.b03_notification_id',p_notification_id,true);
  SELECT n.id,n."licenseeId",n."orgId",n."userId",n.body,n.data,n."emailedAt"
    INTO notification FROM public."Notification" n WHERE n.id=p_notification_id
      AND n.channel='EMAIL' AND n.type='support_issue_response' FOR UPDATE;
  IF NOT FOUND OR notification.data->>'claimToken' IS DISTINCT FROM p_claim_token THEN
    RAISE EXCEPTION 'B03_SUPPORT_EMAIL_WORKER_DENIED' USING ERRCODE='42501';
  END IF;
  IF notification.data->>'emailState'=p_status THEN RETURN true; END IF;
  IF notification.data->>'emailState' IS DISTINCT FROM 'CLAIMED' THEN
    RAISE EXCEPTION 'B03_SUPPORT_EMAIL_WORKER_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_support_report_id',notification.data->>'supportReportId',true),
          set_config('app.b03_licensee_id',coalesce(notification."licenseeId",''),true);
  UPDATE public."Notification" n SET
    data=n.data||jsonb_build_object('emailState',p_status,'errorCode',p_error_code,
      'providerMessageId',p_provider_message_id),
    "emailedAt"=CASE WHEN p_status='SENT' THEN clock_timestamp() ELSE n."emailedAt" END,
    "updatedAt"=clock_timestamp()
  WHERE n.id=p_notification_id;
  UPDATE public."SupportIssueReport" r SET
    "emailDeliveryStatus"=p_status,"emailErrorCode"=p_error_code,"updatedAt"=clock_timestamp()
  WHERE r.id=notification.data->>'supportReportId'
    AND r."responseMessage"=notification.body
    AND r."respondedAt"=(notification.data->>'respondedAt')::timestamp without time zone;
  RETURN true;
END
$fn$;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
REVOKE CREATE ON SCHEMA app_rls FROM mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
ALTER POLICY "tenant_directory_qrcode_select" ON public."QRCode" USING ((SELECT coalesce(current_setting('app.tenant_directory_operation',true),'') <> '') AND ((current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.auth_session_verified',true)='1' AND current_setting('app.tenant_directory_session_id',true)=current_setting('app.auth_session_id',true) AND current_setting('app.tenant_directory_user_id',true)=current_setting('app.user_id',true) AND current_setting('app.tenant_directory_role',true)=current_setting('app.role',true) AND current_setting('app.tenant_directory_operation',true) IN ('licensees','users') AND EXISTS (SELECT 1 FROM public."RefreshToken" directory_session WHERE directory_session.id=current_setting('app.tenant_directory_session_id',true) AND directory_session."userId"=current_setting('app.tenant_directory_user_id',true) AND directory_session."sessionCapabilityHash"=current_setting('app.auth_session_hash',true) AND directory_session."sessionCapabilityHashVersion"='sha256-v1' AND directory_session."sessionCapabilityRevokedAt" IS NULL AND directory_session."sessionCapabilityExpiresAt">clock_timestamp() AND directory_session."revokedAt" IS NULL AND directory_session."expiresAt">clock_timestamp())) AND current_setting('app.tenant_directory_operation',true)='licensees' AND ((current_setting('app.tenant_directory_role',true) IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (current_setting('app.tenant_directory_scope_licensee_ids',true)='' OR "licenseeId"=ANY(string_to_array(current_setting('app.tenant_directory_scope_licensee_ids',true),',')))) OR ((current_setting('app.tenant_directory_role',true)='LICENSEE_ADMIN' OR current_setting('app.tenant_directory_role',true)='MANUFACTURER_ADMIN') AND "licenseeId"=ANY(string_to_array(current_setting('app.tenant_directory_scope_licensee_ids',true),','))))));
ALTER POLICY "qr_system_qrcode_select" ON public."QRCode" USING ((SELECT coalesce(current_setting('app.qr_operation',true),'') <> '' OR coalesce(current_setting('app.analytics_rollup_operation',true),'') <> '') AND (((current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.auth_session_verified',true)='1' AND current_setting('app.qr_session_id',true)=current_setting('app.auth_session_id',true) AND current_setting('app.qr_user_id',true)=current_setting('app.user_id',true) AND current_setting('app.qr_role',true)=current_setting('app.role',true) AND current_setting('app.qr_operation',true) IN ('qr-range-allocate','qr-code-read','qr-code-read-enriched','qr-code-stats','qr-code-delete','qr-code-token-bind','qr-code-scope','qr-batch-command','qr-allocation-request-approve','qr-allocation-request-list','qr-allocation-request-create','qr-allocation-request-reject','qr-inventory-read','qr-scan-analytics','qr-audit-export') AND EXISTS (SELECT 1 FROM public."RefreshToken" qr_session WHERE qr_session.id=current_setting('app.qr_session_id',true) AND qr_session."userId"=current_setting('app.qr_user_id',true) AND qr_session."sessionCapabilityHash"=current_setting('app.auth_session_hash',true) AND qr_session."sessionCapabilityHashVersion"='sha256-v1' AND qr_session."sessionCapabilityRevokedAt" IS NULL AND qr_session."sessionCapabilityExpiresAt">clock_timestamp() AND qr_session."revokedAt" IS NULL AND qr_session."expiresAt">clock_timestamp())) AND (current_setting('app.qr_role',true) IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR (current_setting('app.qr_role',true)='LICENSEE_ADMIN' AND "licenseeId"=current_setting('app.qr_licensee_id',true)) OR (current_setting('app.qr_role',true)='MANUFACTURER_ADMIN' AND "licenseeId"=ANY(string_to_array(current_setting('app.qr_scope_licensee_ids',true),','))))) OR (current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_worker' AND current_setting('app.analytics_rollup_operation',true)='inventory')));
ALTER POLICY "printing_lifecycle_qrcode_select" ON public."QRCode" USING ((SELECT coalesce(current_setting('app.printing_session_id',true),'') <> '' OR coalesce(current_setting('app.printing_operation',true),'') <> '') AND ((current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.printing_session_id',true)<>'' AND "batchId"=current_setting('app.printing_batch_id',true)) OR (current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.printing_operation',true) LIKE 'printing-connector-%' AND "printJobId"=current_setting('app.printing_job_id',true)) OR (current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_worker' AND current_setting('app.printing_operation',true) LIKE 'printing-worker-%' AND current_setting('app.printing_operation',true)='printing-worker-network' AND "printJobId"=current_setting('app.printing_job_id',true))));
ALTER POLICY "printing_run_projection_qrcode_select" ON public."QRCode" USING ((SELECT coalesce(current_setting('app.printing_operation',true),'') <> '') AND (current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.printing_session_id',true)<>'' AND current_setting('app.printing_operation',true)='printing-manufacturer-run-projection' AND current_setting('app.printing_role',true)='MANUFACTURER_ADMIN' AND id IN (
    SELECT pi."qrCodeId" FROM public."PrintItem" pi JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
    WHERE ps."printJobId" IN (SELECT jsonb_array_elements_text(coalesce(nullif(current_setting('app.printing_run_projection_job_ids',true),'')::jsonb,'[]'::jsonb))) AND ps."batchId" IN (SELECT jsonb_array_elements_text(coalesce(nullif(current_setting('app.printing_run_projection_batch_ids',true),'')::jsonb,'[]'::jsonb)))
      AND ps."manufacturerId"=current_setting('app.printing_user_id',true)
  )));
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_rows(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text,page_limit integer,page_offset integer)
RETURNS TABLE(row_data jsonb) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE fingerprint text; focus_licensee_id text; source_batch_id text;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR page_limit IS NULL OR page_offset IS NULL
     OR page_limit NOT BETWEEN 0 AND 500 OR page_offset<0
     OR (focus_batch_id IS NULL AND page_limit=0)
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  IF focus_batch_id IS NOT NULL THEN
    SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id")
      INTO focus_licensee_id,source_batch_id
    FROM public."Batch" f WHERE f."id"=focus_batch_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  END IF;
  RETURN QUERY
  WITH page AS MATERIALIZED (
  SELECT b."id" AS id,b."manufacturerId" AS manufacturer_id,
    b."updatedAt" AS updated_at,b."createdAt" AS created_at,
    to_jsonb(b) || jsonb_build_object(
    'licensee',jsonb_build_object('id',l."id",'name',l."name",'prefix',l."prefix"),
    'manufacturer',CASE WHEN m."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',m."id",'name',m."name",'email',m."email") END
  ) || CASE WHEN focus_batch_id IS NULL THEN jsonb_build_object(
    'parentBatch',CASE WHEN parent_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',parent_b."id",'name',parent_b."name") END,
    'rootBatch',CASE WHEN root_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',root_b."id",'name',root_b."name") END
  ) ELSE '{}'::jsonb END AS data
  FROM public."Batch" b
  JOIN public."Licensee" l ON l."id"=b."licenseeId"
  LEFT JOIN public."User" m ON m."id"=b."manufacturerId"
  LEFT JOIN public."Batch" parent_b ON parent_b."id"=b."parentBatchId"
  LEFT JOIN public."Batch" root_b ON root_b."id"=b."rootBatchId"
  WHERE (focus_batch_id IS NULL AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))))
     OR (focus_batch_id IS NOT NULL AND b."licenseeId"=focus_licensee_id
       AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id))
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN b."updatedAt" END DESC,
           CASE WHEN focus_batch_id IS NULL THEN b."createdAt" END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."createdAt" END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."id" END ASC
  LIMIT CASE WHEN focus_batch_id IS NULL THEN page_limit ELSE 2147483647 END
  OFFSET CASE WHEN focus_batch_id IS NULL THEN page_offset ELSE 0 END
  ), parent_counts AS (
    SELECT qr."batchId" AS batch_id,count(*) AS total,
      jsonb_build_object('statusCounts',jsonb_build_object(
        'dormant',count(*) FILTER (WHERE qr.status='DORMANT'),
        'active',count(*) FILTER (WHERE qr.status='ACTIVE'),
        'activated',count(*) FILTER (WHERE qr.status='ACTIVATED'),
        'allocated',count(*) FILTER (WHERE qr.status='ALLOCATED'),
        'printed',count(*) FILTER (WHERE qr.status='PRINTED'),
        'redeemed',count(*) FILTER (WHERE qr.status='REDEEMED'),
        'blocked',count(*) FILTER (WHERE qr.status='BLOCKED'),
        'scanned',count(*) FILTER (WHERE qr.status='SCANNED')),
      'startCode',coalesce(min(qr."displayCode") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')),min(qr."code") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE'))),
      'endCode',coalesce(max(qr."displayCode") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')),max(qr."code") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')))) AS inventory
    FROM page p JOIN public."QRCode" qr ON qr."batchId"=p.id
    WHERE p.manufacturer_id IS NULL
    GROUP BY qr."batchId"
  ), child_groups AS (
    SELECT array_agg(child.id ORDER BY child.id) AS batch_ids
    FROM (
      SELECT p.id,(row_number() OVER (ORDER BY p.id)-1)/500 AS chunk
      FROM page p WHERE p.manufacturer_id IS NOT NULL
    ) child GROUP BY child.chunk
  ), child_summaries AS (
    SELECT summary.*
    FROM child_groups g CROSS JOIN LATERAL app_rls.batch_reservable_qr_summaries(
      audit_id,requested_licensee_id,route_surface,focus_batch_id,fingerprint,g.batch_ids
    ) summary
  )
  SELECT p.data || jsonb_build_object('_count',jsonb_build_object('qrCodes',
    CASE WHEN p.manufacturer_id IS NULL THEN coalesce(pc.total,0)
      ELSE (cs.accounting->>'totalAllocated')::bigint END
  )) || CASE WHEN pc.batch_id IS NOT NULL AND app_rls.batch_operational_batch_allowed(p.id,focus_batch_id)
       THEN jsonb_build_object('_parentInventory',pc.inventory) ELSE '{}'::jsonb END
  || CASE WHEN cs.batch_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(
    '_reservableSummary',jsonb_build_object('count',cs.item_count,'startCode',cs.start_code,
      'endCode',cs.end_code,'accounting',cs.accounting-'statusCounts','statusCounts',cs.accounting->'statusCounts')
  ) END
  FROM page p LEFT JOIN parent_counts pc ON pc.batch_id=p.id
  LEFT JOIN child_summaries cs ON cs.batch_id=p.id
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN p.updated_at END DESC,
           CASE WHEN focus_batch_id IS NULL THEN p.created_at END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.created_at END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.id END ASC;
END
$function$;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_rows(audit_id text,requested_licensee_id text,route_surface text,focus_batch_id text,expected_scope_fingerprint text,page_limit integer,page_offset integer)
RETURNS TABLE(row_data jsonb) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,app_rls SET jit=off AS $function$
DECLARE fingerprint text; focus_licensee_id text; source_batch_id text; overview boolean;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR page_limit IS NULL OR page_offset IS NULL
     OR page_limit NOT BETWEEN 0 AND 500 OR page_offset<0
     OR (focus_batch_id IS NULL AND page_limit=0)
  THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  IF focus_batch_id IS NOT NULL THEN
    SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id")
      INTO focus_licensee_id,source_batch_id
    FROM public."Batch" f WHERE f."id"=focus_batch_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
  END IF;
  -- This affects projection only. No setting can grant access to additional rows.
  overview := focus_batch_id IS NULL AND app_rls.current_role()='LICENSEE_ADMIN'
    AND current_setting('app.batch_overview',true) IS NOT DISTINCT FROM 'on';
  RETURN QUERY
  WITH page AS MATERIALIZED (
  SELECT b."id" AS id,b."manufacturerId" AS manufacturer_id,
    b."updatedAt" AS updated_at,b."createdAt" AS created_at,
    to_jsonb(b) || jsonb_build_object(
    'licensee',jsonb_build_object('id',l."id",'name',l."name",'prefix',l."prefix"),
    'manufacturer',CASE WHEN m."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',m."id",'name',m."name",'email',m."email") END
  ) || CASE WHEN focus_batch_id IS NULL THEN jsonb_build_object(
    'parentBatch',CASE WHEN parent_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',parent_b."id",'name',parent_b."name") END,
    'rootBatch',CASE WHEN root_b."id" IS NULL THEN 'null'::jsonb ELSE jsonb_build_object('id',root_b."id",'name',root_b."name") END
  ) ELSE '{}'::jsonb END AS data
  FROM public."Batch" b
  JOIN public."Licensee" l ON l."id"=b."licenseeId"
  LEFT JOIN public."User" m ON m."id"=b."manufacturerId"
  LEFT JOIN public."Batch" parent_b ON parent_b."id"=b."parentBatchId"
  LEFT JOIN public."Batch" root_b ON root_b."id"=b."rootBatchId"
  WHERE (focus_batch_id IS NULL AND (((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id()) OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM app_rls.operational_manufacturer_memberships() scope_ml WHERE scope_ml."licenseeId"=b."licenseeId"
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))))
     OR (focus_batch_id IS NOT NULL AND b."licenseeId"=focus_licensee_id
       AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id))
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN b."updatedAt" END DESC,
           CASE WHEN focus_batch_id IS NULL THEN b."createdAt" END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."createdAt" END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN b."id" END ASC
  LIMIT CASE WHEN focus_batch_id IS NULL THEN page_limit ELSE 2147483647 END
  OFFSET CASE WHEN focus_batch_id IS NULL THEN page_offset ELSE 0 END
  ), parent_counts AS (
    SELECT qr."batchId" AS batch_id,count(*) AS total,
      jsonb_build_object('statusCounts',jsonb_build_object(
        'dormant',count(*) FILTER (WHERE qr.status='DORMANT'),
        'active',count(*) FILTER (WHERE qr.status='ACTIVE'),
        'activated',count(*) FILTER (WHERE qr.status='ACTIVATED'),
        'allocated',count(*) FILTER (WHERE qr.status='ALLOCATED'),
        'printed',count(*) FILTER (WHERE qr.status='PRINTED'),
        'redeemed',count(*) FILTER (WHERE qr.status='REDEEMED'),
        'blocked',count(*) FILTER (WHERE qr.status='BLOCKED'),
        'scanned',count(*) FILTER (WHERE qr.status='SCANNED')),
      'startCode',coalesce(min(qr."displayCode") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')),min(qr."code") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE'))),
      'endCode',coalesce(max(qr."displayCode") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')),max(qr."code") FILTER (WHERE qr.status IN ('DORMANT','ACTIVE')))) AS inventory
    FROM page p JOIN public."QRCode" qr ON qr."batchId"=p.id
    WHERE p.manufacturer_id IS NULL
    GROUP BY qr."batchId"
  ), child_groups AS (
    SELECT array_agg(child.id ORDER BY child.id) AS batch_ids
    FROM (
      SELECT p.id,(row_number() OVER (ORDER BY p.id)-1)/500 AS chunk
      FROM page p WHERE p.manufacturer_id IS NOT NULL
    ) child GROUP BY child.chunk
  ), child_summaries AS (
    SELECT summary.*
    FROM child_groups g CROSS JOIN LATERAL (
      -- Retain the same ordered child IDs for the page join, without computing print fields.
      SELECT id AS batch_id,NULL::bigint AS item_count,NULL::text AS start_code,NULL::text AS end_code,NULL::jsonb AS accounting
      FROM unnest(g.batch_ids) id WHERE overview
      UNION ALL
      SELECT * FROM app_rls.batch_reservable_qr_summaries(
        audit_id,requested_licensee_id,route_surface,focus_batch_id,fingerprint,g.batch_ids
      ) WHERE NOT overview
    ) summary
  )
  SELECT p.data || CASE WHEN p.manufacturer_id IS NOT NULL AND overview
    THEN '{}'::jsonb ELSE jsonb_build_object('_count',jsonb_build_object('qrCodes',
    CASE WHEN p.manufacturer_id IS NULL THEN coalesce(pc.total,0)
      ELSE (cs.accounting->>'totalAllocated')::bigint END
  )) END || CASE WHEN pc.batch_id IS NOT NULL AND app_rls.batch_operational_batch_allowed(p.id,focus_batch_id)
       THEN jsonb_build_object('_parentInventory',pc.inventory) ELSE '{}'::jsonb END
  || CASE WHEN overview OR cs.batch_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(
    '_reservableSummary',jsonb_build_object('count',cs.item_count,'startCode',cs.start_code,
      'endCode',cs.end_code,'accounting',cs.accounting-'statusCounts','statusCounts',cs.accounting->'statusCounts')
  ) END
  FROM page p LEFT JOIN parent_counts pc ON pc.batch_id=p.id
  LEFT JOIN child_summaries cs ON cs.batch_id=p.id
  ORDER BY CASE WHEN focus_batch_id IS NULL THEN p.updated_at END DESC,
           CASE WHEN focus_batch_id IS NULL THEN p.created_at END DESC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.created_at END ASC,
           CASE WHEN focus_batch_id IS NOT NULL THEN p.id END ASC;
END
$function$;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
GRANT CREATE ON SCHEMA app_rls TO mscqr_prd_rls_phase2_auth_owner;
SET LOCAL ROLE mscqr_prd_rls_phase2_auth_owner;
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
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
REVOKE CREATE ON SCHEMA app_rls FROM mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
CREATE OR REPLACE FUNCTION app_rls.operational_manufacturer_memberships()
RETURNS TABLE ("licenseeId" text, "orgId" text, "isPrimary" boolean, "updatedAt" timestamp without time zone)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls ROWS 100 AS $fn$
DECLARE prior_loading text := current_setting('app.operational_scope_loading',true);
BEGIN
  -- Check home and selected memberships together, then restore the selector
  -- before returning to the caller. Only the bound actor's live links qualify.
  PERFORM set_config('app.operational_scope_loading','1',true);
  RETURN QUERY
  SELECT ml."licenseeId",l."orgId",ml."isPrimary",ml."updatedAt"
  FROM public."ManufacturerLicenseeLink" ml
  JOIN public."Licensee" l ON l."id"=ml."licenseeId"
  JOIN public."Organization" o ON o."id"=l."orgId"
  WHERE ml."manufacturerId"=app_rls.current_user_id()
    AND ml."manufacturerId"=app_rls.current_manufacturer_id()
    AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  PERFORM set_config('app.operational_scope_loading',coalesce(prior_loading,''),true);
END
$fn$;
RESET ROLE;
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
GRANT CREATE ON SCHEMA app_rls TO mscqr_prd_rls_phase2_auth_owner;
SET LOCAL ROLE mscqr_prd_rls_phase2_auth_owner;
CREATE OR REPLACE FUNCTION app_auth.load_refresh_session_state(
  p_token_id text,p_hashes text[],p_requested_licensee_id text,p_requested_scope_version text,p_checked_at timestamp without time zone,p_request_id text
) RETURNS TABLE("userId" text,"email" text,"name" text,"role" text,"legacyLicenseeId" text,"legacyOrganizationId" text,"emailVerifiedAt" timestamp without time zone,"sessionLicenseeId" text,"sessionOrganizationId" text,"scopeVersion" text,"selectedLicenseeId" text,"selectedLicenseeName" text,"selectedLicenseePrefix" text,"selectedLicenseeBrandName" text,"selectedLicenseeOrganizationId" text,"linkedLicensees" jsonb,"mfaRequired" boolean,"mfaEnabled" boolean,"mfaEnrolled" boolean,"mfaLastUsedAt" timestamp without time zone,"mfaMethods" text[],"mfaPreferredMethod" text)
LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,public AS $fn$
DECLARE t record; u record; selected record; linked record; selected_found boolean:=false; links jsonb:='[]'::jsonb; mfa_enabled boolean; mfa_last timestamp without time zone; methods text[];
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
    -- The bearer binds the actor. Only their live links can select an organization for this lookup.
    FOR linked IN
      SELECT l.id,l.name,l.prefix,l."brandName",l."orgId",ml."isPrimary",ml."updatedAt"
      FROM public."ManufacturerLicenseeLink" ml JOIN public."Licensee" l ON l.id=ml."licenseeId"
      WHERE ml."manufacturerId"=u.id AND l."isActive" AND l."suspendedAt" IS NULL
      ORDER BY ml."isPrimary" DESC,ml."createdAt",ml."licenseeId"
    LOOP
      PERFORM set_config('app.b01_organization_id',linked."orgId",true);
      IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=linked."orgId" AND o."isActive") THEN
        CONTINUE;
      END IF;
      IF NOT selected_found AND (p_requested_licensee_id IS NULL OR linked.id=p_requested_licensee_id) THEN
        selected:=linked;
        selected_found:=true;
      END IF;
      links:=links || jsonb_build_array(jsonb_build_object(
        'id',linked.id,'name',linked.name,'prefix',linked.prefix,'brandName',linked."brandName",
        'orgId',linked."orgId",'isPrimary',linked."isPrimary",
        'scopeVersion',to_char(linked."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')));
    END LOOP;
    PERFORM set_config('app.b01_organization_id',coalesce(t."orgId",''),true);
    IF NOT selected_found THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_DENIED' USING ERRCODE='42501'; END IF;
    IF p_requested_licensee_id IS NOT NULL AND (p_requested_scope_version IS NULL OR to_char(selected."updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')<>p_requested_scope_version) THEN RAISE EXCEPTION 'MANUFACTURER_SCOPE_STALE' USING ERRCODE='42501'; END IF;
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
SET LOCAL ROLE mscqr_prd_rls_phase2_owner;
REVOKE CREATE ON SCHEMA app_rls FROM mscqr_prd_rls_phase2_auth_owner;
RESET ROLE;
