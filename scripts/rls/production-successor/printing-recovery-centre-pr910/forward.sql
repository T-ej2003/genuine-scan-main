SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT CREATE ON SCHEMA app_rls TO "mscqr_prd_rls_phase2_auth_owner";
RESET ROLE;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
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
  IF session_user<>'mscqr_prd_rls_phase2_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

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
            AND (sc.value->'clearedJobs') ? j.id THEN 'VERIFIED'
            WHEN sc.value->>'jobId'=j.id THEN 'VERIFICATION_PENDING' END
          FROM public."SystemCheckpoint" sc
          WHERE sc.key='connector-execution:'||ps."printerRegistrationId" AND sc.value->>'printerId'=j."printerId"
        ) END AS execution_safety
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
      'executionSafety',execution_safety,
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
RESET ROLE;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_prd_rls_phase2_auth_owner";
ALTER POLICY "printing_upgrade_printitemevent_select" ON public."PrintItemEvent" USING (current_user='mscqr_prd_rls_phase2_auth_owner' AND session_user='mscqr_prd_rls_phase2_app' AND current_setting('app.printing_operation',true) LIKE 'printing-connector-%' AND ((current_setting('app.printing_operation',true)='printing-connector-upgrade-protect' AND "printItemId" IN (SELECT jsonb_array_elements_text(coalesce(nullif(current_setting('app.printing_upgrade_item_ids',true),''),'[]')::jsonb))) OR (current_setting('app.printing_operation',true) ='printing-connector-claim' AND "printItemId" IN (SELECT pi.id FROM public."PrintItem" pi WHERE pi."printSessionId"=current_setting('app.printing_session_row_id',true)))));
RESET ROLE;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT (id, "createdAt") ON TABLE public."PrintItemEvent" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT CREATE ON SCHEMA app_rls TO "mscqr_prd_rls_phase2_auth_owner";
RESET ROLE;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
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
  IF session_user<>'mscqr_prd_rls_phase2_app' THEN RAISE EXCEPTION 'CONNECTOR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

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
        ) END AS execution_safety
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
      'executionSafety',execution_safety,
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
CREATE OR REPLACE FUNCTION app_rls.printing_retirement(
  p_capability text,p_request_id text,p_operation text,p_job_id text,p_item_id text,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $function$
DECLARE
  actor record; job_row record; item_row record; approval record;
  device_id text; registration_id text; attempt_id text; proof jsonb; approval_id text;
  legacy_evidence_sha text;
  observation jsonb; prior_observation record; observation_metadata jsonb;
  now_at timestamp:=transaction_timestamp();
BEGIN
  IF p_operation NOT IN ('LIST','REQUEST','APPROVE','REJECT','OBSERVE')
    OR p_job_id IS NULL OR p_job_id !~* '^[0-9a-f-]{36}$'
    OR (p_operation<>'LIST' AND (p_item_id IS NULL OR p_item_id !~* '^[0-9a-f-]{36}$'
      OR length(coalesce(btrim(p_reason),'')) NOT BETWEEN 8 AND CASE WHEN p_operation='OBSERVE' THEN 3200 ELSE 500 END))
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,'printing-job-control',p_request_id,NULL);
  PERFORM set_config('app.printing_job_id',p_job_id,true);
  SELECT j."printerId",j."batchId",j."manufacturerId" INTO job_row FROM public."PrintJob" j WHERE j.id=p_job_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(p_capability,'printing-job-control',p_request_id,job_row."batchId");
  IF actor.role NOT IN ('MANUFACTURER_ADMIN','LICENSEE_ADMIN')
    OR (actor.role='MANUFACTURER_ADMIN' AND job_row."manufacturerId"<>actor."userId")
    OR (p_operation IN ('REQUEST','OBSERVE') AND actor.role<>'MANUFACTURER_ADMIN')
    OR (p_operation IN ('APPROVE','REJECT') AND actor.role<>'LICENSEE_ADMIN')
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  device_id:=job_row."printerId";
  IF p_operation<>'LIST' THEN
    IF device_id IS NULL THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||device_id,0));
  END IF;
  PERFORM set_config('app.printing_job_id',p_job_id,true),
    set_config('app.printing_operation','printing-qr-retirement',true);
  SELECT j.status,j."pipelineState",j."printMode",j."batchId",j."manufacturerId",j."printerId"
    INTO STRICT job_row FROM public."PrintJob" j WHERE j.id=p_job_id;
  IF job_row."printerId" IS DISTINCT FROM device_id
    OR job_row."manufacturerId" IS DISTINCT FROM actor."batchManufacturerId"
  THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT ps.id INTO STRICT approval FROM public."PrintSession" ps WHERE ps."printJobId"=p_job_id;
  PERFORM set_config('app.printing_session_row_id',approval.id,true);
  SELECT ps.id,ps."printerRegistrationId" INTO STRICT approval FROM public."PrintSession" ps
    WHERE ps.id=approval.id AND ps."batchId"=job_row."batchId"
      AND ps."manufacturerId"=job_row."manufacturerId" AND ps."printerId"=device_id
      AND ps."printerRegistrationId" IS NOT NULL;
  registration_id:=approval."printerRegistrationId";

  IF p_operation='LIST' THEN
    RETURN (SELECT coalesce(jsonb_agg(entry ORDER BY entry->>'itemId'),'[]'::jsonb)
      FROM (
        SELECT jsonb_build_object('itemId',pi.id,'serial',q."displayCode",'status',coalesce(a.status,'UNREQUESTED'),
          'requestReason',a.reason,
          'attemptId',CASE WHEN actor.role='MANUFACTURER_ADMIN' AND eligibility.allowed THEN pi."dispatchMetadata"->>'attemptId' END,
          'canVerifyQr',actor.role='MANUFACTURER_ADMIN' AND eligibility.allowed AND coalesce(q."tokenHash" ~ '^[a-f0-9]{64}$',false),
          'observation',observed.summary,'canRequest',a.id IS NULL AND actor.role='MANUFACTURER_ADMIN' AND eligibility.allowed,
          'canReject',coalesce(a.status='PENDING' AND actor.role='LICENSEE_ADMIN' AND a."requestedByUserId"<>actor."userId",false),
          'canApprove',coalesce(a.status='PENDING' AND actor.role='LICENSEE_ADMIN'
            AND a."requestedByUserId"<>actor."userId" AND eligibility.allowed
            AND a.legacy_evidence_sha IS NOT DISTINCT FROM legacy.evidence_sha,false)) AS entry
        FROM public."PrintItem" pi JOIN public."QRCode" q ON q.id=pi."qrCodeId"
        LEFT JOIN LATERAL (
          SELECT sa.id,sa.status,sa."requestedByUserId",sa.payload->>'reason' AS reason,
            sa.payload->>'legacyEvidenceSha256' AS legacy_evidence_sha
          FROM public."SensitiveActionApproval" sa WHERE sa."actionKey"='PRINT_QR_RETIREMENT'
            AND sa."entityType"='PrintItem' AND sa."entityId"=pi.id AND sa."licenseeId"=actor."batchLicenseeId"
            AND sa.payload->'binding'=jsonb_build_object('jobId',p_job_id,'sessionId',approval.id,'qrId',q.id,
              'printerId',device_id,'registrationId',registration_id,'attemptId',pi."dispatchMetadata"->>'attemptId',
              'payloadHash',pi."dispatchMetadata"->>'payloadHash')
            AND (sa.status IN ('REJECTED','EXECUTED') OR sa."expiresAt">now_at)
          ORDER BY sa."createdAt" DESC,sa.id DESC LIMIT 1
        ) a ON TRUE
        LEFT JOIN LATERAL (
          SELECT jsonb_build_object('outcome',a.metadata->>'outcome','observedAt',a."createdAt") AS summary
            FROM public."PrintAuditEvent" a WHERE a."batchId"=job_row."batchId"
              AND a."printJobId"=p_job_id AND a."qrCodeId"=q.id AND a."eventType"='PRINT_OUTCOME_OBSERVED'
              AND a.metadata->'binding'->>'itemId'=pi.id
              AND a.metadata->'binding'->>'attemptId'=pi."dispatchMetadata"->>'attemptId'
            ORDER BY a."createdAt" DESC,a.id DESC LIMIT 1
        ) observed ON TRUE
        CROSS JOIN LATERAL (SELECT CASE WHEN pi.state='CANCELLED'
          AND pi."pipelineState"='NEEDS_OPERATOR_ACTION' AND pi."deviceJobRef" IS NULL
          AND pi."issuedAt"<=pi."dispatchedAt" AND pi."dispatchedAt"<=pi."agentAckedAt"
          AND pi."dispatchMetadata"->>'attemptId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN encode(sha256(convert_to(jsonb_build_array('legacy-cancelled-retirement-v1',
          pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata")::text,'UTF8')),'hex') END AS evidence_sha) legacy
        CROSS JOIN LATERAL (SELECT coalesce(job_row.status IN ('PAUSED','STOPPED')
          AND job_row."pipelineState"='NEEDS_OPERATOR_ACTION' AND job_row."printMode"='LOCAL_AGENT'
          AND (pi.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR legacy.evidence_sha IS NOT NULL)
          AND pi."dispatchedAt" IS NOT NULL
          AND pi."printConfirmedAt" IS NULL AND q.status='ACTIVATED' AND q."printedAt" IS NULL
          AND q."customerVerifiableAt" IS NULL
          AND coalesce(pi."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
          AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
          AND pi."dispatchMetadata"->>'attemptId' IS NOT NULL
          AND pi."dispatchMetadata"->>'payloadHash' ~ '^[a-f0-9]{64}$',false) AS allowed) eligibility
        WHERE pi."printSessionId"=approval.id AND (p_item_id IS NULL OR pi.id>p_item_id)
          AND q."printJobId"=p_job_id AND q."batchId"=job_row."batchId" AND q."licenseeId"=actor."batchLicenseeId"
          AND (a.id IS NOT NULL OR (actor.role='MANUFACTURER_ADMIN' AND (eligibility.allowed OR observed.summary IS NOT NULL)))
        ORDER BY pi.id LIMIT 50
      ) candidates);
  END IF;

  PERFORM 1 FROM public."PrintJob" j WHERE j.id=p_job_id FOR UPDATE;
  PERFORM 1 FROM public."PrintSession" ps WHERE ps.id=approval.id FOR UPDATE;
  PERFORM set_config('app.printing_item_id',p_item_id,true);
  SELECT pi.id,pi.state,pi."qrCodeId",pi."dispatchedAt",pi."printConfirmedAt",pi."dispatchMetadata",pi."confirmationEvidence",
    CASE WHEN pi.state='CANCELLED'
          AND pi."pipelineState"='NEEDS_OPERATOR_ACTION' AND pi."deviceJobRef" IS NULL
          AND pi."issuedAt"<=pi."dispatchedAt" AND pi."dispatchedAt"<=pi."agentAckedAt"
          AND pi."dispatchMetadata"->>'attemptId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        THEN encode(sha256(convert_to(jsonb_build_array('legacy-cancelled-retirement-v1',
          pi."issuedAt",pi."dispatchedAt",pi."agentAckedAt",pi."dispatchMetadata")::text,'UTF8')),'hex') END AS legacy_evidence_sha,
    q.status AS qr_status,q."printedAt",q."customerVerifiableAt",q."tokenHash"
    INTO item_row FROM public."PrintItem" pi JOIN public."QRCode" q ON q.id=pi."qrCodeId"
    WHERE pi.id=p_item_id AND pi."printSessionId"=approval.id
      AND q."printJobId"=p_job_id AND q."batchId"=job_row."batchId" AND q."licenseeId"=actor."batchLicenseeId"
    FOR UPDATE OF pi,q;
  IF NOT FOUND THEN RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  legacy_evidence_sha:=item_row.legacy_evidence_sha;
  attempt_id:=item_row."dispatchMetadata"->>'attemptId';
  proof:=jsonb_build_object('jobId',p_job_id,'sessionId',approval.id,'qrId',item_row."qrCodeId",
     'printerId',device_id,'registrationId',registration_id,'attemptId',attempt_id,'payloadHash',item_row."dispatchMetadata"->>'payloadHash');
  IF p_operation='OBSERVE' THEN
    observation:=p_reason::jsonb;
    IF NOT coalesce(jsonb_typeof(observation)='object'
      AND observation->>'outcome' IN ('PRINTED_READABLE','PARTIAL_OR_DAMAGED','NOT_PRINTED','UNKNOWN')
      AND observation->>'observationId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
      AND length(btrim(observation->>'evidence')) BETWEEN 8 AND 500
      AND nullif(attempt_id,'')=observation->>'attemptId'
      AND item_row."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
      AND item_row."dispatchMetadata"->>'payloadHash' ~ '^[0-9a-f]{64}$',false)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    IF observation->>'outcome'='PRINTED_READABLE' THEN
      IF NOT coalesce(observation->>'tokenHash' ~ '^[0-9a-f]{64}$'
        AND observation->>'tokenHash'=item_row."tokenHash",false)
      THEN RAISE EXCEPTION 'PRINT_OBSERVATION_QR_MISMATCH'; END IF;
    ELSIF observation->>'tokenHash' IS NOT NULL THEN
      RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED';
    END IF;

    observation_metadata:=jsonb_build_object('binding',proof||jsonb_build_object('itemId',p_item_id),
      'observationId',observation->>'observationId','outcome',observation->>'outcome',
      'evidence',btrim(observation->>'evidence'),'originalQrMatched',observation->>'outcome'='PRINTED_READABLE');
    SELECT id,metadata INTO prior_observation FROM public."PrintAuditEvent"
      WHERE "batchId"=job_row."batchId" AND "printJobId"=p_job_id AND "qrCodeId"=item_row."qrCodeId"
        AND "eventType"='PRINT_OUTCOME_OBSERVED' AND "actorId"=actor."userId"
        AND metadata->>'observationId'=observation->>'observationId'
      ORDER BY "createdAt" DESC,id DESC LIMIT 1;
    IF FOUND THEN
      IF prior_observation.metadata IS DISTINCT FROM observation_metadata
      THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
      RETURN jsonb_build_object('id',prior_observation.id,'status','OBSERVED','idempotent',true);
    END IF;
    IF NOT coalesce(job_row.status IN ('PAUSED','STOPPED') AND job_row."pipelineState"='NEEDS_OPERATOR_ACTION'
      AND job_row."printMode"='LOCAL_AGENT'
      AND (item_row.state IN ('ISSUED','AGENT_ACKED','FROZEN') OR legacy_evidence_sha IS NOT NULL)
      AND item_row."dispatchedAt" IS NOT NULL AND item_row."printConfirmedAt" IS NULL
      AND coalesce(item_row."confirmationEvidence",'null'::jsonb) IN ('null'::jsonb,'{}'::jsonb)
      AND item_row.qr_status='ACTIVATED' AND item_row."printedAt" IS NULL AND item_row."customerVerifiableAt" IS NULL,false)
    THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;

    approval_id:=gen_random_uuid()::text;
    INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
      VALUES (approval_id,job_row."batchId",p_job_id,item_row."qrCodeId",'PRINT_OUTCOME_OBSERVED',actor."userId",observation_metadata,now_at);
    RETURN jsonb_build_object('id',approval_id,'status','OBSERVED','idempotent',false);
  END IF;
  SELECT sa.id,sa.status,sa."requestedByUserId",sa.payload INTO approval
    FROM public."SensitiveActionApproval" sa WHERE sa."actionKey"='PRINT_QR_RETIREMENT'
      AND sa."entityType"='PrintItem' AND sa."entityId"=p_item_id AND sa."licenseeId"=actor."batchLicenseeId"
      AND sa.payload->'binding'=proof
      AND (sa.status IN ('REJECTED','EXECUTED') OR sa."expiresAt">now_at)
    ORDER BY sa."createdAt" DESC,sa.id DESC LIMIT 1 FOR UPDATE;

  IF p_operation='REQUEST' AND approval.id IS NOT NULL
     OR (p_operation='APPROVE' AND approval.status='EXECUTED')
     OR (p_operation='REJECT' AND approval.status='REJECTED')
  THEN RETURN jsonb_build_object('id',approval.id,'status',approval.status,'idempotent',true); END IF;
  IF p_operation<>'REQUEST' AND (approval.id IS NULL OR approval.status<>'PENDING'
    OR approval."requestedByUserId"=actor."userId") THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF p_operation='APPROVE' AND approval.payload->>'legacyEvidenceSha256' IS DISTINCT FROM legacy_evidence_sha
  THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
  IF p_operation<>'REJECT' AND (
    job_row.status NOT IN ('PAUSED','STOPPED') OR job_row."pipelineState"<>'NEEDS_OPERATOR_ACTION'
    OR job_row."printMode"<>'LOCAL_AGENT'
    OR (item_row.state NOT IN ('ISSUED','AGENT_ACKED','FROZEN') AND legacy_evidence_sha IS NULL)
    OR item_row."dispatchedAt" IS NULL OR item_row."printConfirmedAt" IS NOT NULL
    OR coalesce(item_row."confirmationEvidence",'null'::jsonb) NOT IN ('null'::jsonb,'{}'::jsonb)
    OR item_row.qr_status<>'ACTIVATED' OR item_row."printedAt" IS NOT NULL OR item_row."customerVerifiableAt" IS NOT NULL
    OR item_row."dispatchMetadata"->>'dispatchEvidenceVersion' IS DISTINCT FROM '1'
    OR attempt_id IS NULL OR item_row."dispatchMetadata"->>'payloadHash' IS NULL
    OR item_row."dispatchMetadata"->>'payloadHash' !~ '^[a-f0-9]{64}$'
  ) THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;

  approval_id:=coalesce(approval.id,gen_random_uuid()::text);
  PERFORM set_config('app.printing_retirement_approval_id',approval_id,true);
  IF p_operation='REQUEST' THEN
    INSERT INTO public."SensitiveActionApproval"(
      id,"actionKey",status,"requestedByUserId","licenseeId","entityType","entityId",payload,"expiresAt","createdAt","updatedAt"
    ) VALUES (approval_id,'PRINT_QR_RETIREMENT','PENDING',actor."userId",actor."batchLicenseeId",'PrintItem',p_item_id,
      jsonb_build_object('binding',proof,'attemptId',attempt_id,'reason',btrim(p_reason))
        || CASE WHEN legacy_evidence_sha IS NULL THEN '{}'::jsonb
             ELSE jsonb_build_object('legacyEvidenceSha256',legacy_evidence_sha) END,now_at+interval '7 days',now_at,now_at);
  ELSE
    IF p_operation='APPROVE' THEN
      UPDATE public."QRCode" SET status='BLOCKED',"blockedAt"=now_at,"updatedAt"=now_at WHERE id=item_row."qrCodeId";
      UPDATE public."PrintItem" SET state='CANCELLED',"pipelineState"='NEEDS_OPERATOR_ACTION',
        "failureReason"='historical_physical_outcome_unknown_qr_retired',"updatedAt"=now_at WHERE id=p_item_id;
    END IF;
    UPDATE public."SensitiveActionApproval" SET status=CASE WHEN p_operation='APPROVE' THEN 'EXECUTED' ELSE 'REJECTED' END,
      "reviewedByUserId"=actor."userId","reviewedAt"=now_at,
      "executedByUserId"=CASE WHEN p_operation='APPROVE' THEN actor."userId" END,
      "executedAt"=CASE WHEN p_operation='APPROVE' THEN now_at END,"updatedAt"=now_at WHERE id=approval_id;
  END IF;
  PERFORM app_rls.printing_write_audit(actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_QR_RETIREMENT_'||p_operation,'PrintJob',p_job_id,
    jsonb_build_object('approvalId',approval_id,'binding',proof,'historicalPhysicalOutcome','UNKNOWN','reason',btrim(p_reason))
      || CASE WHEN legacy_evidence_sha IS NULL THEN '{}'::jsonb
           ELSE jsonb_build_object('legacyEvidenceSha256',legacy_evidence_sha) END);
  IF p_operation='APPROVE' THEN
    INSERT INTO public."Notification"(id,"userId",audience,channel,type,title,body,data,"updatedAt")
      SELECT gen_random_uuid()::text,u.id,'SUPER_ADMIN','WEB','print_qr_retired',
        'QR label retired','The licensee approved retirement of a label with unknown physical output.',
        jsonb_build_object('approvalId',approval_id,'jobId',p_job_id,'batchId',job_row."batchId"),now_at
      FROM public."User" u WHERE u.role='SUPER_ADMIN' AND u."isActive" AND u.status='ACTIVE'
        AND u."disabledAt" IS NULL AND u."deletedAt" IS NULL;
  END IF;
  RETURN jsonb_build_object('id',approval_id,
    'status',CASE p_operation WHEN 'APPROVE' THEN 'EXECUTED' WHEN 'REJECT' THEN 'REJECTED' ELSE 'PENDING' END,
    'idempotent',false);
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

  IF session_user<>'mscqr_prd_rls_phase2_app'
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
RESET ROLE;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_prd_rls_phase2_auth_owner";
RESET ROLE;
