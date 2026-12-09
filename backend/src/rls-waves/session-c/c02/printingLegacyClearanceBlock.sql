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
        WIRE_SHA_BEGIN jsonb_build_array('mscqr.print.legacy-clearance-server-evidence.v1',legacy_scope,
          state,"pipelineState",jsonb_build_array(jsonb_build_array('ATTEMPT',id,
            to_char("issuedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            encode(sha256(convert_to(jsonb_build_array(dispatch,"issuedAt","dispatchedAt","agentAckedAt","deviceJobRef",
              "currentRenderTokenHash","failureReason","confirmationEvidence",qr_binding,approved_legacy_journal)::text,'UTF8')),'hex')))
          || events) WIRE_SHA_END) ORDER BY id COLLATE "C",attempt_id COLLATE "C")
      INTO incomplete_coverage,legacy_attempts FROM bounded;
    IF incomplete_coverage OR octet_length(legacy_attempts::text)>63000 THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
    legacy_obligations:=jsonb_build_array('mscqr.print.legacy-clearance-obligations.v1',legacy_scope,
      coalesce(legacy_release->>3,current_generation),legacy_attempts);
    legacy_obligation_sha:=WIRE_SHA_BEGIN legacy_obligations WIRE_SHA_END;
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
      IF p_operation<>'LEGACY_ACTIVATE' OR p_details->>'releaseHash' IS DISTINCT FROM WIRE_SHA_BEGIN legacy_release WIRE_SHA_END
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
    IF p_operation<>'LEGACY_COMMIT' OR p_details->>'challengeHash' IS DISTINCT FROM WIRE_SHA_BEGIN legacy_challenge WIRE_SHA_END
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
