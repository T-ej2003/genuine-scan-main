SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT CREATE ON SCHEMA "app_rls" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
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
            AND coalesce(diagnostic.verification->>'status','')<>'READY_TO_TEST',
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
            CASE WHEN device.test->>'verificationMode'='OPERATOR_CHALLENGE' THEN jsonb_build_object(
            'diagnosticId',device.test->>'testJobId','printerId',p.id,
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
          WHERE p.id=pa.metadata->>'printerId'
            AND p."printerRegistrationId"=pr.id AND p."assignedUserId"=pr."userId"
            AND p."licenseeId" IS NOT DISTINCT FROM pr."licenseeId"
            AND p."orgId" IS NOT DISTINCT FROM pr."orgId"
            AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
            AND device.test IS NOT NULL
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
        (p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic'])
        || (SELECT coalesce(jsonb_object_agg(e.key,e.value),'{}'::jsonb)
            FROM jsonb_each(coalesce(metadata,'{}'::jsonb)) e
            WHERE e.key IN ('pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement','diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic'))
        ELSE coalesce(p_payload->'metadata'-ARRAY['pendingLocalAgentTestLabel','lastLocalDiagnosticSettlement',
          'diagnosticRecoveryProductionCutoff','lastOperatorVerifiedDiagnostic'],metadata) END,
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
          'diagnosticId',current_job->>'testJobId','verificationAt',verification_now,'actorId',actor."userId",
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
    THEN next_job||jsonb_build_object('available',true,'executionGeneration',execution_state->>'generation')
    ELSE jsonb_build_object('matched',true,'idempotent',false,'status',next_job->>'status') END;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA "app_rls" FROM "mscqr_prd_rls_phase2_auth_owner";
