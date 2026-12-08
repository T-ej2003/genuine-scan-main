-- Read-only manufacturer run summary. Lifecycle mutation guards remain in printingLifecycle.sql.
CREATE OR REPLACE FUNCTION app_rls.printing_run_projection(
  p_capability text,p_purpose text,p_request_id text,p_operation text,p_subject_id text,p_options jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $fn$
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
$fn$;
REVOKE ALL ON FUNCTION app_rls.printing_run_projection(text,text,text,text,text,jsonb) FROM PUBLIC;

-- Batch history has a distinct read scope from the personal audit feed.
CREATE OR REPLACE FUNCTION app_rls.manufacturer_batch_history(
  p_capability text,p_request_id text,p_batch_id text,p_licensee_id text,p_options jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $fn$
DECLARE
  actor record;
  root_id text;
  batch_ids text[];
  page_size integer:=least(greatest(coalesce((p_options->>'limit')::integer,50),1),100);
  before_at timestamp:=nullif(p_options->>'beforeAt','')::timestamptz AT TIME ZONE 'UTC';
  before_id text:=p_options->>'beforeId';
  result jsonb;
BEGIN
  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,'printing-readiness',p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR p_batch_id IS NULL
     OR p_licensee_id IS NULL OR p_licensee_id IS DISTINCT FROM actor."batchLicenseeId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;

  SELECT coalesce(b."rootBatchId",b."parentBatchId",b.id) INTO STRICT root_id
    FROM public."Batch" b WHERE b.id=p_batch_id AND b."manufacturerId"=actor."userId";
  SELECT array_agg(b.id) INTO batch_ids FROM public."Batch" b
    WHERE b."licenseeId"=p_licensee_id AND b."manufacturerId"=actor."userId"
      AND (b.id=root_id OR b."rootBatchId"=root_id OR (b."rootBatchId" IS NULL AND b."parentBatchId"=root_id));
  PERFORM set_config('app.printing_history_batches',coalesce(to_jsonb(batch_ids)::text,'[]'),true),
    set_config('app.printing_operation','printing-manufacturer-batch-history',true);

  WITH audit_rows AS (
    SELECT 'a:'||a.id AS id,a."createdAt",a.action,
      CASE WHEN a."userId"=actor."userId" THEN 'You'
        WHEN a.action='ALLOCATED' THEN 'Licensee'
        ELSE 'Administrator' END AS "actorLabel",
      CASE WHEN a.action='ALLOCATED' AND jsonb_typeof(a.details->'quantity')='number'
        THEN jsonb_build_object('quantity',a.details->'quantity') ELSE '{}'::jsonb END AS details
    FROM public."AuditLog" a
    WHERE a."licenseeId"=p_licensee_id
      AND (
        (a."entityType"='Batch' AND a."entityId"=ANY(batch_ids)
          AND a.action IN ('ALLOCATED','BATCH_RELEASE_REQUESTED','BATCH_RELEASE_APPROVE','BATCH_RELEASE_REJECT'))
        OR (a."entityType"='PrintJob'
          AND a.action IN ('PRINT_JOB_CREATED','PRINT_JOB_PAUSE','PRINT_JOB_RESUME','PRINT_JOB_STOP',
            'PRINT_JOB_ABANDON','PRINT_JOB_RETIRE_UNCERTAIN','PRINT_QR_RETIREMENT_REQUEST',
            'PRINT_QR_RETIREMENT_APPROVE','PRINT_QR_RETIREMENT_REJECT')
          AND EXISTS (SELECT 1 FROM public."PrintJob" j
            WHERE j.id=a."entityId" AND j."batchId"=ANY(batch_ids) AND j."manufacturerId"=actor."userId"))
        OR (a."entityType"='PrintReissueRequest'
          AND a.action IN ('PRINT_REISSUE_CREATE','PRINT_REISSUE_REQUEST','PRINT_REISSUE_FORWARD',
            'PRINT_REISSUE_APPROVE','PRINT_REISSUE_REJECT','PRINT_REISSUE_CANCEL','PRINT_REISSUE_EXECUTE')
          AND EXISTS (SELECT 1 FROM public."PrintReissueRequest" r JOIN public."PrintJob" j ON j.id=r."originalPrintJobId"
            WHERE r.id=a."entityId" AND j."batchId"=ANY(batch_ids) AND j."manufacturerId"=actor."userId"))
      )
      AND (before_at IS NULL OR (a."createdAt",'a:'||a.id)<(before_at,before_id))
    ORDER BY a."createdAt" DESC,a.id DESC LIMIT (page_size+1)
  ), print_rows AS (
    SELECT 'p:'||e.id AS id,e."createdAt",e."eventType" AS action,
      CASE WHEN e."eventType" IN ('SAMPLE_SCAN_PASSED','sample_scan_verified')
        AND e."actorId"=actor."userId" THEN 'You' ELSE 'System' END AS "actorLabel",
      jsonb_build_object('jobNumber',j."jobNumber") AS details
    FROM public."PrintAuditEvent" e
    JOIN public."PrintJob" j ON j.id=e."printJobId" AND j."batchId"=e."batchId"
    WHERE e."batchId"=ANY(batch_ids) AND j."manufacturerId"=actor."userId"
      AND e."eventType" IN ('CONNECTOR_ACK','CONNECTOR_CONFIRM','CONNECTOR_FAIL','CONNECTOR_ABORT',
        'GATEWAY_ACK','GATEWAY_CONFIRM','GATEWAY_FAIL','WORKER_NETWORK_CONFIRM','WORKER_NETWORK_FAIL',
        'WORKER_RECOVER_UNSUBMITTED','WORKER_DISPATCH_OUTCOME_UNCERTAIN','CONNECTOR_EXECUTION_QUIESCENT',
        'SAMPLE_SCAN_PASSED','sample_scan_verified')
      AND (before_at IS NULL OR (e."createdAt",'p:'||e.id)<(before_at,before_id))
    ORDER BY e."createdAt" DESC,e.id DESC LIMIT (page_size+1)
  ), trace_rows AS (
    SELECT 't:'||t.id AS id,t."createdAt",'ALLOCATED'::text AS action,
      'Licensee'::text AS "actorLabel",
      CASE WHEN jsonb_typeof(t.details->'quantity')='number'
        THEN jsonb_build_object('quantity',t.details->'quantity') ELSE '{}'::jsonb END AS details
    FROM public."TraceEvent" t
    WHERE t."batchId"=ANY(batch_ids) AND t."licenseeId"=p_licensee_id
      AND t."qrCodeId" IS NULL AND t."eventType"='ASSIGNED'
      AND (before_at IS NULL OR (t."createdAt",'t:'||t.id)<(before_at,before_id))
      AND NOT EXISTS (
        SELECT 1 FROM public."AuditLog" a
        WHERE a."licenseeId"=p_licensee_id AND a."entityType"='Batch'
          AND a."entityId"=t."batchId" AND a.action='ALLOCATED'
      )
    ORDER BY t."createdAt" DESC,t.id DESC LIMIT (page_size+1)
  ), page AS (
    SELECT * FROM (
      SELECT * FROM audit_rows UNION ALL SELECT * FROM print_rows UNION ALL SELECT * FROM trace_rows
    ) events ORDER BY "createdAt" DESC,id DESC LIMIT (page_size+1)
  )
  SELECT jsonb_build_object('events',coalesce(jsonb_agg(
      jsonb_build_object('id',id,'createdAt',"createdAt" AT TIME ZONE 'UTC','action',action,
        'actorLabel',"actorLabel",'details',details) ORDER BY "createdAt" DESC,id DESC),'[]'::jsonb),
    'incomplete',EXISTS (
      SELECT 1 FROM unnest(batch_ids) child(id)
      WHERE (child.id<>root_id OR cardinality(batch_ids)=1) AND NOT EXISTS (
        SELECT 1 FROM public."AuditLog" a WHERE a."licenseeId"=p_licensee_id
          AND a."entityType"='Batch' AND a."entityId"=child.id AND a.action='ALLOCATED'
      ) AND NOT EXISTS (
        SELECT 1 FROM public."TraceEvent" t WHERE t."licenseeId"=p_licensee_id AND t."batchId"=child.id
          AND t."qrCodeId" IS NULL AND t."eventType"='ASSIGNED'
      )
    )) INTO result FROM page;
  RETURN result;
END
$fn$;
