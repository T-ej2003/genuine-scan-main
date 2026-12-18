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
