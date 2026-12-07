SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE OR REPLACE FUNCTION app_rls.batch_operational_rows(audit_id text, requested_licensee_id text, route_surface text, focus_batch_id text, expected_scope_fingerprint text, page_limit integer, page_offset integer)
 RETURNS TABLE(row_data jsonb)
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'app_rls'
 SET jit TO 'off'
AS $function$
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
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=b."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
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
CREATE OR REPLACE FUNCTION app_rls.batch_reservable_qr_summaries(audit_id text, requested_licensee_id text, route_surface text, focus_batch_id text, expected_scope_fingerprint text, batch_ids text[])
 RETURNS TABLE(batch_id text, item_count bigint, start_code text, end_code text, accounting jsonb)
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'app_rls'
 SET jit TO 'off'
AS $function$
DECLARE fingerprint text;
BEGIN
  fingerprint := app_rls.authorize_batch_operational_read(audit_id,requested_licensee_id,route_surface,focus_batch_id);
  IF expected_scope_fingerprint IS DISTINCT FROM fingerprint OR batch_ids IS NULL OR cardinality(batch_ids) NOT BETWEEN 1 AND 500
     OR cardinality(batch_ids)<>(SELECT count(DISTINCT id) FROM unnest(batch_ids) id)
     OR EXISTS (SELECT 1 FROM unnest(batch_ids) id WHERE id IS NULL OR NOT app_rls.batch_operational_batch_allowed(id,focus_batch_id)) THEN RAISE EXCEPTION 'batch operational access denied'; END IF;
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
ALTER POLICY "full_rls_internal_authowner_qrcode_select" ON public."QRCode" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND ( SELECT app_rls.operational_read_session_valid() AS operational_read_session_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND ( SELECT app_rls.attributed_request() AS attributed_request) AND (( SELECT app_rls.current_purpose() AS current_purpose) = 'dashboard-snapshot-read'::text) AND (((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (( SELECT app_rls.current_assurance() AS current_assurance) = ANY (ARRAY['mfa-verified'::text, 'step-up-verified'::text, 'dual-approved-break-glass'::text]))) OR (((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text])) OR (( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['MANUFACTURER'::text, 'MANUFACTURER_ADMIN'::text, 'MANUFACTURER_USER'::text]))) AND (( SELECT app_rls.current_assurance() AS current_assurance) = ANY (ARRAY['password-verified'::text, 'mfa-verified'::text, 'step-up-verified'::text, 'dual-approved-break-glass'::text])))) AND (((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['MANUFACTURER'::text, 'MANUFACTURER_ADMIN'::text, 'MANUFACTURER_USER'::text])) AND ("licenseeId" = ANY (string_to_array(current_setting('app.operational_scope_licensee_ids'::text, true), ','::text)))) OR ((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text])) AND ("licenseeId" = ( SELECT app_rls.current_licensee_id() AS current_licensee_id))) OR ((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((( SELECT app_rls.current_licensee_id() AS current_licensee_id) IS NULL) OR ("licenseeId" = ( SELECT app_rls.current_licensee_id() AS current_licensee_id)))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND ( SELECT app_rls.operational_read_session_valid() AS operational_read_session_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND ( SELECT app_rls.attributed_request() AS attributed_request) AND (( SELECT app_rls.current_purpose() AS current_purpose) = 'batch-operational-read'::text) AND ( SELECT (app_rls.current_request_id() ~ '^[A-Za-z0-9._:-]{1,128}$'::text)) AND ((((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text])) OR (( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['MANUFACTURER'::text, 'MANUFACTURER_ADMIN'::text, 'MANUFACTURER_USER'::text]))) AND (( SELECT app_rls.current_assurance() AS current_assurance) = ANY (ARRAY['password-verified'::text, 'mfa-verified'::text, 'step-up-verified'::text, 'dual-approved-break-glass'::text]))) OR ((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (( SELECT app_rls.current_assurance() AS current_assurance) = ANY (ARRAY['mfa-verified'::text, 'step-up-verified'::text, 'dual-approved-break-glass'::text])))) AND ((((( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text])) OR (( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text]))) AND ("licenseeId" = ( SELECT app_rls.current_licensee_id() AS current_licensee_id))) OR (( SELECT app_rls."current_role"() AS "current_role") = ANY (ARRAY['MANUFACTURER'::text, 'MANUFACTURER_ADMIN'::text, 'MANUFACTURER_USER'::text]))))));
RESET ROLE;
