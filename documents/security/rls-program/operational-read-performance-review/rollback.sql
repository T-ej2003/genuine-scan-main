CREATE OR REPLACE FUNCTION app_rls.batch_operational_batch_allowed(candidate_batch_id text, focus_batch_id text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'app_rls'
AS $function$
DECLARE focus_id text := NULLIF(btrim(focus_batch_id),''); focus_licensee_id text; source_batch_id text;
BEGIN
  IF candidate_batch_id IS NULL OR candidate_batch_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN RETURN FALSE; END IF;
  IF focus_id IS NULL THEN
    RETURN EXISTS (SELECT 1 FROM public."Batch" b WHERE b."id"=candidate_batch_id AND (
      ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND b."licenseeId"=app_rls.current_licensee_id())
      OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=b."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))
    ));
  END IF;
  SELECT f."licenseeId",coalesce(f."rootBatchId",f."parentBatchId",f."id") INTO focus_licensee_id,source_batch_id
  FROM public."Batch" f WHERE f."id"=focus_id AND (
    ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND f."licenseeId"=app_rls.current_licensee_id())
    OR (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND f."manufacturerId"=app_rls.current_user_id() AND EXISTS (
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=f."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))
  );
  IF NOT FOUND THEN RETURN FALSE; END IF;
  RETURN EXISTS (SELECT 1 FROM public."Batch" b WHERE b."id"=candidate_batch_id AND b."licenseeId"=focus_licensee_id
    AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id));
END
$function$
;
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
$function$
;
CREATE OR REPLACE FUNCTION app_rls.batch_operational_total(audit_id text, requested_licensee_id text, route_surface text, focus_batch_id text, expected_scope_fingerprint text)
 RETURNS TABLE(total bigint)
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'app_rls'
AS $function$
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
  SELECT 1 FROM public."ManufacturerLicenseeLink" scope_ml
  JOIN public."Licensee" scope_l ON scope_l."id"=scope_ml."licenseeId"
  JOIN public."Organization" scope_o ON scope_o."id"=scope_l."orgId"
  WHERE scope_ml."manufacturerId"=app_rls.current_user_id()
    AND scope_ml."licenseeId"=b."licenseeId"
    AND scope_l."isActive"=TRUE AND scope_l."suspendedAt" IS NULL AND scope_o."isActive"=TRUE
    AND (app_rls.current_licensee_id() IS NULL OR scope_ml."licenseeId"=app_rls.current_licensee_id())
))))
     OR (focus_batch_id IS NOT NULL AND b."licenseeId"=focus_licensee_id
       AND (b."id"=source_batch_id OR b."parentBatchId"=source_batch_id OR b."rootBatchId"=source_batch_id));
END
$function$
;
CREATE OR REPLACE FUNCTION app_rls.batch_reservable_qr_summaries(audit_id text, requested_licensee_id text, route_surface text, focus_batch_id text, expected_scope_fingerprint text, batch_ids text[])
 RETURNS TABLE(batch_id text, item_count bigint, start_code text, end_code text, accounting jsonb)
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'app_rls'
 SET jit TO 'off'
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION app_rls.batch_scope_fingerprint(requested_licensee_id text, route_surface text, focus_batch_id text)
 RETURNS text
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'app_rls'
AS $function$
DECLARE
  selector text := NULLIF(btrim(requested_licensee_id),'');
  focus_id text := NULLIF(btrim(focus_batch_id),'');
  actor_licensee_id text;
  actor_organization_id text;
  membership_count bigint;
  primary_count bigint;
  membership_fingerprint text;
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
    SELECT count(*),count(*) FILTER (WHERE ml."isPrimary"),string_agg(ml."licenseeId"||':'||ml."isPrimary"::text||':'||extract(epoch FROM ml."updatedAt")::text,',' ORDER BY ml."licenseeId")
      INTO membership_count,primary_count,membership_fingerprint
    FROM public."ManufacturerLicenseeLink" ml
    JOIN public."Licensee" l ON l."id"=ml."licenseeId"
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE ml."manufacturerId"=app_rls.current_user_id()
      AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
    IF membership_count NOT BETWEEN 1 AND 100 OR primary_count>1
       OR (actor_licensee_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM public."ManufacturerLicenseeLink" ml
         JOIN public."Licensee" l ON l."id"=ml."licenseeId"
         JOIN public."Organization" o ON o."id"=l."orgId"
         WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=actor_licensee_id
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
       ))
       OR (actor_organization_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM public."ManufacturerLicenseeLink" ml
         JOIN public."Licensee" l ON l."id"=ml."licenseeId"
         JOIN public."Organization" o ON o."id"=l."orgId"
         WHERE ml."manufacturerId"=app_rls.current_user_id() AND l."orgId"=actor_organization_id
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
       ))
       OR (selector IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM public."ManufacturerLicenseeLink" ml
         JOIN public."Licensee" l ON l."id"=ml."licenseeId"
         JOIN public."Organization" o ON o."id"=l."orgId"
         WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=selector
           AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
       ))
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
$function$
;
CREATE OR REPLACE FUNCTION app_rls.dashboard_scope_fingerprint(requested_licensee_id text)
 RETURNS text
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'app_rls'
AS $function$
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
           bool_or(ml."licenseeId"=actor_licensee_id),bool_or(l."orgId"=actor_organization_id),bool_or(ml."licenseeId"=selector)
      INTO membership_count,primary_count,membership_fingerprint,actor_licensee_linked,actor_organization_linked,selector_linked
    FROM public."ManufacturerLicenseeLink" ml
    JOIN public."Licensee" l ON l."id"=ml."licenseeId"
    JOIN public."Organization" o ON o."id"=l."orgId"
    WHERE ml."manufacturerId"=app_rls.current_user_id()
      AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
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
$function$
;
CREATE OR REPLACE FUNCTION app_rls.dashboard_snapshot_data(audit_id text, requested_licensee_id text, route_surface text, expected_scope_fingerprint text)
 RETURNS TABLE(total_qr_codes bigint, active_licensees bigint, manufacturers bigint, total_batches bigint, dormant bigint, active bigint, activated bigint, allocated bigint, printed bigint, redeemed bigint, blocked bigint, scanned bigint, rollup_authoritative boolean)
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'app_rls'
 SET jit TO 'off'
AS $function$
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

  SELECT count(*) INTO manufacturers
  FROM public."User" u
  WHERE u."role" IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."isActive"=TRUE
    AND (
      (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND u."id"=app_rls.current_user_id())
      OR (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND app_rls.current_licensee_id() IS NULL)
      OR ((app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') OR app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) AND app_rls.current_licensee_id() IS NOT NULL AND (
        u."licenseeId"=app_rls.current_licensee_id()
        OR EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=u."id" AND ml."licenseeId"=app_rls.current_licensee_id())
      ))
    );

  SELECT count(*) INTO total_batches
  FROM public."Batch" b
  WHERE (
    (app_rls.current_role() IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') AND b."manufacturerId"=app_rls.current_user_id() AND EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      JOIN public."Licensee" l ON l."id"=ml."licenseeId"
      JOIN public."Organization" o ON o."id"=l."orgId"
      WHERE ml."manufacturerId"=app_rls.current_user_id() AND ml."licenseeId"=b."licenseeId"
        AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE
        AND (app_rls.current_licensee_id() IS NULL OR ml."licenseeId"=app_rls.current_licensee_id())
    ))
    OR (app_rls.current_role() IN ('LICENSEE_ADMIN','ORG_ADMIN') AND b."licenseeId"=app_rls.current_licensee_id())
    OR (app_rls.current_role() IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND (app_rls.current_licensee_id() IS NULL OR b."licenseeId"=app_rls.current_licensee_id()))
  );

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
$function$
;
DROP FUNCTION app_rls.operational_manufacturer_memberships();
