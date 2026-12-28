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
