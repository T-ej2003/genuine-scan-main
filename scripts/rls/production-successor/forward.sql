SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT CREATE ON SCHEMA "app_rls" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.capture_csp_report(p_reports jsonb, p_request_id text)
 RETURNS TABLE(accepted boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  outbox_id text:=gen_random_uuid()::text;
  payload jsonb;
  digest text;
  now_at timestamp without time zone:=clock_timestamp() AT TIME ZONE 'UTC';
BEGIN
  IF p_reports IS NULL OR jsonb_typeof(p_reports)<>'array' OR octet_length(p_reports::text)>65536 THEN
    RAISE EXCEPTION 'PUBLIC_CSP_REPORT_INVALID' USING ERRCODE='22023';
  END IF;
  IF jsonb_array_length(p_reports) NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'PUBLIC_CSP_REPORT_INVALID' USING ERRCODE='22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_reports) AS report(frame)
    WHERE CASE WHEN jsonb_typeof(frame)<>'object' THEN true ELSE
      (frame - ARRAY['directive','disposition','documentOrigin','blockedOrigin','blockedKind']) <> '{}'::jsonb OR
      coalesce(frame->>'directive','') !~ '^[a-z][a-z0-9-]{0,63}$' OR
      coalesce(frame->>'disposition','') NOT IN ('enforce','report') OR
      coalesce(frame->>'blockedKind','inline') NOT IN ('inline','eval') OR
      coalesce(frame->>'documentOrigin','https://invalid') !~ '^https?://([a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(:[0-9]{1,5})?$' OR
      coalesce(frame->>'blockedOrigin','https://invalid') !~ '^https?://([a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(:[0-9]{1,5})?$'
    END)
  THEN RAISE EXCEPTION 'PUBLIC_CSP_REPORT_INVALID' USING ERRCODE='22023'; END IF;
  PERFORM app_public.public_verify_bind('public-verification-csp-report',p_request_id);
  PERFORM set_config('app.public_verification_outbox_id',outbox_id,true);
  payload:=jsonb_build_object('report',p_reports,'capturedAt',now_at,'ingress','public-csp-report');
  digest:=encode(sha256(convert_to(payload::text,'UTF8')),'hex');
  INSERT INTO public."SecurityEventOutbox"(id,"eventType",payload,"jobType","requestId","payloadDigest","idempotencyKey","expiresAt","updatedAt")
  VALUES(outbox_id,'CSP_VIOLATION',payload,'CSP_VIOLATION',p_request_id,digest,
    encode(sha256(convert_to('CSP_VIOLATION:'||p_request_id||':'||p_reports::text,'UTF8')),'hex'),now_at+interval '1 day',now_at)
  ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT true;
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_public"."capture_csp_report"(p_reports jsonb, p_request_id text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_public"."capture_csp_report"(p_reports jsonb, p_request_id text) TO "mscqr_prd_rls_phase2_preauth";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_acknowledge_policy_alert(p_alert_id text, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE alert record;
DECLARE did_update boolean;
DECLARE tenant text;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN') THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND NOT EXISTS (
    SELECT 1 FROM app_rls.require_recent_mfa_session(
      current_setting('app.auth_session_id',true),clock_timestamp() AT TIME ZONE 'UTC',p_mfa_age_minutes)
  ) THEN RAISE EXCEPTION 'RECENT_MFA_DENIED' USING ERRCODE='42501'; END IF;
  IF p_alert_id IS NULL OR p_alert_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR (p_ip_hash IS NOT NULL AND length(p_ip_hash)>160) THEN
    RAISE EXCEPTION 'B03_POLICY_ALERT_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  IF actor.role='LICENSEE_ADMIN' AND actor.licensee_id IS NULL THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(actor.licensee_id,NULL);
  PERFORM set_config('app.b03_operation','policy-alert-ack',true),
          set_config('app.b03_policy_alert_id',p_alert_id,true);
  SELECT a."licenseeId" INTO tenant FROM public."PolicyAlert" a WHERE a.id=p_alert_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM app_rls.b03_assert_requested_scope(tenant,NULL);
  UPDATE public."PolicyAlert" a SET "acknowledgedAt"=clock_timestamp(),"acknowledgedByUserId"=actor.user_id
    WHERE a.id=p_alert_id AND a."licenseeId"=tenant AND a."acknowledgedAt" IS NULL;
  did_update:=FOUND;
  SELECT a.id,a."licenseeId",a."alertType",a.severity,a.message,a.score,a."policyRuleId",a."incidentId",
    a."batchId",a."qrCodeId",a."manufacturerId",a."acknowledgedAt",a."acknowledgedByUserId",a.details,a."createdAt"
    INTO STRICT alert FROM public."PolicyAlert" a WHERE a.id=p_alert_id AND a."licenseeId"=tenant;
  IF did_update THEN
    INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details,"ipHash")
    VALUES(gen_random_uuid()::text,actor.user_id,actor.organization_id,tenant,'ACKNOWLEDGE_POLICY_ALERT','PolicyAlert',p_alert_id,
      jsonb_build_object('alertType',alert."alertType",'severity',alert.severity,'requestId',p_request_id),p_ip_hash);
    INSERT INTO public."Notification"(id,"userId","orgId","licenseeId","incidentId",audience,channel,type,title,body,data,"updatedAt")
    SELECT gen_random_uuid()::text,u.id,u."orgId",u."licenseeId",alert."incidentId",
      CASE WHEN u.role='LICENSEE_ADMIN' THEN 'LICENSEE_ADMIN'::public."NotificationAudience" ELSE 'SUPER_ADMIN' END,
      'WEB','policy_alert_acknowledged','Policy alert acknowledged',
      'Alert '||left(p_alert_id,8)||' was acknowledged.',
      jsonb_build_object('alertId',p_alert_id,'alertType',alert."alertType",'severity',alert.severity,'licenseeId',tenant,'targetRoute','/ir'),
      clock_timestamp()
    FROM public."User" u WHERE u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL
      AND (u.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR (u.role='LICENSEE_ADMIN' AND u."licenseeId"=tenant));
  END IF;
  RETURN jsonb_build_object('alert',to_jsonb(alert)||jsonb_build_object(
    'createdAt',to_char(alert."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'acknowledgedAt',to_char(alert."acknowledgedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
  ),'changed',did_update);
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."b03_acknowledge_policy_alert"(p_alert_id text, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."b03_acknowledge_policy_alert"(p_alert_id text, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_list_policy_alerts(p_licensee_id text, p_alert_type text, p_severity text, p_acknowledged boolean, p_limit integer, p_offset integer, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE page jsonb;
DECLARE total bigint;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN') THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_limit NOT BETWEEN 1 AND 500 OR p_offset NOT BETWEEN 0 AND 100000 THEN
    RAISE EXCEPTION 'B03_POLICY_ALERT_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,NULL);
  PERFORM set_config('app.b03_operation','policy-alert-list',true);
  WITH matched AS NOT MATERIALIZED (
    SELECT a.id,a."licenseeId",a."alertType",a.severity,a.message,a.score,a."policyRuleId",
      a."incidentId",a."batchId",a."qrCodeId",a."manufacturerId",a."acknowledgedAt",
      a."acknowledgedByUserId",a.details,a."createdAt"
    FROM public."PolicyAlert" a WHERE (p_licensee_id IS NULL OR a."licenseeId"=p_licensee_id)
      AND (p_alert_type IS NULL OR a."alertType"=p_alert_type::public."PolicyAlertType")
      AND (p_severity IS NULL OR a.severity=p_severity::public."AlertSeverity")
      AND (p_acknowledged IS NULL OR (a."acknowledgedAt" IS NOT NULL)=p_acknowledged)
  )
  SELECT (SELECT count(*) FROM matched),
    coalesce(jsonb_agg(to_jsonb(row) ORDER BY row."createdAt" DESC,row.id DESC),'[]'::jsonb)
  INTO total,page
  FROM (SELECT * FROM matched ORDER BY "createdAt" DESC,id DESC LIMIT p_limit OFFSET p_offset) row;

  PERFORM set_config('app.b03_policy_alert_user_ids',coalesce((
    SELECT string_agg(DISTINCT ref,',') FROM jsonb_array_elements(page) e
    CROSS JOIN LATERAL unnest(ARRAY[e->>'manufacturerId',e->>'acknowledgedByUserId']) AS ids(ref)
  ),''),true);
  RETURN jsonb_build_object('total',total,'limit',p_limit,'offset',p_offset,'alerts',
    coalesce((SELECT jsonb_agg(e||jsonb_build_object(
      'createdAt',to_char((e->>'createdAt')::timestamp,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'acknowledgedAt',to_char((e->>'acknowledgedAt')::timestamp,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'batch',(SELECT jsonb_build_object('id',b.id,'name',b.name) FROM public."Batch" b
        WHERE b.id=e->>'batchId' AND b."licenseeId"=e->>'licenseeId'),
      'qrCode',(SELECT jsonb_build_object('id',q.id,'code',q.code) FROM public."QRCode" q
        WHERE q.id=e->>'qrCodeId' AND q."licenseeId"=e->>'licenseeId'),
      'manufacturer',(SELECT jsonb_build_object('id',u.id,'name',u.name,'email',u.email) FROM public."User" u
        WHERE u.id=e->>'manufacturerId'),
      'acknowledgedByUser',(SELECT jsonb_build_object('id',u.id,'name',u.name,'email',u.email) FROM public."User" u
        WHERE u.id=e->>'acknowledgedByUserId')
    ) ORDER BY ordinality) FROM jsonb_array_elements(page) WITH ORDINALITY AS rows(e,ordinality)),'[]'::jsonb));
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."b03_list_policy_alerts"(p_licensee_id text, p_alert_type text, p_severity text, p_acknowledged boolean, p_limit integer, p_offset integer, p_request_id text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."b03_list_policy_alerts"(p_licensee_id text, p_alert_type text, p_severity text, p_acknowledged boolean, p_limit integer, p_offset integer, p_request_id text) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_list_scan_logs(p_licensee_id text, p_batch_id text, p_code text, p_status text, p_first_scan boolean, p_from timestamp without time zone, p_to timestamp without time zone, p_limit integer, p_offset integer, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE result jsonb;
DECLARE manufacturer_id text;
DECLARE reporting_view regclass := to_regclass('public."QrScanLogReportingView"');
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN') THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 OR p_offset IS NULL OR p_offset<0 THEN
    RAISE EXCEPTION 'B03_REPORT_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  IF actor.role='LICENSEE_ADMIN' THEN
    p_licensee_id:=coalesce(p_licensee_id,actor.licensee_id);
    IF p_licensee_id IS NULL THEN
      RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
    END IF;
  ELSIF actor.role='MANUFACTURER_ADMIN' THEN
    manufacturer_id:=actor.user_id;
  END IF;
  IF actor.role<>'MANUFACTURER_ADMIN' OR p_licensee_id IS NOT NULL THEN
    PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,NULL);
  ELSE
    PERFORM set_config('app.b03_licensee_id','',true);
  END IF;
  PERFORM set_config('app.b03_operation','scan-log-read',true);
  EXECUTE format($query$
    WITH matched AS NOT MATERIALIZED (
      SELECT s.id,s.code,s."qrCodeId",s."licenseeId",s."batchId",s.status,s."scannedAt",
        s."isFirstScan",s."scanCount",s."customerUserId",s."ownershipId",s."ownershipMatchMethod",
        s."isTrustedOwnerContext",s."ipAddress",s."userAgent",s.device,s.latitude,s.longitude,
        s.accuracy,s."locationName",s."locationCountry",s."locationRegion",s."locationCity",
        %s AS archived
      FROM %s s
      WHERE ($1 IS NULL OR s."licenseeId"=$1)
        AND ($2 IS NULL OR s."batchId"=$2)
        AND ($3 IS NULL OR s.code ILIKE '%%'||$3||'%%')
        AND ($4 IS NULL OR s.status=$4::public."QRStatus")
        AND ($5 IS NULL OR s."isFirstScan"=$5)
        AND ($6 IS NULL OR s."scannedAt">=$6)
        AND ($7 IS NULL OR s."scannedAt"<=$7)
        AND ($10 IS NULL OR EXISTS (
          SELECT 1 FROM public."Batch" b WHERE b.id=s."batchId" AND b."licenseeId"=s."licenseeId"
            AND b."manufacturerId"=$10
        ))
    )
    SELECT jsonb_build_object('total',(SELECT count(*) FROM matched),'logs',
      coalesce(jsonb_agg(to_jsonb(row)||jsonb_build_object(
        'scannedAt',to_char(row."scannedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'licensee',CASE WHEN l.id IS NOT NULL THEN jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix) END,
        'qrCode',CASE WHEN q.id IS NOT NULL THEN jsonb_build_object('id',q.id,'code',q.code,'status',q.status) END
      ) ORDER BY row."scannedAt" DESC,row.id DESC),'[]'::jsonb))
    FROM (SELECT * FROM matched ORDER BY "scannedAt" DESC,id DESC LIMIT $8 OFFSET $9) row
    LEFT JOIN public."Licensee" l ON l.id=row."licenseeId"
    LEFT JOIN public."QRCode" q ON q.id=row."qrCodeId" AND q."licenseeId"=row."licenseeId"
  $query$,CASE WHEN reporting_view IS NULL THEN 'false' ELSE 'coalesce(s.archived,false)' END,
          coalesce(reporting_view,'public."QrScanLog"'::regclass))
  INTO result USING p_licensee_id,p_batch_id,p_code,p_status,p_first_scan,p_from,p_to,p_limit,p_offset,manufacturer_id;
  RETURN result;
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."b03_list_scan_logs"(p_licensee_id text, p_batch_id text, p_code text, p_status text, p_first_scan boolean, p_from timestamp without time zone, p_to timestamp without time zone, p_limit integer, p_offset integer, p_request_id text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."b03_list_scan_logs"(p_licensee_id text, p_batch_id text, p_code text, p_status text, p_first_scan boolean, p_from timestamp without time zone, p_to timestamp without time zone, p_limit integer, p_offset integer, p_request_id text) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_patch_security_policy(p_licensee_id text, p_patch jsonb, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE policy record;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN') OR p_licensee_id IS NULL THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND NOT EXISTS (
    SELECT 1 FROM app_rls.require_recent_mfa_session(
      current_setting('app.auth_session_id',true),clock_timestamp() AT TIME ZONE 'UTC',p_mfa_age_minutes)
  ) THEN RAISE EXCEPTION 'RECENT_MFA_DENIED' USING ERRCODE='42501'; END IF;
  IF jsonb_typeof(p_patch) IS DISTINCT FROM 'object' OR p_patch='{}'::jsonb OR EXISTS (
    SELECT 1 FROM jsonb_each(p_patch) AS field(k,v)
    WHERE CASE k
      WHEN 'autoBlockEnabled' THEN jsonb_typeof(v)<>'boolean'
      WHEN 'autoBlockBatchOnVelocity' THEN jsonb_typeof(v)<>'boolean'
      WHEN 'multiScanThreshold' THEN jsonb_typeof(v)<>'number' OR v::numeric NOT BETWEEN 2 AND 100 OR v::numeric<>trunc(v::numeric)
      WHEN 'geoDriftThresholdKm' THEN jsonb_typeof(v)<>'number' OR v::numeric NOT BETWEEN 1 AND 20000
      WHEN 'velocitySpikeThresholdPerMin' THEN jsonb_typeof(v)<>'number' OR v::numeric NOT BETWEEN 1 AND 10000 OR v::numeric<>trunc(v::numeric)
      WHEN 'stuckBatchHours' THEN jsonb_typeof(v)<>'number' OR v::numeric NOT BETWEEN 1 AND 8760 OR v::numeric<>trunc(v::numeric)
      ELSE true END
  ) THEN RAISE EXCEPTION 'B03_POLICY_INPUT_DENIED' USING ERRCODE='22023'; END IF;
  PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,NULL);
  PERFORM set_config('app.b03_operation','security-policy-update',true);
  INSERT INTO public."SecurityPolicy" AS p(id,"licenseeId","autoBlockEnabled","autoBlockBatchOnVelocity",
    "multiScanThreshold","geoDriftThresholdKm","velocitySpikeThresholdPerMin","stuckBatchHours","updatedAt")
  VALUES (gen_random_uuid()::text,p_licensee_id,coalesce((p_patch->>'autoBlockEnabled')::boolean,true),
    coalesce((p_patch->>'autoBlockBatchOnVelocity')::boolean,false),coalesce((p_patch->>'multiScanThreshold')::integer,2),
    coalesce((p_patch->>'geoDriftThresholdKm')::double precision,300),coalesce((p_patch->>'velocitySpikeThresholdPerMin')::integer,80),
    coalesce((p_patch->>'stuckBatchHours')::integer,24),transaction_timestamp())
  ON CONFLICT ("licenseeId") DO UPDATE SET
    "autoBlockEnabled"=CASE WHEN p_patch?'autoBlockEnabled' THEN excluded."autoBlockEnabled" ELSE p."autoBlockEnabled" END,
    "autoBlockBatchOnVelocity"=CASE WHEN p_patch?'autoBlockBatchOnVelocity' THEN excluded."autoBlockBatchOnVelocity" ELSE p."autoBlockBatchOnVelocity" END,
    "multiScanThreshold"=CASE WHEN p_patch?'multiScanThreshold' THEN excluded."multiScanThreshold" ELSE p."multiScanThreshold" END,
    "geoDriftThresholdKm"=CASE WHEN p_patch?'geoDriftThresholdKm' THEN excluded."geoDriftThresholdKm" ELSE p."geoDriftThresholdKm" END,
    "velocitySpikeThresholdPerMin"=CASE WHEN p_patch?'velocitySpikeThresholdPerMin' THEN excluded."velocitySpikeThresholdPerMin" ELSE p."velocitySpikeThresholdPerMin" END,
    "stuckBatchHours"=CASE WHEN p_patch?'stuckBatchHours' THEN excluded."stuckBatchHours" ELSE p."stuckBatchHours" END,
    "updatedAt"=transaction_timestamp()
  RETURNING id,"licenseeId","autoBlockEnabled","autoBlockBatchOnVelocity","multiScanThreshold",
    "geoDriftThresholdKm","velocitySpikeThresholdPerMin","stuckBatchHours","createdAt","updatedAt" INTO policy;
  PERFORM set_config('app.b03_policy_id',policy.id,true);
  INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details,"ipHash")
  VALUES (gen_random_uuid()::text,actor.user_id,actor.organization_id,p_licensee_id,'UPDATE_SECURITY_POLICY',
    'SecurityPolicy',policy.id,jsonb_build_object('updated',p_patch,'requestId',p_request_id),p_ip_hash);
  RETURN to_jsonb(policy);
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."b03_patch_security_policy"(p_licensee_id text, p_patch jsonb, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."b03_patch_security_policy"(p_licensee_id text, p_patch jsonb, p_ip_hash text, p_request_id text, p_mfa_age_minutes integer) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_read_batch_sla(p_licensee_id text, p_limit integer, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE result jsonb;
DECLARE scan_source regclass := coalesce(to_regclass('public."QrScanLogReportingView"'),'public."QrScanLog"'::regclass);
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN') THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 2000 THEN
    RAISE EXCEPTION 'B03_REPORT_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  p_licensee_id:=coalesce(p_licensee_id,CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor.licensee_id END);
  IF actor.role='LICENSEE_ADMIN' AND p_licensee_id IS NULL THEN
    RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,NULL);
  PERFORM set_config('app.b03_operation','batch-sla-read',true);
  EXECUTE format($query$
    WITH batches AS MATERIALIZED (
      SELECT b.id,b.name,b."licenseeId",b."manufacturerId",b."createdAt",b."printedAt"
      FROM public."Batch" b WHERE $1 IS NULL OR b."licenseeId"=$1
      ORDER BY b."createdAt" DESC,b.id DESC LIMIT $2
    ), rollups AS (
      SELECT r."batchId",min(r."firstScannedAt") AS first_scan,sum(r."totalScanEvents") AS total
      FROM public."ScanMetricsHourlyRollup" r JOIN batches b ON r."batchId"=b.id AND r."licenseeId"=b."licenseeId"
      GROUP BY r."batchId"
    ), rows AS (
      SELECT b.*,u.name AS "manufacturerName",
        to_char(coalesce(r.first_scan,s.first_scan),'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "firstScanAt",
        coalesce(r.total,s.total,0) AS "totalScans"
      FROM batches b LEFT JOIN rollups r ON r."batchId"=b.id
      LEFT JOIN public."User" u ON u.id=b."manufacturerId"
      LEFT JOIN LATERAL (
        SELECT min(s."scannedAt") AS first_scan,count(*) AS total FROM %s s
        WHERE r."batchId" IS NULL AND s."batchId"=b.id AND s."licenseeId"=b."licenseeId"
      ) s ON r."batchId" IS NULL
    )
    SELECT jsonb_build_object('stuckBatchHours',coalesce((
      SELECT p."stuckBatchHours" FROM public."SecurityPolicy" p WHERE p."licenseeId"=$1
    ),24),'batches',coalesce(jsonb_agg(to_jsonb(rows)||jsonb_build_object(
      'createdAt',to_char("createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'printedAt',to_char("printedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
      ORDER BY "createdAt" DESC,id DESC),'[]'::jsonb)) FROM rows
  $query$,scan_source) INTO result USING p_licensee_id,p_limit;
  RETURN result;
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."b03_read_batch_sla"(p_licensee_id text, p_limit integer, p_request_id text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."b03_read_batch_sla"(p_licensee_id text, p_limit integer, p_request_id text) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c02_read_audit_csv(p_entity_type text, p_entity_id text, p_action text, p_limit integer)
 RETURNS TABLE("createdAt" timestamp without time zone, action text, "entityType" text, "entityId" text, "userId" text, "licenseeId" text, "userName" text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE target text:=nullif(current_setting('app.licensee_id',true),'');
DECLARE actor_role text:=current_setting('app.role',true);
DECLARE purpose text:=current_setting('app.purpose',true);
DECLARE platform boolean:=actor_role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN');
DECLARE manufacturer boolean:=actor_role IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER');
BEGIN
  IF target IS NULL OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 20000 OR
     length(coalesce(p_entity_type,''))>120 OR length(coalesce(p_entity_id,''))>160 OR
     length(coalesce(p_action,''))>160 OR
     purpose IS DISTINCT FROM (CASE WHEN platform THEN 'platform-audit-csv-export'
       WHEN manufacturer THEN 'manufacturer-audit-csv-export' ELSE 'tenant-audit-csv-export' END) OR
     NOT app_rls.c02_audit_trace_session_valid() OR NOT app_rls.c02_audit_trace_actor_valid(target)
  THEN RAISE EXCEPTION 'AUDIT_CSV_SCOPE_DENIED' USING ERRCODE='42501'; END IF;

  RETURN QUERY
  SELECT a."createdAt",a.action,a."entityType",a."entityId",a."userId",a."licenseeId",u.name
  FROM public."AuditLog" a LEFT JOIN public."User" u ON u.id=a."userId"
  WHERE a."licenseeId"=target
    AND (platform OR a."orgId" IS NULL OR a."orgId"=nullif(current_setting('app.organization_id',true),''))
    AND (NOT manufacturer OR a."userId"=current_setting('app.user_id',true))
    AND (platform OR a.action NOT IN ('CUSTOMER_FRAUD_REPORT','CUSTOMER_FRAUD_REPORT_RESPONSE'))
    AND (p_entity_type IS NULL OR a."entityType"=p_entity_type)
    AND (p_entity_id IS NULL OR a."entityId"=p_entity_id)
    AND (p_action IS NULL OR a.action=p_action)
  ORDER BY a."createdAt" DESC,a.id DESC LIMIT p_limit;
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c02_read_audit_csv"(p_entity_type text, p_entity_id text, p_action text, p_limit integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c02_read_audit_csv"(p_entity_type text, p_entity_id text, p_action text, p_limit integer) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_apply_ir_incident_action(p_incident_id text, p_input jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE incident record;
DECLARE target_qr text;
DECLARE target_batch text;
DECLARE target_manufacturer text;
DECLARE target_users text[];
DECLARE operation text:=p_input->>'action';
DECLARE reason text:=p_input->>'reason';
DECLARE tick timestamp:=transaction_timestamp() AT TIME ZONE 'UTC';
DECLARE applied boolean;
DECLARE entity_type text;
DECLARE entity_id text;
DECLARE session_subjects text[];
DECLARE result jsonb;
BEGIN
  IF current_setting('app.purpose',true)<>'ir-incident-action' OR NOT app_rls.c03_session_valid() THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_revalidate_platform_actor_scope(
    '["SUPER_ADMIN","PLATFORM_SUPER_ADMIN"]'::jsonb,'mfa-verified','ir-incident-action');
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
  IF jsonb_typeof(p_input) IS DISTINCT FROM 'object' OR operation IS NULL OR coalesce(length(btrim(reason)),0) NOT BETWEEN 3 AND 600
     OR operation NOT IN ('FLAG_QR_UNDER_INVESTIGATION','UNFLAG_QR_UNDER_INVESTIGATION','SUSPEND_BATCH','REINSTATE_BATCH',
       'SUSPEND_ORG','REINSTATE_ORG','SUSPEND_MANUFACTURER_USERS','REINSTATE_MANUFACTURER_USERS')
     OR EXISTS (SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('action','reason','qrCodeId','batchId','licenseeId','manufacturerUserIds'))
     OR (p_input?'manufacturerUserIds' AND (jsonb_typeof(p_input->'manufacturerUserIds')<>'array'
       OR jsonb_array_length(p_input->'manufacturerUserIds')>100)) THEN
    RAISE EXCEPTION 'C03_IR_INPUT_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.c03_incident_id',p_incident_id,true);
  SELECT i.id,i."licenseeId",i."qrCodeId",i."scanEventId" INTO incident
    FROM public."Incident" i WHERE i.id=p_incident_id;
  IF NOT FOUND OR incident."licenseeId" IS NULL THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
  IF p_input?'licenseeId' AND p_input->>'licenseeId' IS DISTINCT FROM incident."licenseeId" THEN
    RETURN jsonb_build_object('status','TARGET_NOT_FOUND');
  END IF;
  PERFORM set_config('app.c03_licensee_id',incident."licenseeId",true),
          set_config('app.licensee_id',incident."licenseeId",true),
          set_config('app.c03_ir_action',operation,true),
          set_config('app.c03_ir_scan_id',coalesce(incident."scanEventId",''),true);
  target_qr:=coalesce(p_input->>'qrCodeId',incident."qrCodeId");
  PERFORM set_config('app.c03_ir_qr_id',coalesce(target_qr,''),true);
  SELECT coalesce(p_input->>'batchId',
    (SELECT q."batchId" FROM public."QRCode" q WHERE q.id=target_qr AND q."licenseeId"=incident."licenseeId"),
    (SELECT s."batchId" FROM public."QrScanLog" s WHERE s.id=incident."scanEventId" AND s."licenseeId"=incident."licenseeId")
  ) INTO target_batch;
  PERFORM set_config('app.c03_ir_qr_batch_id',coalesce(target_batch,''),true);
  SELECT b."manufacturerId" INTO target_manufacturer FROM public."Batch" b
    WHERE b.id=target_batch AND b."licenseeId"=incident."licenseeId";
  IF (p_input?'qrCodeId' AND NOT EXISTS(SELECT 1 FROM public."QRCode" q WHERE q.id=target_qr))
     OR (p_input?'batchId' AND NOT EXISTS(SELECT 1 FROM public."Batch" b WHERE b.id=target_batch)) THEN
    RETURN jsonb_build_object('status','TARGET_NOT_FOUND');
  END IF;

  CASE operation
    WHEN 'FLAG_QR_UNDER_INVESTIGATION','UNFLAG_QR_UNDER_INVESTIGATION' THEN
      IF target_qr IS NULL THEN RETURN jsonb_build_object('status','MISSING_TARGET'); END IF;
      UPDATE public."QRCode" q SET "underInvestigationAt"=CASE WHEN operation='FLAG_QR_UNDER_INVESTIGATION' THEN tick END,
        "underInvestigationReason"=CASE WHEN operation='FLAG_QR_UNDER_INVESTIGATION' THEN reason END,"updatedAt"=tick
      WHERE q.id=target_qr AND q."licenseeId"=incident."licenseeId";
      applied:=FOUND; entity_type:='QRCode'; entity_id:=target_qr;
    WHEN 'SUSPEND_BATCH','REINSTATE_BATCH' THEN
      IF target_batch IS NULL THEN RETURN jsonb_build_object('status','MISSING_TARGET'); END IF;
      UPDATE public."Batch" b SET "suspendedAt"=CASE WHEN operation='SUSPEND_BATCH' THEN tick END,
        "suspendedReason"=CASE WHEN operation='SUSPEND_BATCH' THEN reason END,"updatedAt"=tick
      WHERE b.id=target_batch AND b."licenseeId"=incident."licenseeId";
      applied:=FOUND; entity_type:='Batch'; entity_id:=target_batch;
    WHEN 'SUSPEND_ORG','REINSTATE_ORG' THEN
      UPDATE public."Licensee" l SET "suspendedAt"=CASE WHEN operation='SUSPEND_ORG' THEN tick END,
        "suspendedReason"=CASE WHEN operation='SUSPEND_ORG' THEN reason END,"updatedAt"=tick
      WHERE l.id=incident."licenseeId";
      applied:=FOUND; entity_type:='Licensee'; entity_id:=incident."licenseeId";
      IF operation='SUSPEND_ORG' AND applied THEN
        SELECT array_agg(u.id) INTO session_subjects FROM public."User" u WHERE u."licenseeId"=incident."licenseeId";
      END IF;
    ELSE
      SELECT array_agg(DISTINCT user_id) INTO target_users
        FROM jsonb_array_elements_text(coalesce(p_input->'manufacturerUserIds','[]'::jsonb)) users(user_id);
      target_users:=coalesce(target_users,CASE WHEN target_manufacturer IS NOT NULL THEN ARRAY[target_manufacturer] END);
      IF target_users IS NULL THEN RETURN jsonb_build_object('status','MISSING_TARGET'); END IF;
      PERFORM set_config('app.c03_ir_users',array_to_string(target_users,','),true);
      IF cardinality(target_users)<>(SELECT count(*) FROM public."User" u
        WHERE u.id=ANY(target_users) AND u."licenseeId"=incident."licenseeId"
          AND u."deletedAt" IS NULL AND u.role IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')) THEN
        RETURN jsonb_build_object('status','TARGET_NOT_FOUND');
      END IF;
      IF operation='SUSPEND_MANUFACTURER_USERS' THEN
        UPDATE public."User" u SET status='DISABLED',"isActive"=false,"disabledAt"=tick,"disabledReason"=reason,"updatedAt"=tick
          WHERE u.id=ANY(target_users);
        applied:=FOUND; session_subjects:=target_users;
      ELSE
        UPDATE public."User" u SET status='ACTIVE',"isActive"=true,"disabledAt"=NULL,"disabledReason"=NULL,
          "lockedUntil"=NULL,"failedLoginAttempts"=0,"updatedAt"=tick
          WHERE u.id=ANY(target_users);
        applied:=FOUND;
      END IF;
      entity_type:='User'; entity_id:=target_users[1];
  END CASE;
  IF NOT applied THEN RETURN jsonb_build_object('status','TARGET_NOT_FOUND'); END IF;
  IF session_subjects IS NOT NULL THEN
    PERFORM set_config('app.c03_ir_session_users',array_to_string(session_subjects,','),true);
    UPDATE public."RefreshToken" r SET "revokedAt"=tick,"revokedReason"='Suspended by incident '||incident.id,
      "sessionCapabilityRevokedAt"=coalesce(r."sessionCapabilityRevokedAt",tick),
      "sessionCapabilityRevokedReason"=coalesce(r."sessionCapabilityRevokedReason",'ACCOUNT_DISABLED')
    WHERE r."userId"=ANY(session_subjects) AND r."revokedAt" IS NULL;
  END IF;
  result:=jsonb_build_object('action',operation,'reason',reason,'qrCodeId',target_qr,'batchId',target_batch,
    'licenseeId',incident."licenseeId",'manufacturerId',target_manufacturer,'performedAt',to_char(tick,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  IF target_users IS NOT NULL THEN result:=result||jsonb_build_object('manufacturerUserIds',target_users); END IF;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload")
  VALUES(gen_random_uuid()::text,p_incident_id,'ADMIN',actor.user_id,'UPDATED_FIELDS',result);
  RETURN jsonb_build_object('status','APPLIED','incidentId',incident.id,'details',result,'auditEntityType',entity_type,'auditEntityId',entity_id);
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_apply_ir_incident_action"(p_incident_id text, p_input jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c03_apply_ir_incident_action"(p_incident_id text, p_input jsonb) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_create_ir_incident(p_input jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE qr record;
DECLARE actor record;
DECLARE result jsonb;
DECLARE incident_id text:=gen_random_uuid()::text;
DECLARE selected_licensee text:=nullif(p_input->>'licenseeId','');
DECLARE qr_code text:=p_input->>'qrCodeValue';
DECLARE severity_value public."IncidentSeverity":=coalesce(p_input->>'severity','MEDIUM');
DECLARE priority_value public."IncidentPriority":=coalesce(p_input->>'priority','P3');
BEGIN
  IF NOT app_rls.c03_session_valid() OR current_setting('app.purpose',true)<>'ir-incident-create'
     OR current_setting('app.c03_assurance',true)<>'ADMIN_MFA'
     OR current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    RAISE EXCEPTION 'C03_IR_ACTOR_DENIED' USING ERRCODE='42501';
  END IF;
  IF jsonb_typeof(p_input) IS DISTINCT FROM 'object' OR coalesce(length(qr_code),0) NOT BETWEEN 2 AND 128
     OR coalesce(length(p_input->>'description'),0) NOT BETWEEN 6 AND 2000
     OR EXISTS (SELECT 1 FROM jsonb_object_keys(p_input) k WHERE k NOT IN ('licenseeId','qrCodeValue','description','incidentType','priority','severity','tags'))
     OR p_input->>'incidentType' IS NULL
     OR (p_input?'tags' AND (jsonb_typeof(p_input->'tags')<>'array' OR jsonb_array_length(p_input->'tags')>10)) THEN
    RAISE EXCEPTION 'C03_IR_INPUT_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.c03_ir_qr_code',qr_code,true);
  SELECT q.id,q."licenseeId" INTO qr FROM public."QRCode" q WHERE q.code=qr_code;
  IF selected_licensee IS NULL AND qr."licenseeId" IS NULL THEN
    RETURN jsonb_build_object('error','licenseeId is required');
  END IF;
  IF selected_licensee IS NOT NULL AND qr."licenseeId" IS NOT NULL AND selected_licensee<>qr."licenseeId" THEN
    RETURN jsonb_build_object('error','licenseeId does not match QR code tenant');
  END IF;
  selected_licensee:=coalesce(selected_licensee,qr."licenseeId");
  PERFORM app_rls.c03_bind_operation('ir-incident-create',selected_licensee,'',incident_id);
  SELECT * INTO actor FROM app_rls.c03_revalidate_actor_scope(selected_licensee,
    '["SUPER_ADMIN","PLATFORM_SUPER_ADMIN"]'::jsonb,'mfa-verified','ir-incident-create');
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_IR_ACTOR_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.licensee_id',selected_licensee,true);
  INSERT INTO public."Incident" AS i(id,"qrCodeId","qrCodeValue","licenseeId","reportedBy","incidentType",
    severity,"severityOverridden",priority,description,photos,tags,status,"slaDueAt","createdAt","updatedAt")
  VALUES (incident_id,qr.id,qr_code,selected_licensee,'ADMIN',(p_input->>'incidentType')::public."IncidentType",
    severity_value,true,priority_value,p_input->>'description',ARRAY[]::text[],
    ARRAY(SELECT jsonb_array_elements_text(coalesce(p_input->'tags','[]'::jsonb))),'NEW',
    (transaction_timestamp() AT TIME ZONE 'UTC')+make_interval(hours=>CASE severity_value WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 24 WHEN 'LOW' THEN 168 ELSE 72 END),
    transaction_timestamp() AT TIME ZONE 'UTC',transaction_timestamp() AT TIME ZONE 'UTC')
  RETURNING jsonb_build_object('id',i.id,'qrCodeId',i."qrCodeId",'qrCodeValue',i."qrCodeValue",'licenseeId',i."licenseeId",
    'reportedBy',i."reportedBy",'incidentType',i."incidentType",'severity',i.severity,'priority',i.priority,'severityOverridden',i."severityOverridden",
    'description',i.description,'photos',i.photos,'tags',i.tags,'status',i.status,'slaDueAt',to_char(i."slaDueAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'createdAt',to_char(i."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'updatedAt',to_char(i."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) INTO result;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload","createdAt")
  VALUES(gen_random_uuid()::text,incident_id,'ADMIN',actor.user_id,'CREATED','{"source":"ir_create"}'::jsonb,transaction_timestamp() AT TIME ZONE 'UTC');
  PERFORM app_rls.c03_sync_ir_incident_workflow(incident_id);
  RETURN jsonb_build_object('incident',result);
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_create_ir_incident"(p_input jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c03_create_ir_incident"(p_input jsonb) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_list_compliance_pack_jobs(p_capability text, p_request_id text, p_licensee_id text, p_limit integer, p_offset integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; scope record;
BEGIN
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 200 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 20000
  THEN RAISE EXCEPTION 'C03_COMPLIANCE_LIST_INVALID' USING ERRCODE='22023'; END IF;
  SELECT * INTO actor FROM app_rls.c03_require_authenticated_actor(p_capability,'compliance-pack-list',p_request_id);
  IF actor.assurance<>'ADMIN_MFA' OR actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
  THEN RAISE EXCEPTION 'C03_COMPLIANCE_MFA_REQUIRED' USING ERRCODE='42501'; END IF;
  PERFORM app_rls.c03_bind_operation('compliance-pack-list',p_licensee_id);
  SELECT * INTO scope FROM app_rls.c03_assert_live_licensee_scope(p_licensee_id,actor.role,actor.organization_id,actor.licensee_id);
  RETURN jsonb_build_object(
    'jobs',coalesce((SELECT jsonb_agg(to_jsonb(jobs) ORDER BY jobs."startedAt" DESC,jobs.id DESC) FROM (
      SELECT j.id,j."licenseeId",j.status,j."triggerType",j."periodFrom",j."periodTo",j."fileName",
        j."signatureAlgorithm",j."startedByUserId",j."startedAt",j."finishedAt",j."createdAt",j."updatedAt"
      FROM public."CompliancePackJob" j WHERE j."licenseeId"=scope.licensee_id
      ORDER BY j."startedAt" DESC,j.id DESC LIMIT p_limit OFFSET p_offset
    ) jobs),'[]'::jsonb),
    'total',(SELECT count(*) FROM public."CompliancePackJob" j WHERE j."licenseeId"=scope.licensee_id)
  );
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_list_compliance_pack_jobs"(p_capability text, p_request_id text, p_licensee_id text, p_limit integer, p_offset integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c03_list_compliance_pack_jobs"(p_capability text, p_request_id text, p_licensee_id text, p_limit integer, p_offset integer) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_plan_ir_auto_containment(p_incident_id text, p_hours integer, p_batch_threshold integer, p_org_threshold integer, p_allow_org boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE incident record;
DECLARE batch_state record;
DECLARE target_batch text;
DECLARE action_plan jsonb:='[]';
DECLARE affected_count integer;
DECLARE cutoff timestamp;
BEGIN
  IF current_setting('app.purpose',true)<>'ir-incident-action' OR NOT app_rls.c03_session_valid() THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(p_incident_id,'ir-incident-action','mfa-verified');
  IF current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_hours NOT BETWEEN 1 AND 168 OR p_batch_threshold NOT BETWEEN 2 AND 20 OR p_org_threshold NOT BETWEEN 3 AND 100 THEN
    RAISE EXCEPTION 'C03_IR_INPUT_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT i."qrCodeId",i.severity,i.status INTO STRICT incident FROM public."Incident" i
    WHERE i.id=p_incident_id AND i."licenseeId"=actor.licensee_id;
  IF incident.severity NOT IN ('HIGH','CRITICAL') OR incident.status='REJECTED_SPAM' THEN
    RETURN jsonb_build_object('actions',action_plan,'licenseeId',actor.licensee_id);
  END IF;
  PERFORM set_config('app.c03_ir_qr_id',coalesce(incident."qrCodeId",''),true);
  IF incident."qrCodeId" IS NOT NULL THEN
    SELECT q."batchId" INTO target_batch FROM public."QRCode" q WHERE q.id=incident."qrCodeId"
      AND q."licenseeId"=actor.licensee_id;
    IF EXISTS (SELECT 1 FROM public."QRCode" q WHERE q.id=incident."qrCodeId"
      AND q."licenseeId"=actor.licensee_id AND q."underInvestigationAt" IS NULL) THEN
      action_plan:=action_plan||jsonb_build_object('action','FLAG_QR_UNDER_INVESTIGATION',
        'reason','SOAR auto-containment triggered by IR_CREATE ('||incident.severity::text||')');
    END IF;
  END IF;
  cutoff:=(transaction_timestamp() AT TIME ZONE 'UTC')-make_interval(hours=>p_hours);
  IF target_batch IS NOT NULL THEN
    PERFORM set_config('app.c03_ir_qr_batch_id',target_batch,true);
    SELECT b."suspendedAt" INTO STRICT batch_state FROM public."Batch" b WHERE b.id=target_batch AND b."licenseeId"=actor.licensee_id;
    IF batch_state."suspendedAt" IS NULL THEN
      PERFORM set_config('app.c03_ir_auto_batch_id',target_batch,true);
      SELECT count(*) INTO affected_count
      FROM public."Incident" i JOIN public."QRCode" q ON q.id=i."qrCodeId" AND q."licenseeId"=i."licenseeId"
      WHERE i."licenseeId"=actor.licensee_id AND q."batchId"=target_batch AND i."createdAt">=cutoff
        AND i.status<>'REJECTED_SPAM' AND i.severity IN ('HIGH','CRITICAL');
      PERFORM set_config('app.c03_ir_auto_batch_id','',true);
      IF affected_count>=p_batch_threshold THEN
        action_plan:=action_plan||jsonb_build_object('action','SUSPEND_BATCH',
          'reason','SOAR suspended batch after '||affected_count||' high/critical incidents in '||p_hours||'h');
      END IF;
    END IF;
  END IF;
  IF p_allow_org AND EXISTS (SELECT 1 FROM public."Licensee" l WHERE l.id=actor.licensee_id AND l."suspendedAt" IS NULL) THEN
    SELECT count(*) INTO affected_count FROM public."Incident" i WHERE i."licenseeId"=actor.licensee_id
      AND i."createdAt">=cutoff AND i.status<>'REJECTED_SPAM' AND i.severity='CRITICAL';
    IF affected_count>=p_org_threshold THEN
      action_plan:=action_plan||jsonb_build_object('action','SUSPEND_ORG',
        'reason','SOAR suspended organization after '||affected_count||' critical incidents in '||p_hours||'h');
    END IF;
  END IF;
  RETURN jsonb_build_object('actions',action_plan,'licenseeId',actor.licensee_id,'severity',incident.severity);
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_plan_ir_auto_containment"(p_incident_id text, p_hours integer, p_batch_threshold integer, p_org_threshold integer, p_allow_org boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c03_plan_ir_auto_containment"(p_incident_id text, p_hours integer, p_batch_threshold integer, p_org_threshold integer, p_allow_org boolean) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_review_ir_customer_trust(p_incident_id text, p_credential_id text, p_state text, p_note text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE target_qr_id text;
DECLARE updated record;
DECLARE review_state public."CustomerTrustReviewState";
DECLARE tick timestamp:=transaction_timestamp() AT TIME ZONE 'UTC';
BEGIN
  IF current_setting('app.purpose',true)<>'ir-incident-trust-review'
     OR current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR NOT app_rls.c03_session_valid() THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_state IS NULL OR p_state NOT IN ('UNREVIEWED','VERIFIED','DISPUTED','REVOKED') OR length(coalesce(p_note,''))>1000
     OR p_credential_id IS NULL THEN RAISE EXCEPTION 'C03_IR_INPUT_INVALID' USING ERRCODE='22023'; END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(p_incident_id,'ir-incident-trust-review','mfa-verified');
  SELECT i."qrCodeId" INTO target_qr_id FROM public."Incident" i
    WHERE i.id=p_incident_id AND i."licenseeId"=actor.licensee_id;
  IF target_qr_id IS NULL THEN RETURN jsonb_build_object('status','QR_NOT_LINKED'); END IF;
  PERFORM set_config('app.licensee_id',actor.licensee_id,true),
          set_config('app.c03_ir_qr_id',target_qr_id,true),
          set_config('app.c03_ir_credential_id',p_credential_id,true);
  review_state:=p_state::public."CustomerTrustReviewState";
  UPDATE public."CustomerTrustCredential" AS c SET
    "reviewState"=review_state,
    "reviewNote"=CASE WHEN review_state<>'UNREVIEWED' THEN nullif(btrim(p_note),'') END,
    "reviewedByUserId"=CASE WHEN review_state<>'UNREVIEWED' THEN actor.user_id END,
    "reviewedAt"=CASE WHEN review_state<>'UNREVIEWED' THEN tick END,
    "revokedAt"=CASE WHEN review_state='REVOKED' THEN tick END,
    "revokedReason"=CASE WHEN review_state='REVOKED' THEN coalesce(nullif(btrim(p_note),''),c."revokedReason") END,
    "updatedAt"=tick
  WHERE c.id=p_credential_id AND c."qrCodeId"=target_qr_id
  RETURNING c.id,c."qrCodeId",c."customerUserId",c."customerEmail",c."trustLevel",c."reviewState",c.source,
    c."reviewNote",c."reviewedByUserId",c."reviewedAt",c."revokedAt",c."revokedReason",
    c."lastAssertionAt",c."lastVerifiedAt",c."claimedAt",c."linkedAt",c."createdAt",c."updatedAt" INTO updated;
  IF NOT FOUND THEN RETURN jsonb_build_object('status','NOT_FOUND'); END IF;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload")
  VALUES(gen_random_uuid()::text,p_incident_id,'ADMIN',actor.user_id,'UPDATED_FIELDS',
    jsonb_build_object('changedFields',jsonb_build_array('customerTrustReviewState'),'credentialId',p_credential_id,'reviewState',p_state));
  RETURN jsonb_build_object('status','REVIEWED','licenseeId',actor.licensee_id,'credential',to_jsonb(updated)||jsonb_build_object(
      'reviewedAt',to_char(updated."reviewedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'revokedAt',to_char(updated."revokedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'lastAssertionAt',to_char(updated."lastAssertionAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'lastVerifiedAt',to_char(updated."lastVerifiedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'claimedAt',to_char(updated."claimedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'linkedAt',to_char(updated."linkedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'createdAt',to_char(updated."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'updatedAt',to_char(updated."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')));
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_review_ir_customer_trust"(p_incident_id text, p_credential_id text, p_state text, p_note text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "app_rls"."c03_review_ir_customer_trust"(p_incident_id text, p_credential_id text, p_state text, p_note text) TO "mscqr_prd_rls_phase2_app";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_sync_ir_incident_workflow(incident_id text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE incident record;
DECLARE handoff_stage public."IncidentHandoffStage";
DECLARE ticket_status public."SupportTicketStatus";
DECLARE stage_rank integer;
DECLARE tick timestamp := transaction_timestamp() AT TIME ZONE 'UTC';
DECLARE deadline timestamp;
DECLARE ticket_id text;
BEGIN
  IF NOT app_rls.c03_session_valid() OR current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true) NOT IN ('ir-incident-create','ir-incident-update')
     OR current_setting('app.c03_incident_id',true) IS DISTINCT FROM incident_id THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT i.id,i."licenseeId",i."qrCodeValue",i."customerEmail",i.status,i.priority,i.severity,i."createdAt",i."slaDueAt"
  INTO STRICT incident FROM public."Incident" i
  WHERE i.id=incident_id AND i."licenseeId"=current_setting('app.c03_licensee_id',true);
  stage_rank:=CASE
    WHEN incident.status='CLOSED' THEN 6
    WHEN incident.status IN ('RESOLVED','MITIGATED') THEN 5
    WHEN incident.status IN ('AWAITING_CUSTOMER','AWAITING_LICENSEE') THEN 4
    WHEN incident.status IN ('CONTAINMENT','ERADICATION','RECOVERY') THEN 3
    WHEN incident.status IN ('TRIAGED','TRIAGE','INVESTIGATING') THEN 2
    ELSE 1 END;
  handoff_stage:=(ARRAY['INTAKE','REVIEW','CONTAINMENT','DOCUMENTATION','RESOLUTION','COMPLETE'])[stage_rank]::public."IncidentHandoffStage";
  ticket_status:=CASE
    WHEN incident.status IN ('CLOSED','REJECTED_SPAM') THEN 'CLOSED'
    WHEN stage_rank=5 THEN 'RESOLVED'
    WHEN stage_rank=4 THEN 'WAITING_CUSTOMER'
    WHEN stage_rank IN (2,3) THEN 'IN_PROGRESS'
    ELSE 'OPEN' END;
  deadline:=coalesce(incident."slaDueAt",tick+make_interval(hours=>CASE incident.severity
    WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 24 WHEN 'LOW' THEN 168 ELSE 72 END));
  INSERT INTO public."IncidentHandoff" AS h
    (id,"incidentId","currentStage","intakeAt","reviewAt","containmentAt","documentationAt","resolutionAt","completedAt","slaDueAt","updatedAt")
  VALUES (gen_random_uuid()::text,incident.id,handoff_stage,incident."createdAt",CASE WHEN stage_rank>=2 THEN tick END,
    CASE WHEN stage_rank>=3 THEN tick END,CASE WHEN stage_rank>=4 THEN tick END,
    CASE WHEN stage_rank>=5 THEN tick END,CASE WHEN stage_rank>=6 THEN tick END,deadline,tick)
  ON CONFLICT ("incidentId") DO UPDATE SET "currentStage"=excluded."currentStage","slaDueAt"=excluded."slaDueAt","updatedAt"=tick,
    "reviewAt"=coalesce(h."reviewAt",excluded."reviewAt"),"containmentAt"=coalesce(h."containmentAt",excluded."containmentAt"),
    "documentationAt"=coalesce(h."documentationAt",excluded."documentationAt"),
    "resolutionAt"=coalesce(h."resolutionAt",excluded."resolutionAt"),"completedAt"=coalesce(h."completedAt",excluded."completedAt");

  INSERT INTO public."SupportTicket"
    (id,"incidentId","referenceCode","licenseeId","customerEmail",subject,status,priority,"slaDueAt","firstResponseAt","resolvedAt","updatedAt")
  VALUES (gen_random_uuid()::text,incident.id,'SUP-'||upper(left(replace(incident.id,'-',''),10)),incident."licenseeId",
    incident."customerEmail",'Support request for QR '||incident."qrCodeValue",ticket_status,incident.priority,deadline,
    CASE WHEN ticket_status NOT IN ('OPEN','WAITING_CUSTOMER') THEN tick END,
    CASE WHEN ticket_status IN ('RESOLVED','CLOSED') THEN tick END,tick)
  ON CONFLICT ("incidentId") DO NOTHING
  RETURNING id INTO ticket_id;
  IF ticket_id IS NOT NULL THEN
    PERFORM set_config('app.c03_ir_ticket_id',ticket_id,true);
    INSERT INTO public."SupportTicketMessage"(id,"ticketId","actorType","actorUserId",message,"isInternal")
    VALUES (gen_random_uuid()::text,ticket_id,'SYSTEM',current_setting('app.user_id',true),
      'Ticket created from incident '||incident.id||'. Intake started.',true);
  ELSE
    UPDATE public."SupportTicket" t SET "customerEmail"=incident."customerEmail",status=ticket_status,priority=incident.priority,
      "slaDueAt"=deadline,"updatedAt"=tick,
      "firstResponseAt"=coalesce(t."firstResponseAt",CASE WHEN ticket_status NOT IN ('OPEN','WAITING_CUSTOMER') THEN tick END),
      "resolvedAt"=CASE WHEN ticket_status IN ('RESOLVED','CLOSED') THEN coalesce(t."resolvedAt",tick) END
    WHERE t."incidentId"=incident.id AND t."licenseeId"=incident."licenseeId";
  END IF;
END
$function$;
REVOKE EXECUTE ON FUNCTION "app_rls"."c03_sync_ir_incident_workflow"(incident_id text) FROM PUBLIC;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.accept_customer_ownership_transfer(p_customer_capability text, p_token_hash text, p_ip_hash text, p_user_agent_hash text, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE customer record; transfer record; qr record;
  ownership record;
BEGIN
  SELECT * INTO customer FROM app_public.require_customer_auth_session(
    p_customer_capability,p_checked_at,p_request_id,'customer-ownership'
  );
  IF p_token_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$' THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TRANSFER_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM app_public.public_verify_bind(
    'public-verification-ownership-transfer-accept',p_request_id,NULL,NULL,NULL,NULL,NULL
  );
  PERFORM set_config('app.public_verification_transfer_token_hash',p_token_hash,true);
  SELECT t.id,t.status,t."expiresAt",t."initiatedByCustomerId",t."recipientEmail",
    t."qrCodeId",t."ownershipId",t."initiatedByEmail" INTO transfer FROM public."OwnershipTransfer" t
  WHERE t."tokenHash"=p_token_hash;
  IF transfer.id IS NULL OR transfer.status<>'PENDING' OR transfer."expiresAt"<=p_checked_at
     OR transfer."initiatedByCustomerId"=customer."customerUserId"
     OR (transfer."recipientEmail" IS NOT NULL
       AND lower(transfer."recipientEmail")<>lower(customer."customerEmail")) THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TRANSFER_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.public_verification_qr_id',transfer."qrCodeId",true);
  PERFORM set_config('app.public_verification_support_id',transfer.id,true);
  SELECT q.id,q.code,q."licenseeId" INTO STRICT qr
  FROM public."QRCode" q WHERE q.id=transfer."qrCodeId";
  PERFORM set_config('app.public_verification_licensee_id',qr."licenseeId",true);
  PERFORM pg_advisory_xact_lock(hashtextextended('customer-ownership:'||qr.id,0));
  PERFORM set_config('app.public_verification_target_id',transfer."ownershipId",true);
  SELECT o.id INTO ownership FROM public."Ownership" o
  WHERE o.id=transfer."ownershipId" AND o."qrCodeId"=qr.id
    AND o."userId"=transfer."initiatedByCustomerId" FOR UPDATE;
  IF ownership.id IS NULL THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TRANSFER_DENIED' USING ERRCODE='42501'; END IF;
  UPDATE public."OwnershipTransfer" SET status='ACCEPTED',"acceptedAt"=p_checked_at,
    "lastViewedAt"=p_checked_at,"updatedAt"=p_checked_at
  WHERE id=transfer.id AND "tokenHash"=p_token_hash AND status='PENDING' AND "expiresAt">p_checked_at;
  IF NOT FOUND THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TRANSFER_DENIED' USING ERRCODE='42501'; END IF;
  UPDATE public."Ownership" SET "userId"=customer."customerUserId","linkedAt"=p_checked_at,
    "claimedAt"=p_checked_at,"ipHash"=p_ip_hash,"userAgentHash"=p_user_agent_hash,
    "claimSource"='USER_TRANSFERRED' WHERE id=ownership.id;
  UPDATE public."OwnershipTransfer" SET status='CANCELLED',"cancelledAt"=p_checked_at,"updatedAt"=p_checked_at
  WHERE "qrCodeId"=qr.id AND status='PENDING' AND id<>transfer.id;
  PERFORM app_public.public_verify_write_evidence(
    'VERIFY_OWNERSHIP_TRANSFER_ACCEPTED','OwnershipTransfer',transfer.id,qr."licenseeId",
    jsonb_build_object('qrCodeId',qr.id),p_checked_at,p_request_id
  );
  RETURN jsonb_build_object('transferId',transfer.id,'status','ACCEPTED','code',qr.code,
    'notificationEmails',jsonb_build_array(transfer."initiatedByEmail",customer."customerEmail",transfer."recipientEmail"),
    'ownershipStatus',jsonb_build_object('isClaimed',true,'claimedAt',p_checked_at,
      'isOwnedByRequester',true,'isClaimedByAnother',false,'canClaim',false));
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.begin_customer_passkey(p_customer_capability text, p_customer_user_id text, p_customer_email text, p_purpose text, p_ticket_hash text, p_challenge_hash text, p_ip_hash text, p_user_agent_hash text, p_origin text, p_rp_id text, p_expires_at timestamp without time zone, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE customer record; challenge_id text:=gen_random_uuid()::text; credentials jsonb;
BEGIN
  SELECT NULL::text AS "customerUserId",NULL::text AS "customerEmail" INTO customer;
  IF p_purpose NOT IN ('ENROLLMENT','LOGIN','STEP_UP')
     OR p_customer_user_id !~ '^cust_[a-f0-9]{32}$'
     OR p_customer_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'
     OR p_ticket_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$'
     OR p_challenge_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$'
     OR p_expires_at<=p_checked_at OR p_expires_at>p_checked_at+interval '15 minutes'
     OR length(coalesce(p_origin,''))>512 OR length(coalesce(p_rp_id,''))>253 THEN
    RAISE EXCEPTION 'PUBLIC_PASSKEY_INVALID' USING ERRCODE='22023';
  END IF;
  IF p_purpose<>'LOGIN' THEN
    SELECT * INTO customer FROM app_public.require_customer_auth_session(
      p_customer_capability,p_checked_at,p_request_id,'customer-passkey'
    );
    IF customer."customerUserId"<>p_customer_user_id
       OR lower(customer."customerEmail")<>lower(p_customer_email) THEN
      RAISE EXCEPTION 'PUBLIC_PASSKEY_DENIED' USING ERRCODE='42501';
    END IF;
  ELSE
    PERFORM app_public.public_verify_bind('public-verification-customer-passkey',p_request_id);
  END IF;
  PERFORM set_config('app.public_verification_customer_user_id',p_customer_user_id,true);
  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'credentialId',c."credentialId",'transports',to_jsonb(c.transports)
  ) ORDER BY c."createdAt",c.id),'[]'::jsonb)
  INTO credentials
  FROM public."CustomerWebAuthnCredential" c
  WHERE c."customerUserId"=p_customer_user_id;
  IF p_purpose IN ('LOGIN','STEP_UP') AND jsonb_array_length(credentials)=0 THEN
    RAISE EXCEPTION 'WEBAUTHN_NOT_ENROLLED' USING ERRCODE='02000';
  END IF;
  PERFORM set_config('app.public_verification_target_id',challenge_id,true);
  INSERT INTO public."CustomerWebAuthnChallenge"(
    id,"customerUserId","customerEmail",purpose,"ticketHash","challengeHash","credentialIds",
    "createdIpHash","createdUserAgentHash",origin,"rpId","createdAt","expiresAt","consumedAt"
  ) VALUES (
    challenge_id,p_customer_user_id,lower(p_customer_email),p_purpose,p_ticket_hash,p_challenge_hash,
    ARRAY(SELECT value->>'credentialId' FROM jsonb_array_elements(credentials)),
    p_ip_hash,p_user_agent_hash,p_origin,p_rp_id,p_checked_at,p_expires_at,NULL
  );
  PERFORM app_public.public_verify_write_evidence(
    CASE WHEN p_purpose='ENROLLMENT' THEN 'VERIFY_CUSTOMER_PASSKEY_REGISTER_BEGIN'
      ELSE 'VERIFY_CUSTOMER_PASSKEY_ASSERT_BEGIN' END,
    'CustomerWebAuthnChallenge',challenge_id,NULL,
    CASE WHEN p_purpose='LOGIN' THEN jsonb_build_object('purpose',p_purpose)
      ELSE jsonb_build_object('purpose',p_purpose,'customerUserId',customer."customerUserId") END,p_checked_at,p_request_id
  );
  RETURN jsonb_build_object('challengeId',challenge_id,'credentials',credentials);
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.claim_customer_ownership(p_customer_capability text, p_session_id text, p_session_proof_hash text, p_device_token_hash text, p_ip_hash text, p_user_agent_hash text, p_link_only boolean, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE customer record; session_row record;
  qr record; batch_row record; confirmed_item record; ownership record; claim_available boolean;
  auto_activated boolean:=false;
  ownership_id text:=gen_random_uuid()::text; action text; result text;
BEGIN
  SELECT NULL::text AS "customerUserId",NULL::text AS "customerEmail" INTO customer;
  IF p_customer_capability IS NOT NULL THEN
    SELECT * INTO customer FROM app_public.require_customer_auth_session(
      p_customer_capability,p_checked_at,p_request_id,'customer-ownership'
    );
  END IF;
  IF p_link_only AND customer."customerUserId" IS NULL THEN
    RAISE EXCEPTION 'PUBLIC_CUSTOMER_SESSION_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_session_id !~ '^[0-9a-fA-F-]{36}$'
     OR p_session_proof_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$'
     OR (customer."customerUserId" IS NULL AND p_device_token_hash IS NULL)
     OR (p_device_token_hash IS NOT NULL AND p_device_token_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$') THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM app_public.public_verify_bind(
    'public-verification-ownership-claim',p_request_id,NULL,NULL,NULL,p_session_id,NULL
  );
  SELECT s.id,s."customerUserId",s."qrCodeId",s."verificationDecisionId"
  INTO session_row FROM public."CustomerVerificationSession" s
  WHERE s.id=p_session_id AND s."proofBindingTokenHash"=p_session_proof_hash
    AND s."proofBindingExpiresAt">p_checked_at AND s."expiresAt">p_checked_at;
  IF session_row.id IS NULL OR
     (session_row."customerUserId" IS NOT NULL
       AND session_row."customerUserId" IS DISTINCT FROM customer."customerUserId") THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_SESSION_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.public_verification_decision_id',session_row."verificationDecisionId",true);
  SELECT coalesce((e.metadata#>>'{presentationSnapshot,ownershipClaimAvailable}')::boolean,false)
  INTO claim_available
  FROM public."VerificationEvidenceSnapshot" e
  WHERE e."verificationDecisionId"=session_row."verificationDecisionId"
  ORDER BY e."createdAt" DESC,e.id DESC LIMIT 1;
  IF NOT coalesce(claim_available,false) THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_NOT_READY' USING ERRCODE='55000';
  END IF;
  PERFORM set_config('app.public_verification_qr_id',session_row."qrCodeId",true);
  SELECT q.id,q.code,q."licenseeId",q."batchId",q.status,q."issuanceMode",q."customerVerifiableAt",q."printJobId"
  INTO qr
  FROM public."QRCode" q WHERE q.id=session_row."qrCodeId";
  IF qr.id IS NULL THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TARGET_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.public_verification_licensee_id',qr."licenseeId",true);
  IF qr."batchId" IS NOT NULL THEN
    PERFORM set_config('app.public_verification_batch_id',qr."batchId",true);
  END IF;
  SELECT b.id,b."lifecycleState",b."suspendedAt",b."manufacturerId",b."licenseeId"
    INTO batch_row FROM public."Batch" b WHERE b.id=qr."batchId";
  IF qr."printJobId" IS NOT NULL AND qr."customerVerifiableAt" IS NOT NULL THEN
    PERFORM set_config('app.public_verification_print_job_id',qr."printJobId",true);
    SELECT pi.id,pi."printSessionId",pi.state,pi."attemptCount",pi."printConfirmedAt",
      pi."confirmationEvidence" INTO confirmed_item
    FROM public."PrintItem" pi WHERE pi."qrCodeId"=qr.id;
    IF confirmed_item.id IS NOT NULL THEN
      PERFORM set_config('app.public_verification_print_session_id',confirmed_item."printSessionId",true);
      SELECT EXISTS (
        SELECT 1 FROM public."PrintSession" ps
        JOIN public."PrintAuditEvent" activation ON activation."qrCodeId"=qr.id
        WHERE ps.id=confirmed_item."printSessionId" AND ps."printJobId"=qr."printJobId"
          AND ps."batchId"=qr."batchId" AND ps."manufacturerId"=batch_row."manufacturerId"
          AND confirmed_item.state IN ('PRINT_CONFIRMED','CLOSED')
          AND confirmed_item."attemptCount">0
          AND confirmed_item."confirmationEvidence" IS NOT NULL
          AND confirmed_item."printConfirmedAt"=qr."customerVerifiableAt"
          AND activation."batchId"=qr."batchId" AND activation."printJobId"=qr."printJobId"
          AND activation."eventType"='AUTOMATIC_ACTIVATION'
          AND activation.metadata->>'printItemId'=confirmed_item.id
          AND activation.metadata->>'printSessionId'=ps.id
          AND activation."createdAt"=confirmed_item."printConfirmedAt"
      ) INTO auto_activated;
    END IF;
  END IF;
  IF qr.status NOT IN ('PRINTED','SCANNED','REDEEMED')
     OR batch_row.id IS NULL OR batch_row."licenseeId"<>qr."licenseeId"
     OR batch_row."suspendedAt" IS NOT NULL
     OR NOT ((batch_row."lifecycleState"='RELEASED'
       AND (qr."issuanceMode"<>'GOVERNED_PRINT' OR qr."customerVerifiableAt" IS NOT NULL))
       OR (auto_activated AND qr."issuanceMode"='GOVERNED_PRINT'
         AND batch_row."lifecycleState"::text NOT IN ('VOIDED','FAILED'))) THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_NOT_READY' USING ERRCODE='55000';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('customer-ownership:'||qr.id,0));
  SELECT o.id,o."userId",o."deviceTokenHash",o."claimedAt" INTO ownership
    FROM public."Ownership" o WHERE o."qrCodeId"=qr.id;
  IF ownership.id IS NULL THEN
    IF p_link_only THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_NOT_FOUND' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.public_verification_target_id',ownership_id,true);
    INSERT INTO public."Ownership"(
      id,"qrCodeId","userId","deviceTokenHash","ipHash","userAgentHash","claimSource","linkedAt","claimedAt"
    ) VALUES (
      ownership_id,qr.id,customer."customerUserId",p_device_token_hash,p_ip_hash,p_user_agent_hash,
      CASE WHEN customer."customerUserId" IS NULL THEN 'DEVICE' ELSE 'USER' END,
      CASE WHEN customer."customerUserId" IS NULL THEN NULL ELSE p_checked_at END,p_checked_at
    ) RETURNING id,"userId","deviceTokenHash","claimedAt" INTO ownership;
    result:=CASE WHEN customer."customerUserId" IS NULL THEN 'CLAIMED_DEVICE' ELSE 'CLAIMED_USER' END;
    action:='VERIFY_CLAIM_SUCCESS';
  ELSIF ownership."userId"=customer."customerUserId"
     OR (ownership."userId" IS NULL AND ownership."deviceTokenHash"=p_device_token_hash) THEN
    PERFORM set_config('app.public_verification_target_id',ownership.id,true);
    IF customer."customerUserId" IS NOT NULL AND ownership."userId" IS NULL THEN
      UPDATE public."Ownership" SET "userId"=customer."customerUserId","linkedAt"=p_checked_at,
        "claimSource"='DEVICE_AND_USER' WHERE id=ownership.id
      RETURNING id,"userId","deviceTokenHash","claimedAt" INTO ownership;
      result:='LINKED_TO_SIGNED_IN_ACCOUNT'; action:='VERIFY_CLAIM_LINKED_TO_USER';
    ELSE
      result:='ALREADY_OWNED_BY_YOU'; action:='VERIFY_CLAIM_IDEMPOTENT';
    END IF;
  ELSE
    result:='OWNED_BY_ANOTHER_USER'; action:='VERIFY_CLAIM_CONFLICT';
  END IF;
  PERFORM app_public.public_verify_write_evidence(
    action,'Ownership',qr.id,qr."licenseeId",
    jsonb_build_object('claimResult',result,'customerBound',customer."customerUserId" IS NOT NULL),
    p_checked_at,p_request_id
  );
  RETURN jsonb_build_object(
    'claimResult',result,'message',CASE
      WHEN result='OWNED_BY_ANOTHER_USER' THEN 'Ownership is already claimed by another account or device.'
      WHEN result='ALREADY_OWNED_BY_YOU' THEN 'This product is already owned by you on this device/account.'
      WHEN result='LINKED_TO_SIGNED_IN_ACCOUNT' THEN 'Device claim linked to your signed-in account.'
      ELSE 'Product ownership claimed.' END,
    'conflict',result='OWNED_BY_ANOTHER_USER','claimTimestamp',ownership."claimedAt",
    'ownershipStatus',jsonb_build_object(
      'isClaimed',true,'claimedAt',ownership."claimedAt",
      'isOwnedByRequester',result<>'OWNED_BY_ANOTHER_USER',
      'isClaimedByAnother',result='OWNED_BY_ANOTHER_USER','canClaim',false
    )
  );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.create_customer_ownership_transfer(p_customer_capability text, p_requested_code text, p_recipient_email text, p_token_hash text, p_expires_at timestamp without time zone, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE customer record; qr record; ownership record;
  transfer_id text:=gen_random_uuid()::text;
BEGIN
  SELECT * INTO customer FROM app_public.require_customer_auth_session(
    p_customer_capability,p_checked_at,p_request_id,'customer-ownership'
  );
  IF p_token_hash !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$'
     OR p_expires_at<=p_checked_at OR p_expires_at>p_checked_at+interval '8 days'
     OR (p_recipient_email IS NOT NULL AND length(p_recipient_email)>160) THEN
    RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TRANSFER_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM app_public.public_verify_bind(
    'public-verification-ownership-transfer-create',p_request_id,NULL,p_requested_code,NULL,NULL,NULL
  );
  SELECT q.id,q.code,q."licenseeId" INTO qr
  FROM public."QRCode" q WHERE q.code=p_requested_code;
  IF qr.id IS NULL THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_TARGET_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.public_verification_qr_id',qr.id,true);
  PERFORM set_config('app.public_verification_licensee_id',qr."licenseeId",true);
  PERFORM pg_advisory_xact_lock(hashtextextended('customer-ownership:'||qr.id,0));
  SELECT o.id INTO ownership FROM public."Ownership" o
  WHERE o."qrCodeId"=qr.id AND o."userId"=customer."customerUserId";
  IF ownership.id IS NULL THEN RAISE EXCEPTION 'PUBLIC_OWNERSHIP_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.public_verification_target_id',ownership.id,true);
  UPDATE public."OwnershipTransfer" SET status='CANCELLED',"cancelledAt"=p_checked_at,"updatedAt"=p_checked_at
  WHERE "qrCodeId"=qr.id AND "initiatedByCustomerId"=customer."customerUserId" AND status='PENDING';
  PERFORM set_config('app.public_verification_support_id',transfer_id,true);
  PERFORM set_config('app.public_verification_transfer_token_hash',p_token_hash,true);
  INSERT INTO public."OwnershipTransfer"(
    id,"qrCodeId","ownershipId","initiatedByCustomerId","initiatedByEmail","recipientEmail",
    "tokenHash",status,"expiresAt","acceptedAt","cancelledAt","lastViewedAt",metadata,"createdAt","updatedAt"
  ) VALUES (
    transfer_id,qr.id,ownership.id,customer."customerUserId",customer."customerEmail",
    CASE WHEN p_recipient_email IS NULL THEN NULL ELSE lower(p_recipient_email) END,
    p_token_hash,'PENDING',p_expires_at,NULL,NULL,NULL,
    jsonb_build_object('source','public_verification'),p_checked_at,p_checked_at
  );
  PERFORM app_public.public_verify_write_evidence(
    'VERIFY_OWNERSHIP_TRANSFER_CREATED','OwnershipTransfer',transfer_id,qr."licenseeId",
    jsonb_build_object('qrCodeId',qr.id,'recipientBound',p_recipient_email IS NOT NULL),
    p_checked_at,p_request_id
  );
  RETURN jsonb_build_object(
    'transferId',transfer_id,'status','PENDING','expiresAt',p_expires_at,
    'notificationEmails',jsonb_build_array(customer."customerEmail",lower(p_recipient_email))
  );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.delete_customer_passkey(p_customer_capability text, p_credential_row_id text, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS TABLE(deleted boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE customer record; changed integer;
BEGIN
  SELECT * INTO customer FROM app_public.require_customer_auth_session(
    p_customer_capability,p_checked_at,p_request_id,'customer-passkey'
  );
  PERFORM set_config('app.public_verification_customer_user_id',customer."customerUserId",true);
  PERFORM set_config('app.public_verification_support_id',p_credential_row_id,true);
  DELETE FROM public."CustomerWebAuthnCredential"
  WHERE id=p_credential_row_id AND "customerUserId"=customer."customerUserId";
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed=1 THEN
    PERFORM app_public.public_verify_write_evidence(
      'VERIFY_CUSTOMER_PASSKEY_DELETE','CustomerVerifyPasskey',p_credential_row_id,NULL,
      jsonb_build_object('customerUserId',customer."customerUserId"),p_checked_at,p_request_id
    );
  END IF;
  RETURN QUERY SELECT changed=1;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.finish_customer_passkey(p_customer_capability text, p_ticket_hashes text[], p_purpose text, p_payload jsonb, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE challenge record;
  credential record; customer record;
  credential_id text:=p_payload->>'credentialId'; next_counter integer;
BEGIN
  IF p_purpose NOT IN ('ENROLLMENT','LOGIN','STEP_UP')
     OR coalesce(array_length(p_ticket_hashes,1),0)<1 OR array_length(p_ticket_hashes,1)>4
     OR EXISTS (SELECT 1 FROM unnest(p_ticket_hashes) h
       WHERE h !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$')
     OR credential_id IS NULL OR length(credential_id)>1024 THEN
    RAISE EXCEPTION 'PUBLIC_PASSKEY_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT NULL::text AS "customerUserId" INTO customer;
  IF p_customer_capability IS NOT NULL THEN
    SELECT * INTO customer FROM app_public.require_customer_auth_session(
      p_customer_capability,p_checked_at,p_request_id,'customer-passkey'
    );
  ELSE
    PERFORM app_public.public_verify_bind('public-verification-customer-passkey',p_request_id);
  END IF;
  PERFORM set_config('app.public_verification_passkey_ticket_hashes',array_to_string(p_ticket_hashes,','),true);
  SELECT c.id,c."customerUserId",c."customerEmail",c.purpose,c."credentialIds",c."expiresAt"
    INTO challenge FROM public."CustomerWebAuthnChallenge" c
  WHERE c."ticketHash"=ANY(p_ticket_hashes) AND c.purpose=p_purpose
    AND c."consumedAt" IS NULL AND c."expiresAt">p_checked_at
  ORDER BY c."createdAt" DESC LIMIT 1;
  IF challenge.id IS NULL THEN RAISE EXCEPTION 'WEBAUTHN_CHALLENGE_NOT_FOUND' USING ERRCODE='02000'; END IF;
  PERFORM set_config('app.public_verification_target_id',challenge.id,true);
  UPDATE public."CustomerWebAuthnChallenge"
  SET "consumedAt"=p_checked_at
  WHERE id=challenge.id AND "consumedAt" IS NULL AND "expiresAt">p_checked_at
  RETURNING id,"customerUserId","customerEmail",purpose,"credentialIds","expiresAt" INTO challenge;
  IF challenge.id IS NULL THEN RAISE EXCEPTION 'WEBAUTHN_CHALLENGE_NOT_FOUND' USING ERRCODE='02000'; END IF;
  PERFORM set_config('app.public_verification_customer_user_id',challenge."customerUserId",true);
  IF p_purpose IN ('ENROLLMENT','STEP_UP')
     AND (customer."customerUserId" IS NULL OR customer."customerUserId"<>challenge."customerUserId") THEN
    RAISE EXCEPTION 'PUBLIC_PASSKEY_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_purpose='ENROLLMENT' THEN
    IF length(coalesce(p_payload->>'publicKeySpki',''))<16
       OR coalesce(jsonb_array_length(p_payload->'transports'),0)>16
       OR length(coalesce(p_payload->>'label',''))>120 THEN
      RAISE EXCEPTION 'PUBLIC_PASSKEY_INVALID' USING ERRCODE='22023';
    END IF;
    PERFORM set_config('app.public_verification_support_id',credential_id,true);
    SELECT c.id,c."customerUserId",c."credentialId",c.counter INTO credential
      FROM public."CustomerWebAuthnCredential" c
    WHERE c."credentialId"=credential_id;
    IF credential.id IS NOT NULL AND credential."customerUserId"<>challenge."customerUserId" THEN
      RAISE EXCEPTION 'PUBLIC_PASSKEY_DENIED' USING ERRCODE='42501';
    END IF;
    IF credential.id IS NULL THEN
      PERFORM set_config('app.public_verification_support_id',gen_random_uuid()::text,true);
      INSERT INTO public."CustomerWebAuthnCredential"(
        id,"customerUserId","customerEmail",label,"credentialId","publicKeySpki",
        "publicKeyAlgorithm",counter,transports,"lastUsedAt","createdAt","updatedAt"
      ) VALUES (
        current_setting('app.public_verification_support_id'),challenge."customerUserId",
        challenge."customerEmail",coalesce(nullif(p_payload->>'label',''),'Passkey'),credential_id,
        p_payload->>'publicKeySpki',(p_payload->>'publicKeyAlgorithm')::integer,
        (p_payload->>'counter')::integer,
        ARRAY(SELECT jsonb_array_elements_text(coalesce(p_payload->'transports','[]'::jsonb))),
        p_checked_at,p_checked_at,p_checked_at
      ) RETURNING id,"customerUserId","credentialId",counter INTO credential;
    ELSE
      PERFORM set_config('app.public_verification_support_id',credential.id,true);
      UPDATE public."CustomerWebAuthnCredential" SET
        label=coalesce(nullif(p_payload->>'label',''),'Passkey'),
        "publicKeySpki"=p_payload->>'publicKeySpki',
        "publicKeyAlgorithm"=(p_payload->>'publicKeyAlgorithm')::integer,
        counter=(p_payload->>'counter')::integer,
        transports=ARRAY(SELECT jsonb_array_elements_text(coalesce(p_payload->'transports','[]'::jsonb))),
        "lastUsedAt"=p_checked_at,"updatedAt"=p_checked_at
      WHERE id=credential.id RETURNING id,"customerUserId","credentialId",counter INTO credential;
    END IF;
  ELSE
    PERFORM set_config('app.public_verification_support_id',credential_id,true);
    SELECT c.id,c."customerUserId",c."credentialId",c.counter INTO credential
      FROM public."CustomerWebAuthnCredential" c
    WHERE c."customerUserId"=challenge."customerUserId" AND c."credentialId"=credential_id;
    IF credential.id IS NULL OR NOT credential_id=ANY(challenge."credentialIds") THEN
      RAISE EXCEPTION 'WEBAUTHN_CREDENTIAL_NOT_FOUND' USING ERRCODE='02000';
    END IF;
    PERFORM set_config('app.public_verification_support_id',credential.id,true);
    SELECT c.id,c."customerUserId",c."credentialId",c.counter INTO credential
      FROM public."CustomerWebAuthnCredential" c
    WHERE c.id=credential.id FOR UPDATE;
    next_counter:=(p_payload->>'nextCounter')::integer;
    IF next_counter<credential.counter OR (next_counter>0 AND credential.counter>0 AND next_counter<=credential.counter) THEN
      RAISE EXCEPTION 'WEBAUTHN_COUNTER_REPLAY' USING ERRCODE='55000';
    END IF;
    UPDATE public."CustomerWebAuthnCredential"
    SET counter=greatest(counter,next_counter),"lastUsedAt"=p_checked_at,"updatedAt"=p_checked_at
    WHERE id=credential.id;
  END IF;
  PERFORM app_public.public_verify_write_evidence(
    CASE WHEN p_purpose='ENROLLMENT' THEN 'VERIFY_CUSTOMER_PASSKEY_REGISTER_FINISH'
      ELSE 'VERIFY_CUSTOMER_PASSKEY_ASSERT_FINISH' END,
    'CustomerWebAuthnChallenge',challenge.id,NULL,
    jsonb_build_object('customerUserId',challenge."customerUserId",'purpose',challenge.purpose),p_checked_at,p_request_id
  );
  RETURN jsonb_build_object(
    'credentialId',credential."credentialId",'customerUserId',challenge."customerUserId",
    'customerEmail',challenge."customerEmail",'purpose',challenge.purpose,'assertedAt',p_checked_at
  );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.load_customer_passkey(p_ticket_hashes text[], p_purpose text, p_credential_id text, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE challenge record;
  credential jsonb;
BEGIN
  IF coalesce(array_length(p_ticket_hashes,1),0)<1 OR array_length(p_ticket_hashes,1)>4
     OR EXISTS (SELECT 1 FROM unnest(p_ticket_hashes) h
       WHERE h !~ '^(?:[A-Za-z0-9._-]{1,32}:)?[a-f0-9]{64}$')
     OR (p_purpose IS NOT NULL AND p_purpose NOT IN ('ENROLLMENT','LOGIN','STEP_UP')) THEN
    RAISE EXCEPTION 'PUBLIC_PASSKEY_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM app_public.public_verify_bind('public-verification-customer-passkey',p_request_id);
  PERFORM set_config('app.public_verification_passkey_ticket_hashes',array_to_string(p_ticket_hashes,','),true);
  SELECT c.id,c."customerUserId",c."customerEmail",c.purpose,c."challengeHash",
    c."credentialIds",c."expiresAt",c.origin,c."rpId" INTO challenge
    FROM public."CustomerWebAuthnChallenge" c
  WHERE c."ticketHash"=ANY(p_ticket_hashes)
    AND (p_purpose IS NULL OR c.purpose=p_purpose)
    AND c."consumedAt" IS NULL AND c."expiresAt">p_checked_at
  ORDER BY c."createdAt" DESC LIMIT 1;
  IF challenge.id IS NULL THEN RAISE EXCEPTION 'WEBAUTHN_CHALLENGE_NOT_FOUND' USING ERRCODE='02000'; END IF;
  PERFORM set_config('app.public_verification_target_id',challenge.id,true);
  IF p_credential_id IS NOT NULL THEN
    PERFORM set_config('app.public_verification_support_id',p_credential_id,true);
    SELECT jsonb_build_object('id',c.id,'customerUserId',c."customerUserId",'customerEmail',c."customerEmail",
      'credentialId',c."credentialId",'publicKeySpki',c."publicKeySpki",'counter',c.counter)
      INTO credential FROM public."CustomerWebAuthnCredential" c
    WHERE c."customerUserId"=challenge."customerUserId" AND c."credentialId"=p_credential_id;
    IF credential IS NULL OR NOT p_credential_id=ANY(challenge."credentialIds") THEN
      RAISE EXCEPTION 'WEBAUTHN_CREDENTIAL_NOT_FOUND' USING ERRCODE='02000';
    END IF;
  END IF;
  RETURN jsonb_build_object(
    'id',challenge.id,'customerUserId',challenge."customerUserId",
    'customerEmail',challenge."customerEmail",'purpose',challenge.purpose,
    'challengeHash',challenge."challengeHash",'expiresAt',challenge."expiresAt",
    'credentialIds',to_jsonb(challenge."credentialIds"),'origin',challenge.origin,'rpId',challenge."rpId",
    'credential',credential
  );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.public_verify_write_evidence(p_action text, p_entity_type text, p_entity_id text, p_licensee_id text, p_details jsonb, p_recorded_at timestamp without time zone, p_request_id text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE audit_id text:=gen_random_uuid()::text; outbox_id text:=gen_random_uuid()::text;
  safe_details jsonb:=coalesce(p_details,'{}'::jsonb);
BEGIN
  IF p_action !~ '^VERIFY_[A-Z0-9_]{1,96}$' OR p_entity_type !~ '^[A-Za-z][A-Za-z0-9]{1,63}$'
     OR p_entity_id IS NULL OR p_recorded_at IS NULL THEN
    RAISE EXCEPTION 'PUBLIC_VERIFICATION_EVIDENCE_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.public_verification_audit_id',audit_id,true);
  PERFORM set_config('app.public_verification_outbox_id',outbox_id,true);
  INSERT INTO public."AuditLog"(
    id,"userId","orgId","licenseeId",action,"entityType","entityId",details,
    "ipAddress","ipHash","userAgent","createdAt"
  ) VALUES (
    audit_id,NULL,NULL,p_licensee_id,p_action,p_entity_type,p_entity_id,
    safe_details||jsonb_build_object('requestId',p_request_id),NULL,NULL,NULL,p_recorded_at
  );
  INSERT INTO public."SecurityEventOutbox"(
    id,"eventType",payload,"jobType","requestId","payloadDigest","idempotencyKey",
    "organizationId","licenseeId","manufacturerId","initiatingUserId","expiresAt",
    "claimedAt","claimLeaseExpiresAt","sinkEventId",status,attempts,"nextAttemptAt",
    "lastError","sentAt","createdAt","updatedAt"
  ) VALUES (
    outbox_id,p_action,safe_details,NULL,p_request_id,
    encode(sha256(convert_to(safe_details::text,'UTF8')),'hex'),
    encode(sha256(convert_to(p_action||':'||p_entity_id||
      CASE WHEN p_action IN ('VERIFY_CUSTOMER_INTAKE_SUBMITTED','VERIFY_CUSTOMER_RESULT_REVEALED')
           THEN ':'||p_request_id ELSE '' END,'UTF8')),'hex'),
    NULL,p_licensee_id,NULL,NULL,p_recorded_at+interval '7 days',
    NULL,NULL,NULL,'QUEUED',0,p_recorded_at,NULL,NULL,p_recorded_at,p_recorded_at
  );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.track_support_status(p_reference_code text, p_proof_digest text, p_proof_version integer, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS TABLE("referenceCode" text, "customerFacingStatus" text, priority text, "updatedAt" timestamp without time zone, "handoffStage" text, "slaDueAt" timestamp without time zone)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  ticket record;
  handoff record;
  expected_digest text;
BEGIN
  IF p_reference_code !~ '^[A-Z0-9][A-Z0-9_-]{3,63}$'
     OR p_proof_digest !~ '^sha256-v1:[a-f0-9]{64}$'
     OR p_proof_version<>1 OR p_checked_at IS NULL THEN
    RAISE EXCEPTION 'PUBLIC_SUPPORT_TRACK_INVALID' USING ERRCODE='22023';
  END IF;
  expected_digest:=substr(p_proof_digest,11);
  PERFORM app_public.public_verify_bind(
    'public-verification-support-track',p_request_id,NULL,p_reference_code,NULL,NULL,p_proof_digest
  );
  SELECT t.id,t."incidentId",t."referenceCode",t.status::text AS status,t.priority::text AS priority,
         t."updatedAt",t."slaDueAt"
    INTO ticket
    FROM public."SupportTicket" t
   WHERE t."referenceCode"=p_reference_code
     AND t."customerEmail" IS NOT NULL
     AND encode(sha256(convert_to(lower(t."customerEmail"),'UTF8')),'hex')=expected_digest;
  IF ticket.id IS NULL THEN
    RETURN QUERY SELECT r."referenceCode",r.status,NULL::text,r."updatedAt",NULL::text,NULL::timestamp
      FROM public."SupportIssueReport" r
     WHERE r."referenceCode"=p_reference_code AND r."reporterUserId" IS NULL
       AND r."publicEmail" IS NOT NULL
       AND encode(sha256(convert_to(lower(r."publicEmail"),'UTF8')),'hex')=expected_digest;
    RETURN;
  END IF;
  PERFORM set_config('app.public_verification_target_id',ticket."incidentId",true);
  SELECT h."currentStage"::text AS stage,h."slaDueAt"
    INTO handoff
    FROM public."IncidentHandoff" h
   WHERE h."incidentId"=ticket."incidentId";
  RETURN QUERY SELECT ticket."referenceCode",ticket.status,ticket.priority,ticket."updatedAt",
    handoff.stage,coalesce(handoff."slaDueAt",ticket."slaDueAt");
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_public.write_verification_session(p_session_id text, p_session_proof_hash text, p_customer_capability text, p_operation text, p_payload jsonb, p_checked_at timestamp without time zone, p_request_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE s record; intake_id text; customer record;
BEGIN
  IF p_operation NOT IN ('INTAKE','REVEAL') THEN
    RAISE EXCEPTION 'PUBLIC_VERIFICATION_SESSION_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO customer FROM app_public.require_customer_auth_session(
    p_customer_capability,p_checked_at,p_request_id,'customer-verification-session-write'
  );
  PERFORM app_public.public_verify_bind(
    'public-verification-session-write',p_request_id,NULL,NULL,NULL,p_session_id,NULL
  );
  SELECT cs.id,cs."customerUserId",cs."expiresAt",cs."proofBindingTokenHash",cs."proofBindingExpiresAt"
  INTO s
  FROM public."CustomerVerificationSession" cs WHERE cs.id=p_session_id FOR UPDATE;
  IF s.id IS NULL OR s."expiresAt"<=p_checked_at OR s."proofBindingExpiresAt"<=p_checked_at
     OR s."proofBindingTokenHash"<>p_session_proof_hash
     OR (s."customerUserId" IS NOT NULL AND s."customerUserId"<>customer."customerUserId") THEN
    RAISE EXCEPTION 'PUBLIC_VERIFICATION_SESSION_INVALID' USING ERRCODE='42501';
  END IF;
  IF p_operation='INTAKE' THEN
    IF p_payload->>'purchaseChannel' NOT IN ('online','offline','gifted','unknown')
       OR p_payload->>'scanReason' NOT IN ('routine_check','new_seller','pricing_concern','packaging_concern','authenticity_concern')
       OR p_payload->>'ownershipIntent' NOT IN ('verify_only','claim_ownership','report_concern','contact_support')
       OR length(coalesce(p_payload->>'notes',''))>2000 THEN
      RAISE EXCEPTION 'PUBLIC_VERIFICATION_INTAKE_INVALID' USING ERRCODE='22023';
    END IF;
    SELECT i.id INTO intake_id FROM public."CustomerTrustIntake" i WHERE i."sessionId"=s.id;
    IF intake_id IS NULL THEN
      intake_id:=gen_random_uuid()::text;
      INSERT INTO public."CustomerTrustIntake"(
        id,"sessionId","customerUserId","customerEmail","purchaseChannel","sourceCategory",
        "platformName","sellerName","listingUrl","orderReference","storeName","purchaseCity",
        "purchaseCountry","purchaseDate","packagingState","packagingConcern","scanReason",
        "ownershipIntent",notes,answers,"createdAt","updatedAt"
      ) VALUES (
        intake_id,s.id,customer."customerUserId",customer."customerEmail",p_payload->>'purchaseChannel',
        nullif(p_payload->>'sourceCategory',''),nullif(p_payload->>'platformName',''),
        nullif(p_payload->>'sellerName',''),nullif(p_payload->>'listingUrl',''),
        nullif(p_payload->>'orderReference',''),nullif(p_payload->>'storeName',''),
        nullif(p_payload->>'purchaseCity',''),nullif(p_payload->>'purchaseCountry',''),
        CASE WHEN nullif(p_payload->>'purchaseDate','') IS NULL THEN NULL ELSE (p_payload->>'purchaseDate')::timestamp END,
        nullif(p_payload->>'packagingState',''),nullif(p_payload->>'packagingConcern',''),
        p_payload->>'scanReason',p_payload->>'ownershipIntent',nullif(p_payload->>'notes',''),
        p_payload,p_checked_at,p_checked_at
      );
    ELSE
      UPDATE public."CustomerTrustIntake" SET
        "customerUserId"=customer."customerUserId","customerEmail"=customer."customerEmail",
        "purchaseChannel"=p_payload->>'purchaseChannel',"sourceCategory"=nullif(p_payload->>'sourceCategory',''),
        "platformName"=nullif(p_payload->>'platformName',''),"sellerName"=nullif(p_payload->>'sellerName',''),
        "listingUrl"=nullif(p_payload->>'listingUrl',''),"orderReference"=nullif(p_payload->>'orderReference',''),
        "storeName"=nullif(p_payload->>'storeName',''),"purchaseCity"=nullif(p_payload->>'purchaseCity',''),
        "purchaseCountry"=nullif(p_payload->>'purchaseCountry',''),
        "purchaseDate"=CASE WHEN nullif(p_payload->>'purchaseDate','') IS NULL THEN NULL ELSE (p_payload->>'purchaseDate')::timestamp END,
        "packagingState"=nullif(p_payload->>'packagingState',''),
        "packagingConcern"=nullif(p_payload->>'packagingConcern',''),
        "scanReason"=p_payload->>'scanReason',"ownershipIntent"=p_payload->>'ownershipIntent',
        notes=nullif(p_payload->>'notes',''),answers=p_payload,"updatedAt"=p_checked_at
      WHERE id=intake_id;
    END IF;
    UPDATE public."CustomerVerificationSession" SET "authState"='VERIFIED',
      "customerUserId"=customer."customerUserId","customerEmail"=customer."customerEmail",
      "intakeCompletedAt"=coalesce("intakeCompletedAt",p_checked_at),"updatedAt"=p_checked_at
    WHERE id=s.id;
    PERFORM app_public.public_verify_write_evidence(
      'VERIFY_CUSTOMER_INTAKE_SUBMITTED','CustomerVerificationSession',s.id,NULL,
      jsonb_build_object('customerUserId',customer."customerUserId",'purchaseChannel',p_payload->>'purchaseChannel',
        'scanReason',p_payload->>'scanReason','ownershipIntent',p_payload->>'ownershipIntent'),p_checked_at,p_request_id
    );
    RETURN jsonb_build_object('intakeSaved',true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public."CustomerTrustIntake" WHERE "sessionId"=s.id) THEN
    RAISE EXCEPTION 'PUBLIC_VERIFICATION_INTAKE_REQUIRED' USING ERRCODE='22023';
  END IF;
  UPDATE public."CustomerVerificationSession" SET "authState"='VERIFIED',
    "customerUserId"=customer."customerUserId","customerEmail"=customer."customerEmail",
    "revealedAt"=coalesce("revealedAt",p_checked_at),"updatedAt"=p_checked_at WHERE id=s.id;
  PERFORM app_public.public_verify_write_evidence(
    'VERIFY_CUSTOMER_RESULT_REVEALED','CustomerVerificationSession',s.id,NULL,
    jsonb_build_object('customerUserId',customer."customerUserId"),p_checked_at,p_request_id
  );
  RETURN jsonb_build_object('revealed',true,'sessionId',s.id);
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_complete_incident_email_delivery(p_delivery_id text, p_idempotency_key text, p_provider_message_id text, p_email_error_code text, p_status text, p_smtp_config_source text, p_used_from text, p_completed_at timestamp without time zone)
 RETURNS TABLE("communicationId" text, "eventId" text, "auditLogId" text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE delivery record;
DECLARE idem record;
DECLARE event_id text := gen_random_uuid()::text;
DECLARE audit_id text := gen_random_uuid()::text;
DECLARE delivery_licensee_id text;
BEGIN
  SELECT * INTO actor
  FROM app_rls.b03_require_authenticated_actor(current_setting('app.request_id', true));
  IF p_status NOT IN ('QUEUED','SENT','FAILED')
     OR p_idempotency_key !~ '^[0-9a-f]{64}$'
     OR p_completed_at IS NULL OR abs(extract(epoch FROM (p_completed_at-(clock_timestamp() AT TIME ZONE 'UTC'))))>300 THEN
    RAISE EXCEPTION 'B03_INCIDENT_EMAIL_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.b03_operation','incident-email-complete',true);
  PERFORM set_config('app.b03_delivery_id',p_delivery_id,true);
  SELECT k.id,k.scope,k."responsePayload",k."completedAt"
    INTO idem FROM public."ActionIdempotencyKey" k
  WHERE k."keyHash"=p_idempotency_key AND k.action='b03-incident-email' FOR UPDATE;
  IF NOT FOUND OR p_delivery_id IS DISTINCT FROM (idem."responsePayload"->>'deliveryId') THEN
    RAISE EXCEPTION 'B03_INCIDENT_EMAIL_CLAIM_REQUIRED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_incident_id',idem.scope,true);
  SELECT i."licenseeId" INTO delivery_licensee_id
  FROM public."Incident" i WHERE i.id=idem.scope;
  IF NOT FOUND OR (actor.role='LICENSEE_ADMIN' AND actor.licensee_id IS DISTINCT FROM delivery_licensee_id)
     OR (actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
       SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=delivery_licensee_id
     )) THEN
    RAISE EXCEPTION 'B03_INCIDENT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  IF idem."completedAt" IS NOT NULL THEN
    RETURN QUERY SELECT idem."responsePayload"->>'deliveryId',
      idem."responsePayload"->>'eventId',idem."responsePayload"->>'auditLogId';
    RETURN;
  END IF;
  PERFORM set_config('app.b03_licensee_id',coalesce(delivery_licensee_id,''),true);
  SELECT c.id,c."incidentId",c."attemptedFrom",c."replyTo"
    INTO delivery FROM public."IncidentCommunication" c
  WHERE c.id=p_delivery_id AND c."incidentId"=idem.scope FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'B03_INCIDENT_EMAIL_CLAIM_REQUIRED' USING ERRCODE='42501'; END IF;
  UPDATE public."IncidentCommunication" c SET
    "providerMessageId"=p_provider_message_id,"errorMessage"=p_email_error_code,
    "usedFrom"=p_used_from,status=p_status::public."IncidentCommStatus"
  WHERE c.id=p_delivery_id;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload")
  VALUES (
    event_id,delivery."incidentId",'ADMIN',actor.user_id,'EMAIL_SENT',
    jsonb_build_object('delivered',p_status='SENT','providerMessageId',p_provider_message_id,
      'emailErrorCode',p_email_error_code,'smtpConfigSource',p_smtp_config_source)
  );
  INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details)
  SELECT audit_id,actor.user_id,actor.organization_id,i."licenseeId",'INCIDENT_EMAIL_SENT',
    'Incident',i.id,jsonb_build_object('status',p_status,'delivered',p_status='SENT',
      'providerMessageId',p_provider_message_id,'emailErrorCode',p_email_error_code,
      'smtpConfigSource',p_smtp_config_source,'usedFrom',p_used_from)
  FROM public."Incident" i WHERE i.id=delivery."incidentId";
  UPDATE public."ActionIdempotencyKey" k SET
    "statusCode"=CASE WHEN p_status='SENT' THEN 200 ELSE 502 END,
    "responsePayload"=jsonb_build_object(
      'deliveryId',p_delivery_id,'eventId',event_id,'auditLogId',audit_id,
      'providerMessageId',p_provider_message_id,'emailErrorCode',p_email_error_code,
      'attemptedFrom',delivery."attemptedFrom",'usedFrom',p_used_from,'replyTo',delivery."replyTo"
    ),
    "completedAt"=p_completed_at
  WHERE k.id=idem.id;
  RETURN QUERY SELECT p_delivery_id,event_id,audit_id;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_create_role_notifications(p_audience text, p_title text, p_body text, p_type text, p_licensee_id text, p_organization_id text, p_incident_id text, p_data jsonb, p_channels text[], p_request_id text)
 RETURNS TABLE("notificationId" text, "userId" text, "userEmail" text, "userRole" text, "userLicenseeId" text, "userOrganizationId" text, channel text, "writeResult" jsonb, "sideEffectRequired" boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE channel_value text;
DECLARE recipient record;
DECLARE notification_id text;
DECLARE audience_roles text[];
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_audience NOT IN ('SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER','ALL')
     OR p_title IS NULL OR length(p_title) NOT BETWEEN 1 AND 255
     OR p_body IS NULL OR length(p_body) NOT BETWEEN 1 AND 10000
     OR p_type IS NULL OR length(p_type) NOT BETWEEN 1 AND 128
     OR p_channels IS NULL OR cardinality(p_channels) NOT BETWEEN 1 AND 2
     OR EXISTS (SELECT 1 FROM unnest(p_channels) c WHERE c NOT IN ('WEB','EMAIL'))
     OR cardinality(p_channels)<>(SELECT count(DISTINCT c) FROM unnest(p_channels) c)
     OR octet_length(coalesce(p_data,'null'::jsonb)::text)>65536 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,p_organization_id);
  IF actor.role='LICENSEE_ADMIN' AND p_audience NOT IN ('LICENSEE_ADMIN','ALL') THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_AUDIENCE_DENIED' USING ERRCODE='42501';
  END IF;
  IF actor.role='MANUFACTURER_ADMIN' AND p_audience NOT IN ('MANUFACTURER','ALL') THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_AUDIENCE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_incident_id',coalesce(p_incident_id,''),true);
  IF p_incident_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public."Incident" i
    WHERE i.id=p_incident_id AND (p_licensee_id IS NULL OR i."licenseeId"=p_licensee_id)
  ) THEN
    RAISE EXCEPTION 'B03_INCIDENT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;

  audience_roles := CASE p_audience
    WHEN 'SUPER_ADMIN' THEN ARRAY['SUPER_ADMIN','PLATFORM_SUPER_ADMIN']
    WHEN 'LICENSEE_ADMIN' THEN ARRAY['LICENSEE_ADMIN']
    WHEN 'MANUFACTURER' THEN ARRAY['MANUFACTURER_ADMIN']
    ELSE ARRAY['SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN']
  END;
  PERFORM set_config('app.b03_operation','notification-write',true);

  FOR recipient IN
    SELECT u.id,u.email,u.role::text AS role,u."licenseeId",u."orgId"
    FROM public."User" u
    WHERE u.role::text=ANY(audience_roles)
      AND u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL
      AND (p_licensee_id IS NULL OR u."licenseeId"=p_licensee_id OR (
        u.role='MANUFACTURER_ADMIN' AND EXISTS (
          SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=u.id AND ml."licenseeId"=p_licensee_id
        )
      ))
      AND (p_organization_id IS NULL OR u."orgId"=p_organization_id)
    ORDER BY u.id
  LOOP
    PERFORM set_config('app.b03_target_user_id',recipient.id,true);
    FOREACH channel_value IN ARRAY p_channels LOOP
      notification_id:=gen_random_uuid()::text;
      INSERT INTO public."Notification"(
        id,"userId","orgId","licenseeId","incidentId",audience,channel,type,title,body,data,"updatedAt"
      ) VALUES (
        notification_id,recipient.id,coalesce(p_organization_id,recipient."orgId"),
        coalesce(p_licensee_id,recipient."licenseeId"),p_incident_id,
        p_audience::public."NotificationAudience",channel_value::public."NotificationChannel",
        p_type,p_title,p_body,p_data,clock_timestamp()
      );
      RETURN QUERY SELECT notification_id,recipient.id::text,recipient.email::text,recipient.role,
        recipient."licenseeId"::text,recipient."orgId"::text,channel_value,
        jsonb_build_object('count',1),true;
    END LOOP;
  END LOOP;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.b03_mark_all_notifications_read(p_user_id text, p_read_at timestamp without time zone, p_request_id text)
 RETURNS TABLE(count integer)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
DECLARE changed integer;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_user_id IS DISTINCT FROM actor.user_id OR p_read_at IS NULL
     OR abs(extract(epoch FROM (p_read_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_READ_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','notification-read-all',true);
  UPDATE public."Notification" n
  SET "readAt"=p_read_at,"updatedAt"=clock_timestamp()
  WHERE n."userId"=actor.user_id AND n.channel='WEB' AND n."readAt" IS NULL;
  GET DIAGNOSTICS changed=ROW_COUNT;
  RETURN QUERY SELECT changed;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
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
  WITH inventory AS (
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
  ), classified AS (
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
    FROM inventory
  )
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
  LEFT JOIN classified ON classified."batchId"=ids.id
  GROUP BY ids.id;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c02_audit_trace_actor_valid(target_licensee_id text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  target_org_id text;
  actor_id text := current_setting('app.user_id', true);
  actor_role text := current_setting('app.role', true);
  actor_org_id text := NULLIF(current_setting('app.organization_id', true), '');
  actor_licensee_id text := NULLIF(current_setting('app.licensee_id', true), '');
  actor_manufacturer_id text := NULLIF(current_setting('app.manufacturer_id', true), '');
  assurance text := current_setting('app.auth_assurance', true);
  purpose_code text := current_setting('app.purpose', true);
BEGIN
  IF actor_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR current_setting('app.request_id', true) !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR target_licensee_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR actor_licensee_id IS DISTINCT FROM target_licensee_id
     OR purpose_code NOT IN (
       'platform-audit-log-read', 'audit-log-read',
       'platform-audit-csv-export', 'tenant-audit-csv-export', 'manufacturer-audit-csv-export',
       'platform-fraud-report-read',
       'platform-trace-timeline-read', 'tenant-trace-timeline-read', 'manufacturer-trace-timeline-read'
     ) THEN
    RETURN false;
  END IF;

  SELECT u.id, u.role::text AS role, u."orgId", u."licenseeId"
    INTO actor
    FROM public."User" u
   WHERE u.id = actor_id
     AND u.role::text = actor_role
     AND u."isActive"
     AND u.status = 'ACTIVE'::public."UserStatus"
     AND u."deletedAt" IS NULL
     AND u."disabledAt" IS NULL;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT l."orgId" INTO target_org_id
    FROM public."Licensee" l
    JOIN public."Organization" o ON o.id = l."orgId"
   WHERE l.id = target_licensee_id
     AND l."isActive"
     AND l."suspendedAt" IS NULL
     AND o."isActive";
  IF NOT FOUND THEN RETURN false; END IF;

  IF actor_role IN ('SUPER_ADMIN', 'PLATFORM_SUPER_ADMIN') THEN
    RETURN assurance = 'mfa-verified'
       AND actor."orgId" IS NULL
       AND actor."licenseeId" IS NULL
       AND actor_org_id IS NULL
       AND actor_manufacturer_id IS NULL;
  END IF;

  IF actor_role = 'LICENSEE_ADMIN' THEN
    RETURN assurance IN ('password-verified', 'mfa-verified', 'step-up-verified')
       AND actor."licenseeId" = target_licensee_id
       AND actor."orgId" = target_org_id
       AND actor_org_id = target_org_id
       AND actor_manufacturer_id IS NULL
       AND (purpose_code <> 'audit-log-read' OR assurance IN ('password-verified', 'mfa-verified', 'step-up-verified'));
  END IF;

  IF actor_role IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER') THEN
    RETURN assurance IN ('password-verified', 'mfa-verified', 'step-up-verified')
       AND actor_manufacturer_id = actor_id
       AND EXISTS (
         SELECT 1
           FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId" = actor_id
            AND ml."licenseeId" = target_licensee_id
       );
  END IF;

  RETURN false;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c02_respond_fraud_report(report_id text, response_status text, requested_message text, notify_customer boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  report record;
  target_org_id text;
  response_id text := gen_random_uuid()::text;
  normalized_code text;
  recipient_email text;
  response_message text;
  delivery jsonb;
  response_details jsonb;
BEGIN
  IF NOT app_rls.c02_audit_trace_session_valid()
     OR current_setting('app.purpose', true) <> 'platform-fraud-report-response'
     OR current_setting('app.auth_assurance', true) <> 'mfa-verified'
     OR current_setting('app.request_id', true) !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR report_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR response_status NOT IN ('REVIEWED', 'RESOLVED', 'DISMISSED') THEN
    RAISE EXCEPTION 'SESSION_C_INVALID_CONTEXT';
  END IF;

  SELECT u.id, u.role::text AS role
    INTO actor
    FROM public."User" u
   WHERE u.id = current_setting('app.user_id', true)
     AND u.role::text = current_setting('app.role', true)
     AND u.role IN ('SUPER_ADMIN', 'PLATFORM_SUPER_ADMIN')
     AND u."orgId" IS NULL
     AND u."licenseeId" IS NULL
     AND u."isActive"
     AND u.status = 'ACTIVE'::public."UserStatus"
     AND u."deletedAt" IS NULL
     AND u."disabledAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_DISABLED_OR_STALE_ACTOR'; END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(report_id, 0));
  PERFORM set_config('app.c02_fraud_report_id',report_id,true);
  SELECT a.id, a."licenseeId", a."entityId", a.details
    INTO report
    FROM public."AuditLog" a
   WHERE a.id = report_id
     AND a.action = 'CUSTOMER_FRAUD_REPORT'
     AND a."licenseeId" IS NOT NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_FRAUD_REPORT_NOT_FOUND'; END IF;
  PERFORM set_config('app.licensee_id',report."licenseeId",true);

  SELECT l."orgId" INTO target_org_id
    FROM public."Licensee" l
    JOIN public."Organization" o ON o.id = l."orgId"
   WHERE l.id = report."licenseeId"
     AND l."isActive"
     AND l."suspendedAt" IS NULL
     AND o."isActive";
  IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_FRAUD_REPORT_NOT_FOUND'; END IF;

  normalized_code := COALESCE(NULLIF(report.details->>'code', ''), NULLIF(report."entityId", ''), 'UNKNOWN');
  recipient_email := NULLIF(btrim(report.details->>'contactEmail'), '');
  response_message := NULLIF(btrim(requested_message), '');
  IF response_message IS NULL THEN
    response_message := CASE response_status
      WHEN 'RESOLVED' THEN 'Thanks for reporting code ' || normalized_code || '. Our security team reviewed it and completed corrective action.'
      WHEN 'DISMISSED' THEN 'Thanks for reporting code ' || normalized_code || '. We reviewed the case and found no actionable fraud signal from current evidence.'
      ELSE 'Thanks for reporting code ' || normalized_code || '. Our security team has started investigating your report.'
    END;
  END IF;
  response_message := left(response_message, 1000);
  delivery := jsonb_build_object(
    'attempted', notify_customer,
    'delivered', notify_customer AND recipient_email IS NOT NULL,
    'transport', CASE WHEN notify_customer THEN 'simulated' ELSE 'none' END,
    'recipientEmail', CASE WHEN notify_customer THEN recipient_email ELSE NULL END,
    'reason', CASE WHEN notify_customer AND recipient_email IS NULL THEN 'Customer did not provide a contact email in the report.' ELSE NULL END,
    'deliveredAt', CASE WHEN notify_customer AND recipient_email IS NOT NULL THEN transaction_timestamp() ELSE NULL END
  );
  response_details := jsonb_build_object(
    'reportId', report.id,
    'status', response_status,
    'message', response_message,
    'notifyCustomer', notify_customer,
    'recipientEmail', recipient_email,
    'delivery', delivery,
    'sourceCode', normalized_code,
    'respondedAt', transaction_timestamp(),
    'requestId', current_setting('app.request_id', true),
    'purposeCode', current_setting('app.purpose', true)
  );

  INSERT INTO public."AuditLog"
    (id, "userId", "orgId", "licenseeId", action, "entityType", "entityId", details)
  VALUES
    (response_id, actor.id, target_org_id, report."licenseeId", 'CUSTOMER_FRAUD_REPORT_RESPONSE', 'FraudReport', report.id, response_details);
  INSERT INTO public."SecurityEventOutbox" (id, "eventType", payload, "updatedAt")
  VALUES (
    gen_random_uuid()::text,
    'AUDIT_LOG',
    jsonb_build_object(
      'id', response_id,
      'action', 'CUSTOMER_FRAUD_REPORT_RESPONSE',
      'entityType', 'FraudReport',
      'entityId', report.id,
      'userId', actor.id,
      'orgId', target_org_id,
      'licenseeId', report."licenseeId",
      'details', response_details,
      'createdAt', transaction_timestamp()
    ),
    transaction_timestamp()
  );

  RETURN jsonb_build_object(
    'responseId', response_id,
    'reportId', report.id,
    'status', response_status,
    'message', response_message,
    'notifyCustomer', notify_customer,
    'delivery', delivery
  );
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_build_incident_evidence_audit_snapshot(incident_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record;
BEGIN
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,current_setting('app.purpose',true),'mfa-verified');
  RETURN (SELECT to_jsonb(i) FROM (
      SELECT incident.id,incident."qrCodeId",incident."qrCodeValue",incident."scanEventId",incident."licenseeId",
        incident."reportedBy",incident."customerName",incident."customerEmail",incident."customerPhone",
        incident."customerCountry",incident."preferredContactMethod",incident."consentToContact",
        incident."incidentType",incident.severity,incident."severityOverridden",incident.description,
        incident.photos,incident."purchasePlace",to_char(incident."purchaseDate",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "purchaseDate",incident."productBatchNo",
        incident."locationLat",incident."locationLng",incident."locationName",incident."locationCountry",
        incident."locationRegion",incident."locationCity",incident."ipHash",incident."userAgentHash",
        incident."deviceFingerprintHash",incident.status,incident.priority,incident."assignedToUserId",
        to_char(incident."slaDueAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "slaDueAt",incident.tags,incident."internalNotes",incident."resolutionSummary",
        incident."resolutionOutcome",to_char(incident."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "createdAt",to_char(incident."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "updatedAt"
      FROM public."Incident" incident WHERE incident.id=incident_id AND incident."licenseeId"=actor.licensee_id
    ) i)||jsonb_build_object(
    'evidenceFingerprints',coalesce((SELECT jsonb_agg(to_jsonb(fingerprint_row) ORDER BY fingerprint_row."createdAt",fingerprint_row.id)
      FROM (SELECT f.id,f."incidentEvidenceId",f."incidentId",f.sha256,f."fileSize",f."mimeType",f.ext,f."duplicateCount",
        f."seenInOtherIncidents",f."riskScore",f.checks,to_char(f."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "createdAt"
        FROM public."IncidentEvidenceFingerprint" f JOIN public."IncidentEvidence" e ON e.id=f."incidentEvidenceId"
        WHERE f."incidentId"=incident_id AND e."incidentId"=incident_id) fingerprint_row),'[]'::jsonb),
    'evidence',COALESCE((SELECT jsonb_agg(to_jsonb(e)||jsonb_build_object('createdAt',to_char(e."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY e."createdAt",e.id) FROM (
      SELECT evidence.id,evidence."incidentId",evidence."fileUrl",evidence."storageKey",evidence."fileType",
        evidence."uploadedByUserId",evidence."uploadedBy",evidence."createdAt"
      FROM public."IncidentEvidence" evidence WHERE evidence."incidentId"=incident_id
    ) e),'[]'::jsonb),
    'events',COALESCE((SELECT jsonb_agg(to_jsonb(e)||jsonb_build_object('createdAt',to_char(e."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY e."createdAt",e.id) FROM (
      SELECT event.id,event."incidentId",event."actorType",event."actorUserId",event."eventType",
        event."eventPayload",event."createdAt"
      FROM public."IncidentEvent" event WHERE event."incidentId"=incident_id
    ) e),'[]'::jsonb)
  );
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_create_sensitive_action_approval(input jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; created record;
DECLARE action_key text := input->>'actionKey';
BEGIN
  SELECT * INTO actor FROM app_rls.c03_require_approval_actor('sensitive-action-approval-request');
  IF action_key IN ('QR_BLOCK','BATCH_BLOCK')
     AND current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    RAISE EXCEPTION 'C03_APPROVAL_DENIED' USING ERRCODE='42501';
  END IF;
  IF jsonb_typeof(input)<>'object'
     OR action_key NOT IN ('FEATURE_FLAG_UPSERT','RETENTION_POLICY_PATCH','RETENTION_APPLY','QR_BLOCK','BATCH_BLOCK','BATCH_RELEASE','PRINTER_GATEWAY_SECRET_ROTATION')
     OR jsonb_typeof(input->'payload')<>'object'
     OR octet_length((input->'payload')::text)>65536
     OR (input ? 'summary' AND input->'summary' IS NOT NULL AND jsonb_typeof(input->'summary')<>'object')
     OR length(COALESCE(input->>'entityType',''))>120
     OR length(COALESCE(input->>'entityId',''))>160 THEN
    RAISE EXCEPTION 'C03_APPROVAL_INVALID' USING ERRCODE='22023';
  END IF;
  INSERT INTO public."SensitiveActionApproval" (
    id,"actionKey",status,"requestedByUserId","licenseeId","entityType","entityId",
    payload,summary,"requestIpHash","requestUserAgentHash","expiresAt","updatedAt"
  ) VALUES (
    gen_random_uuid()::text,action_key,'PENDING',actor.user_id,actor.licensee_id,
    NULLIF(input->>'entityType',''),NULLIF(input->>'entityId',''),input->'payload',
    input->'summary',NULLIF(input->>'requestIpHash',''),NULLIF(input->>'requestUserAgentHash',''),
    transaction_timestamp()+interval '30 minutes',transaction_timestamp()
  ) RETURNING
    id,"actionKey",status,"requestedByUserId","reviewedByUserId","executedByUserId",
    "licenseeId","entityType","entityId",payload,summary,"expiresAt","createdAt","executedAt"
    INTO created;
  PERFORM app_rls.c03_governance_audit('SENSITIVE_ACTION_APPROVAL_REQUESTED','SensitiveActionApproval',created.id,
    jsonb_build_object('actionKey',action_key,'requestedByUserId',actor.user_id));
  RETURN to_jsonb(created);
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_get_incident_detail(incident_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; result jsonb;
DECLARE projection record;
DECLARE qr_batch_id text;
DECLARE scan_batch_id text;
DECLARE ir_read boolean:=current_setting('app.purpose',true)='ir-incident-detail';
BEGIN
  IF ir_read AND current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,current_setting('app.purpose',true));
  IF ir_read THEN
    SELECT i."qrCodeId",i."scanEventId",i."assignedToUserId" INTO STRICT projection
      FROM public."Incident" i WHERE i.id=incident_id AND i."licenseeId"=actor.licensee_id;
    PERFORM set_config('app.c03_ir_qr_id',coalesce(projection."qrCodeId",''),true),
            set_config('app.c03_ir_scan_id',coalesce(projection."scanEventId",''),true);
    SELECT q."batchId" INTO qr_batch_id FROM public."QRCode" q
      WHERE q.id=projection."qrCodeId" AND q."licenseeId"=actor.licensee_id;
    SELECT s."batchId" INTO scan_batch_id FROM public."QrScanLog" s
      WHERE s.id=projection."scanEventId" AND s."licenseeId"=actor.licensee_id;
    PERFORM set_config('app.c03_ir_qr_batch_id',coalesce(qr_batch_id,''),true),
            set_config('app.c03_ir_scan_batch_id',coalesce(scan_batch_id,''),true);
    PERFORM set_config('app.c03_ir_detail_user_ids',coalesce((
      SELECT string_agg(DISTINCT id,',') FROM (
        SELECT projection."assignedToUserId" AS id
        UNION ALL SELECT e."actorUserId" FROM public."IncidentEvent" e WHERE e."incidentId"=incident_id
        UNION ALL SELECT b."manufacturerId" FROM public."Batch" b
          WHERE b."licenseeId"=actor.licensee_id AND b.id IN (qr_batch_id,scan_batch_id)
      ) AS users
    ),''),true);
  END IF;
  -- Prisma DateTime columns store UTC timestamp(3). Preserve its explicit UTC JSON form.
  SELECT to_jsonb(i)||jsonb_build_object(
    'events',COALESCE((SELECT jsonb_agg(to_jsonb(e)||jsonb_build_object('createdAt',to_char(e."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY e."createdAt",e.id) FROM (
      SELECT event.id,event."incidentId",event."actorType",event."actorUserId",event."eventType",
        event."eventPayload",event."createdAt",
        CASE WHEN u.id IS NOT NULL THEN jsonb_build_object('id',u.id,'name',u.name,'email',u.email) END AS "actorUser"
      FROM public."IncidentEvent" event
      LEFT JOIN public."User" u ON ir_read AND u.id=event."actorUserId"
      WHERE event."incidentId"=i.id
    ) e),'[]'::jsonb),
    'communications',COALESCE((SELECT jsonb_agg(to_jsonb(c)||jsonb_build_object('createdAt',to_char(c."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY c."createdAt" DESC,c.id DESC) FROM (
      SELECT comm.id,comm."incidentId",comm.direction,comm.channel,comm."toAddress",comm.subject,
        comm."bodyPreview",comm."attemptedFrom",comm."usedFrom",comm."replyTo",comm."providerMessageId",
        comm."errorMessage",comm.status,comm."createdAt"
      FROM public."IncidentCommunication" comm WHERE comm."incidentId"=i.id
    ) c),'[]'::jsonb),
    'evidence',COALESCE((SELECT jsonb_agg(to_jsonb(v)||jsonb_build_object('createdAt',to_char(v."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) ORDER BY v."createdAt" DESC,v.id DESC) FROM (
      SELECT evidence.id,evidence."incidentId",evidence."fileUrl",evidence."storageKey",evidence."fileType",
        evidence."uploadedByUserId",evidence."uploadedBy",evidence."createdAt"
      FROM public."IncidentEvidence" evidence WHERE evidence."incidentId"=i.id
    ) v),'[]'::jsonb)
  ) INTO result FROM (
    SELECT incident.id,incident."qrCodeId",incident."qrCodeValue",incident."scanEventId",incident."licenseeId",
      incident."reportedBy",incident."customerName",incident."customerEmail",incident."customerPhone",
      incident."customerCountry",incident."preferredContactMethod",incident."consentToContact",
      incident."incidentType",incident.severity,incident."severityOverridden",incident.description,
      incident.photos,incident."purchasePlace",to_char(incident."purchaseDate",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "purchaseDate",incident."productBatchNo",
      incident."locationLat",incident."locationLng",incident."locationName",incident."locationCountry",
      incident."locationRegion",incident."locationCity",incident."ipHash",incident."userAgentHash",
      incident."deviceFingerprintHash",incident.status,incident.priority,incident."assignedToUserId",
      to_char(incident."slaDueAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "slaDueAt",incident.tags,incident."internalNotes",incident."resolutionSummary",
      incident."resolutionOutcome",to_char(incident."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "createdAt",to_char(incident."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "updatedAt"
    FROM public."Incident" incident
    WHERE incident.id=incident_id AND incident."licenseeId"=actor.licensee_id
  ) i;
  IF ir_read AND result IS NOT NULL THEN
    SELECT result||jsonb_build_object(
      'licensee',jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix,'supportEmail',l."supportEmail",'supportPhone',l."supportPhone"),
      'assignedToUser',CASE WHEN assignee.id IS NOT NULL THEN jsonb_build_object('id',assignee.id,'name',assignee.name,'email',assignee.email) END,
      'qrCode',CASE WHEN q.id IS NOT NULL THEN jsonb_build_object('id',q.id,'code',q.code,
        'underInvestigationAt',to_char(q."underInvestigationAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'underInvestigationReason',q."underInvestigationReason",
        'batch',CASE WHEN b.id IS NOT NULL THEN jsonb_build_object('id',b.id,'name',b.name,'suspendedAt',to_char(b."suspendedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          'suspendedReason',b."suspendedReason",'manufacturer',CASE WHEN maker.id IS NOT NULL THEN
            jsonb_build_object('id',maker.id,'name',maker.name,'email',maker.email) END) END) END,
      'scanEvent',CASE WHEN scan.id IS NOT NULL THEN jsonb_build_object(
        'id',scan.id,'scannedAt',to_char(scan."scannedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'locationCountry',scan."locationCountry",'locationCity',scan."locationCity",
        'batch',CASE WHEN sb.id IS NOT NULL THEN jsonb_build_object('id',sb.id,'name',sb.name,
          'manufacturer',CASE WHEN sm.id IS NOT NULL THEN jsonb_build_object('id',sm.id,'name',sm.name,'email',sm.email) END) END) END,
      'policyAlerts',coalesce((SELECT jsonb_agg(to_jsonb(alert_row) ORDER BY alert_row."createdAt" DESC,alert_row.id DESC) FROM (
        SELECT a.id,a."licenseeId",a."alertType",a.severity,a.message,a.score,a."policyRuleId",a."incidentId",a."batchId",
          a."qrCodeId",a."manufacturerId",to_char(a."acknowledgedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "acknowledgedAt",a."acknowledgedByUserId",a.details,to_char(a."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "createdAt"
        FROM public."PolicyAlert" a WHERE a."licenseeId"=i."licenseeId" AND a."incidentId"=i.id
        ORDER BY a."createdAt" DESC,a.id DESC LIMIT 25) alert_row),'[]'::jsonb),
      'customerTrustCredentials',coalesce((SELECT jsonb_agg(to_jsonb(trust_row) ORDER BY trust_row."updatedAt" DESC,trust_row.id DESC) FROM (
        SELECT c.id,c."qrCodeId",c."customerUserId",c."customerEmail",c."trustLevel",c."reviewState",c.source,c."reviewNote",
          c."reviewedByUserId",to_char(c."reviewedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "reviewedAt",to_char(c."revokedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "revokedAt",c."revokedReason",to_char(c."lastAssertionAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "lastAssertionAt",to_char(c."lastVerifiedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "lastVerifiedAt",
          to_char(c."claimedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "claimedAt",to_char(c."linkedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "linkedAt",to_char(c."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "createdAt",to_char(c."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS "updatedAt"
        FROM public."CustomerTrustCredential" c WHERE c."qrCodeId"=q.id) trust_row),'[]'::jsonb)
    ) INTO result
    FROM public."Incident" i
    JOIN public."Licensee" l ON l.id=i."licenseeId"
    LEFT JOIN public."User" assignee ON assignee.id=i."assignedToUserId"
    LEFT JOIN public."QRCode" q ON q.id=i."qrCodeId" AND q."licenseeId"=i."licenseeId"
    LEFT JOIN public."Batch" b ON b.id=q."batchId" AND b."licenseeId"=i."licenseeId"
    LEFT JOIN public."User" maker ON maker.id=b."manufacturerId"
    LEFT JOIN public."QrScanLog" scan ON scan.id=i."scanEventId" AND scan."licenseeId"=i."licenseeId"
    LEFT JOIN public."Batch" sb ON sb.id=scan."batchId" AND sb."licenseeId"=i."licenseeId"
    LEFT JOIN public."User" sm ON sm.id=sb."manufacturerId"
    WHERE i.id=incident_id AND i."licenseeId"=actor.licensee_id;
  END IF;
  RETURN result;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_list_incidents(filters jsonb, row_limit integer, row_offset integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; result jsonb; scope text;
DECLARE ir_list boolean:=current_setting('app.purpose',true)='ir-incident-list';
BEGIN
  IF jsonb_typeof(filters) IS DISTINCT FROM 'object' OR row_limit IS NULL OR row_limit NOT BETWEEN 1 AND 200
     OR row_offset IS NULL OR row_offset NOT BETWEEN 0 AND 20000
     OR EXISTS(SELECT 1 FROM jsonb_object_keys(filters) k WHERE k NOT IN ('status','severity','qr','search','dateFrom','dateTo','assignedTo')
       AND (NOT ir_list OR k NOT IN ('priority','licenseeId','manufacturerId'))) THEN
    RAISE EXCEPTION 'C03_INCIDENT_LIST_INVALID' USING ERRCODE='22023';
  END IF;
  IF ir_list THEN
    IF NOT app_rls.c03_session_valid() OR NOT EXISTS (
      SELECT 1 FROM app_rls.c03_revalidate_platform_actor_scope(
        '["SUPER_ADMIN","PLATFORM_SUPER_ADMIN"]'::jsonb,'password-verified','ir-incident-list'
      )
    ) THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
    scope:=nullif(filters->>'licenseeId','');
    PERFORM set_config('app.c03_licensee_id',coalesce(scope,''),true);
  ELSE
    SELECT * INTO actor FROM app_rls.c03_revalidate_actor_scope(
      current_setting('app.licensee_id',true),'["SUPER_ADMIN","PLATFORM_SUPER_ADMIN","LICENSEE_ADMIN","ORG_ADMIN"]'::jsonb,
      'password-verified','incident-list');
    IF NOT FOUND THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
    scope:=actor.licensee_id;
  END IF;
  WITH matched AS NOT MATERIALIZED (
    SELECT i.id,i."qrCodeId",i."qrCodeValue",i."scanEventId",i."licenseeId",i."reportedBy",
      i."customerName",i."customerEmail",i."customerPhone",i."customerCountry",i."preferredContactMethod",
      i."consentToContact",i."incidentType",i.severity,i."severityOverridden",i.description,i.photos,
      i."purchasePlace",i."purchaseDate",i."productBatchNo",i."locationLat",i."locationLng",
      i."locationName",i."locationCountry",i."locationRegion",i."locationCity",i."ipHash",
      i."userAgentHash",i."deviceFingerprintHash",i.status,i.priority,i."assignedToUserId",
      i."slaDueAt",i.tags,i."internalNotes",i."resolutionSummary",i."resolutionOutcome",
      i."createdAt",i."updatedAt"
    FROM public."Incident" i WHERE (scope IS NULL OR i."licenseeId"=scope)
      AND (NOT filters?'status' OR i.status::text=filters->>'status')
      AND (NOT filters?'severity' OR i.severity::text=filters->>'severity')
      AND (NOT filters?'priority' OR i.priority::text=filters->>'priority')
      AND (NOT filters?'assignedTo' OR i."assignedToUserId"=filters->>'assignedTo')
      AND (NOT filters?'qr' OR i."qrCodeValue" ILIKE '%'||(filters->>'qr')||'%')
      AND (
        (NOT filters?'search' AND NOT filters?'manufacturerId')
        OR (filters?'search' AND (i.description ILIKE '%'||(filters->>'search')||'%'
          OR i."qrCodeValue" ILIKE '%'||(filters->>'search')||'%'
          OR (ir_list AND (i."customerEmail" ILIKE '%'||(filters->>'search')||'%'
            OR i."customerPhone" ILIKE '%'||(filters->>'search')||'%' OR i."productBatchNo" ILIKE '%'||(filters->>'search')||'%'))))
        OR (filters?'manufacturerId' AND EXISTS (
          SELECT 1 FROM public."Batch" b WHERE b."licenseeId"=i."licenseeId" AND b."manufacturerId"=filters->>'manufacturerId'
            AND (EXISTS (SELECT 1 FROM public."QRCode" q WHERE q.id=i."qrCodeId" AND q."licenseeId"=i."licenseeId" AND q."batchId"=b.id)
              OR EXISTS (SELECT 1 FROM public."QrScanLog" s WHERE s.id=i."scanEventId" AND s."licenseeId"=i."licenseeId" AND s."batchId"=b.id))
        ))
      )
      AND (NOT filters?'dateFrom' OR i."createdAt">=((filters->>'dateFrom')::timestamptz AT TIME ZONE 'UTC'))
      AND (NOT filters?'dateTo' OR i."createdAt"<=((filters->>'dateTo')::timestamptz AT TIME ZONE 'UTC'))
  ), page AS MATERIALIZED (
    SELECT * FROM matched ORDER BY "createdAt" DESC,id DESC LIMIT row_limit OFFSET row_offset
  )
  SELECT jsonb_build_object(
    'rows',coalesce(jsonb_agg(to_jsonb(p)||jsonb_build_object(
      'createdAt',to_char(p."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'updatedAt',to_char(p."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'purchaseDate',to_char(p."purchaseDate",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'slaDueAt',to_char(p."slaDueAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))||CASE WHEN ir_list THEN jsonb_build_object(
      'licensee',CASE WHEN l.id IS NOT NULL THEN jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix) END,
      'assignedToUser',CASE WHEN u.id IS NOT NULL THEN jsonb_build_object('id',u.id,'name',u.name,'email',u.email) END,
      'qrCode',CASE WHEN q.id IS NOT NULL THEN jsonb_build_object('id',q.id,'code',q.code,'underInvestigationAt',to_char(q."underInvestigationAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) END,
      'latestDecision',CASE WHEN d.id IS NOT NULL THEN jsonb_build_object('decisionId',d.id,'outcome',d.outcome,'riskBand',d."riskBand",
        'proofTier',d."proofTier",'customerTrustReviewState',coalesce(trust."reviewState"::text,'UNREVIEWED')) END
    ) ELSE '{}'::jsonb END ORDER BY p."createdAt" DESC,p.id DESC),'[]'::jsonb),
    'total',(SELECT count(*) FROM matched)
  ) INTO result
  FROM page p
  LEFT JOIN public."Licensee" l ON ir_list AND l.id=p."licenseeId"
  LEFT JOIN public."User" u ON ir_list AND u.id=p."assignedToUserId"
  LEFT JOIN public."QRCode" q ON ir_list AND q.id=p."qrCodeId" AND q."licenseeId"=p."licenseeId"
  LEFT JOIN LATERAL (
    SELECT d.id,d.outcome,d."riskBand",d."proofTier" FROM public."VerificationDecision" d
    WHERE ir_list AND d."qrCodeId"=q.id AND d."licenseeId"=p."licenseeId"
    ORDER BY d."createdAt" DESC,d.id DESC LIMIT 1
  ) d ON true
  LEFT JOIN LATERAL (
    SELECT c."reviewState" FROM public."CustomerTrustCredential" c
    WHERE ir_list AND d.id IS NOT NULL AND c."qrCodeId"=q.id
    ORDER BY c."updatedAt" DESC,c.id DESC LIMIT 1
  ) trust ON true;
  RETURN result;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_patch_incident(incident_id text, patch jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; changed text[]; updated record; prior record;
DECLARE purpose text:=current_setting('app.purpose',true);
DECLARE ir_update boolean:=purpose='ir-incident-update';
BEGIN
  IF jsonb_typeof(patch)<>'object' OR patch='{}'::jsonb OR EXISTS(SELECT 1 FROM jsonb_object_keys(patch) k
    WHERE k NOT IN ('status','assignedToUserId','internalNotes','tags','severity','priority','resolutionSummary','resolutionOutcome')) THEN
    RAISE EXCEPTION 'C03_INCIDENT_PATCH_INVALID' USING ERRCODE='22023';
  END IF;
  IF purpose NOT IN ('incident-update','ir-incident-update') OR (ir_update AND
     current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) THEN
    RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,purpose,'mfa-verified');
  SELECT status,"assignedToUserId","internalNotes",tags,severity,priority,"resolutionSummary","resolutionOutcome"
    INTO prior FROM public."Incident" WHERE id=incident_id AND "licenseeId"=actor.licensee_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
  IF ir_update THEN
    PERFORM set_config('app.licensee_id',actor.licensee_id,true);
    SELECT coalesce(jsonb_object_agg(k,v),'{}'::jsonb) INTO patch
    FROM jsonb_each(patch) input(k,v)
    WHERE coalesce(to_jsonb(prior)->k,'null'::jsonb) IS DISTINCT FROM
      CASE WHEN k IN ('internalNotes','resolutionSummary') AND v='""'::jsonb THEN 'null'::jsonb ELSE v END;
    IF patch='{}'::jsonb THEN
      RETURN jsonb_build_object('incident',app_rls.c03_get_incident_detail(incident_id),'changedFields',jsonb_build_array());
    END IF;
  END IF;
  UPDATE public."Incident" i SET
    status=CASE WHEN patch?'status' THEN (patch->>'status')::public."IncidentStatus" ELSE i.status END,
    "assignedToUserId"=CASE WHEN patch?'assignedToUserId' THEN NULLIF(patch->>'assignedToUserId','') ELSE i."assignedToUserId" END,
    "internalNotes"=CASE WHEN patch?'internalNotes' THEN NULLIF(patch->>'internalNotes','') ELSE i."internalNotes" END,
    tags=CASE WHEN patch?'tags' THEN ARRAY(SELECT jsonb_array_elements_text(patch->'tags')) ELSE i.tags END,
    severity=CASE WHEN patch?'severity' THEN (patch->>'severity')::public."IncidentSeverity" ELSE i.severity END,
    "slaDueAt"=CASE WHEN ir_update AND patch?'severity' THEN
        (transaction_timestamp() AT TIME ZONE 'UTC')+make_interval(hours=>CASE patch->>'severity'
          WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 24 WHEN 'LOW' THEN 168 ELSE 72 END)
        ELSE i."slaDueAt" END,
    "severityOverridden"=CASE WHEN patch?'severity' THEN true ELSE i."severityOverridden" END,
    priority=CASE WHEN patch?'priority' THEN (patch->>'priority')::public."IncidentPriority" ELSE i.priority END,
    "resolutionSummary"=CASE WHEN patch?'resolutionSummary' THEN NULLIF(patch->>'resolutionSummary','') ELSE i."resolutionSummary" END,
    "resolutionOutcome"=CASE WHEN patch?'resolutionOutcome' THEN NULLIF(patch->>'resolutionOutcome','')::public."IncidentResolutionOutcome" ELSE i."resolutionOutcome" END,
    "updatedAt"=(transaction_timestamp() AT TIME ZONE 'UTC')
   WHERE i.id=incident_id
   RETURNING id,"qrCodeId","qrCodeValue","scanEventId","licenseeId","reportedBy","customerName",
     "customerEmail","customerPhone","customerCountry","preferredContactMethod","consentToContact",
     "incidentType",severity,"severityOverridden",description,photos,"purchasePlace","purchaseDate",
     "productBatchNo","locationLat","locationLng","locationName","locationCountry","locationRegion",
     "locationCity","ipHash","userAgentHash","deviceFingerprintHash",status,priority,"assignedToUserId",
     "slaDueAt",tags,"internalNotes","resolutionSummary","resolutionOutcome","createdAt","updatedAt"
   INTO updated;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
  SELECT array_agg(k) INTO changed FROM jsonb_object_keys(patch) k;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload","createdAt")
  VALUES(gen_random_uuid()::text,incident_id,'ADMIN',actor.user_id,'UPDATED_FIELDS',jsonb_build_object('changedFields',changed),transaction_timestamp() AT TIME ZONE 'UTC');
  IF ir_update THEN
    IF patch?'status' THEN
      INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload","createdAt")
      VALUES(gen_random_uuid()::text,incident_id,'ADMIN',actor.user_id,'STATUS_CHANGED',
        jsonb_build_object('from',prior.status,'to',updated.status),transaction_timestamp() AT TIME ZONE 'UTC');
    END IF;
    IF patch?'assignedToUserId' THEN
      INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload","createdAt")
      VALUES(gen_random_uuid()::text,incident_id,'ADMIN',actor.user_id,'ASSIGNED',
        jsonb_build_object('from',prior."assignedToUserId",'to',updated."assignedToUserId"),transaction_timestamp() AT TIME ZONE 'UTC');
    END IF;
    PERFORM app_rls.c03_sync_ir_incident_workflow(incident_id);
  END IF;
  RETURN jsonb_build_object('incident',to_jsonb(updated)||jsonb_build_object(
      'createdAt',to_char(updated."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'updatedAt',to_char(updated."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'purchaseDate',to_char(updated."purchaseDate",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'slaDueAt',to_char(updated."slaDueAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),'changedFields',to_jsonb(changed));
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_policy_context_valid()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  SELECT current_setting('app.purpose', true) LIKE 'incident-response-policy-%'
     AND (
       EXISTS (
       SELECT 1
         FROM public."User" actor
         JOIN public."Licensee" licensee ON licensee.id = current_setting('app.licensee_id', true)
         JOIN public."Organization" organization ON organization.id = licensee."orgId"
        WHERE actor.id = current_setting('app.user_id', true)
          AND actor.role::text = current_setting('app.role', true)
          AND actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          AND actor."orgId" IS NULL AND actor."licenseeId" IS NULL
          AND actor."isActive" AND actor.status = 'ACTIVE'::public."UserStatus"
          AND actor."deletedAt" IS NULL AND actor."disabledAt" IS NULL
          AND licensee."isActive" AND licensee."suspendedAt" IS NULL AND organization."isActive"
          AND (current_setting('app.organization_id', true) = organization.id OR
          (nullif(current_setting('app.organization_id', true),'') IS NULL
           AND current_setting('app.c03_licensee_id',true)=licensee.id
           AND app_rls.c03_session_valid()))
          AND current_setting('app.auth_assurance', true) IN ('mfa-verified','step-up-verified')
       )
       OR EXISTS (
         SELECT 1 FROM public."User" actor
          WHERE actor.id = current_setting('app.user_id', true)
            AND actor.role::text = current_setting('app.role', true)
            AND actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
            AND actor."orgId" IS NULL AND actor."licenseeId" IS NULL
            AND actor."isActive" AND actor.status = 'ACTIVE'::public."UserStatus"
            AND actor."deletedAt" IS NULL AND actor."disabledAt" IS NULL
            AND NULLIF(current_setting('app.organization_id', true), '') IS NULL
            AND NULLIF(current_setting('app.licensee_id', true), '') IS NULL
            AND NULLIF(current_setting('app.manufacturer_id', true), '') IS NULL
            AND current_setting('app.auth_assurance', true) IN ('mfa-verified','step-up-verified')
       )
     )
     AND current_setting('app.request_id', true) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_require_incident_actor(p_incident_id text, p_purpose text, p_assurance text DEFAULT 'password-verified'::text)
 RETURNS TABLE(user_id text, licensee_id text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE resource_licensee text;
BEGIN
  PERFORM set_config('app.c03_incident_id',p_incident_id,true);
  SELECT i."licenseeId" INTO resource_licensee FROM public."Incident" i WHERE i.id=p_incident_id;
  IF resource_licensee IS NULL THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.c03_licensee_id',resource_licensee,true);
  RETURN QUERY
  SELECT actor.user_id,actor.licensee_id FROM app_rls.c03_revalidate_actor_scope(
    resource_licensee,'["SUPER_ADMIN","PLATFORM_SUPER_ADMIN","LICENSEE_ADMIN","MANUFACTURER_ADMIN"]'::jsonb,
    CASE WHEN p_assurance='mfa-verified' AND p_purpose IN ('incident-update','incident-note-add','incident-pdf-export','incident-customer-notification-read')
      AND current_setting('app.role',true)='LICENSEE_ADMIN' THEN 'password-verified' ELSE p_assurance END,p_purpose
  ) actor;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_INCIDENT_DENIED' USING ERRCODE='42501'; END IF;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_require_policy_actor(target_licensee_id text, purpose_code text)
 RETURNS TABLE(user_id text, organization_id text, licensee_id text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  RETURN QUERY
  SELECT actor.id::text, organization.id::text, licensee.id::text
    FROM public."User" actor
    JOIN public."Licensee" licensee ON licensee.id = target_licensee_id
    JOIN public."Organization" organization ON organization.id = licensee."orgId"
   WHERE actor.id = current_setting('app.user_id', true)
     AND actor.role::text = current_setting('app.role', true)
     AND actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     AND actor."orgId" IS NULL AND actor."licenseeId" IS NULL
     AND actor."isActive" AND actor.status = 'ACTIVE'::public."UserStatus"
     AND actor."deletedAt" IS NULL AND actor."disabledAt" IS NULL
     AND licensee."isActive" AND licensee."suspendedAt" IS NULL AND organization."isActive"
     AND (current_setting('app.organization_id', true) = organization.id OR
          (nullif(current_setting('app.organization_id', true),'') IS NULL
           AND current_setting('app.c03_licensee_id',true)=licensee.id
           AND app_rls.c03_session_valid()))
     AND current_setting('app.licensee_id', true) = licensee.id
     AND current_setting('app.auth_assurance', true) IN ('mfa-verified','step-up-verified')
     AND current_setting('app.purpose', true) = purpose_code
     AND current_setting('app.request_id', true) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'C03_POLICY_DENIED' USING ERRCODE = '42501';
  END IF;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_review_sensitive_action_approval(p_approval_id text, p_decision text, p_review_note text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; approval record;
DECLARE blocked_count integer; qr_batch_id text;
BEGIN
  IF p_decision NOT IN ('APPROVED','REJECTED') OR length(COALESCE(p_review_note,''))>500 THEN
    RAISE EXCEPTION 'C03_APPROVAL_REVIEW_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_approval_actor(
    CASE p_decision WHEN 'APPROVED' THEN 'sensitive-action-approval-approve' ELSE 'sensitive-action-approval-reject' END
  );
  SELECT id,"actionKey",status,"requestedByUserId","expiresAt"
    INTO approval FROM public."SensitiveActionApproval"
   WHERE id=p_approval_id AND "licenseeId"=actor.licensee_id FOR UPDATE;
  IF NOT FOUND OR approval."requestedByUserId"=actor.user_id
     OR (approval."actionKey" IN ('FEATURE_FLAG_UPSERT','QR_BLOCK','BATCH_BLOCK')
         AND current_setting('app.c03_role',true) NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')) THEN
    RAISE EXCEPTION 'C03_APPROVAL_DENIED' USING ERRCODE='42501';
  END IF;
  IF approval.status<>'PENDING' OR approval."expiresAt"<=clock_timestamp() THEN
    RAISE EXCEPTION 'C03_APPROVAL_STALE' USING ERRCODE='55000';
  END IF;
  UPDATE public."SensitiveActionApproval"
     SET status=p_decision,"reviewedByUserId"=actor.user_id,"reviewNote"=NULLIF(p_review_note,''),
         "reviewedAt"=transaction_timestamp(),"updatedAt"=transaction_timestamp()
   WHERE id=p_approval_id
   RETURNING
     id,"actionKey",status,"requestedByUserId","reviewedByUserId","executedByUserId",
     "licenseeId","entityType","entityId",payload,summary,"expiresAt","createdAt","executedAt"
     INTO approval;
  PERFORM app_rls.c03_governance_audit('SENSITIVE_ACTION_APPROVAL_'||p_decision,'SensitiveActionApproval',approval.id,
    jsonb_build_object('actionKey',approval."actionKey",'requestedByUserId',approval."requestedByUserId",'reviewedByUserId',actor.user_id));
  IF p_decision='APPROVED' AND approval."actionKey"='FEATURE_FLAG_UPSERT' THEN
    PERFORM app_rls.c03_upsert_tenant_feature_flag(
      approval.payload->>'key', (approval.payload->>'enabled')::boolean,
      nullif(approval.payload->'config','null'::jsonb)
    );
    RETURN to_jsonb(approval) || jsonb_build_object(
      'status','EXECUTED','executedByUserId',actor.user_id,'executedAt',transaction_timestamp()
    );
  ELSIF p_decision='APPROVED' AND approval."actionKey" IN ('QR_BLOCK','BATCH_BLOCK') THEN
    IF approval."entityType" IS DISTINCT FROM (CASE approval."actionKey" WHEN 'QR_BLOCK' THEN 'QRCode' ELSE 'Batch' END)
       OR approval."entityId" IS NULL
       OR approval."entityId" IS DISTINCT FROM (approval.payload->>CASE approval."actionKey" WHEN 'QR_BLOCK' THEN 'qrId' ELSE 'batchId' END) THEN
      RAISE EXCEPTION 'C03_APPROVAL_DENIED' USING ERRCODE='42501';
    END IF;
    PERFORM set_config('app.c03_block_qr_id',
        CASE WHEN approval."actionKey"='QR_BLOCK' THEN approval."entityId" ELSE '' END,true),
      set_config('app.c03_block_batch_id',
        CASE WHEN approval."actionKey"='BATCH_BLOCK' THEN approval."entityId" ELSE '' END,true);
    IF approval."actionKey"='QR_BLOCK' THEN
      SELECT q."batchId" INTO qr_batch_id FROM public."QRCode" q
        WHERE q.id=approval."entityId" AND q."licenseeId"=actor.licensee_id FOR UPDATE;
    ELSE
      PERFORM 1 FROM public."Batch" b WHERE b.id=approval."entityId" AND b."licenseeId"=actor.licensee_id;
    END IF;
    IF NOT FOUND THEN RAISE EXCEPTION 'C03_APPROVAL_DENIED' USING ERRCODE='42501'; END IF;
    UPDATE public."QRCode" q SET status='BLOCKED',"blockedAt"=transaction_timestamp(),"updatedAt"=transaction_timestamp()
      WHERE q."licenseeId"=actor.licensee_id AND q.status<>'BLOCKED'
        AND ((approval."actionKey"='QR_BLOCK' AND q.id=approval."entityId")
          OR (approval."actionKey"='BATCH_BLOCK' AND q."batchId"=approval."entityId"));
    GET DIAGNOSTICS blocked_count=ROW_COUNT;
    PERFORM app_rls.c03_governance_audit('BLOCKED',approval."entityType",approval."entityId",
      jsonb_build_object('reason',approval.payload->>'reason','batchId',coalesce(qr_batch_id,nullif(current_setting('app.c03_block_batch_id',true),'')),
        'blockedCodes',blocked_count,'dualControlApprovalId',approval.id,'requestedByUserId',approval."requestedByUserId"));
    UPDATE public."SensitiveActionApproval"
      SET status='EXECUTED',"executedByUserId"=actor.user_id,"executedAt"=transaction_timestamp(),"updatedAt"=transaction_timestamp()
      WHERE id=approval.id;
    RETURN to_jsonb(approval) || jsonb_build_object(
      'status','EXECUTED','executedByUserId',actor.user_id,'executedAt',transaction_timestamp()
    );
  END IF;
  RETURN to_jsonb(approval);
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_run_retention_lifecycle(mode text, approval_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; replay record; policy record;
DECLARE job record; job_id text:=gen_random_uuid()::text; cutoff_at timestamptz; evaluated integer; eligible integer; response jsonb;
BEGIN
  IF mode NOT IN ('PREVIEW','APPLY') THEN RAISE EXCEPTION 'C03_RETENTION_MODE_INVALID' USING ERRCODE='22023'; END IF;
  IF mode='APPLY' THEN
    RAISE EXCEPTION 'C03_RETENTION_APPLY_REQUIRES_MAKER_CHECKER_EXECUTOR' USING ERRCODE='42501';
  END IF;
  IF approval_id IS NOT NULL THEN RAISE EXCEPTION 'C03_RETENTION_PREVIEW_APPROVAL_FORBIDDEN' USING ERRCODE='22023'; END IF;
  SELECT * INTO actor FROM app_rls.c03_require_governance_actor(ARRAY['governance-retention-preview']);
  SELECT * INTO replay FROM app_rls.c03_governance_replay('retention-preview','{"mode":"PREVIEW"}'::jsonb);
  IF replay.replayed THEN RETURN replay.result || '{"__c03Replay":true}'::jsonb; END IF;
  PERFORM app_rls.c03_get_or_create_retention_policy();
  SELECT p.id,p."licenseeId",p."retentionDays",p."purgeEnabled",p."exportBeforePurge",
    p."legalHoldTags",p."updatedByUserId",p."createdAt",p."updatedAt" INTO policy
    FROM public."EvidenceRetentionPolicy" p WHERE p."licenseeId"=actor.licensee_id FOR UPDATE;
  cutoff_at := transaction_timestamp()-make_interval(days=>policy."retentionDays");
  SELECT count(*),count(*) FILTER (WHERE NOT (COALESCE(incident.tags,ARRAY[]::text[]) && policy."legalHoldTags"))
    INTO evaluated,eligible
    FROM public."IncidentEvidence" evidence JOIN public."Incident" incident ON incident.id=evidence."incidentId"
   WHERE incident."licenseeId"=actor.licensee_id AND evidence."createdAt"<cutoff_at;
  PERFORM set_config('app.c03_retention_job_id',job_id,true);
  INSERT INTO public."EvidenceRetentionJob" AS retained
    (id,"licenseeId",status,mode,"cutoffAt","recordsEvaluated","recordsPurged","recordsExported",summary,
     "startedByUserId","startedAt","finishedAt")
  VALUES (job_id,actor.licensee_id,'PREVIEW','PREVIEW',cutoff_at,evaluated,0,0,
    jsonb_build_object('eligibleCount',eligible,'skippedDueToLegalHold',evaluated-eligible,
      'purgeEnabled',policy."purgeEnabled"),actor.user_id,transaction_timestamp(),transaction_timestamp())
  RETURNING retained.id,retained."licenseeId",retained.status,retained.mode,retained."cutoffAt",
    retained."recordsEvaluated",retained."recordsPurged",retained."recordsExported",retained.summary,
    retained."startedByUserId",retained."startedAt",retained."finishedAt" INTO job;
  response := jsonb_build_object('job',to_jsonb(job),'policy',to_jsonb(policy),'cutoffAt',cutoff_at,
    'evaluated',evaluated,'eligible',eligible,'purged',0,'exported',0);
  PERFORM app_rls.c03_governance_audit('EVIDENCE_RETENTION_JOB_PREVIEWED','EvidenceRetentionJob',job.id,
    jsonb_build_object('evaluated',evaluated,'eligible',eligible));
  PERFORM app_rls.c03_complete_governance_command('retention-preview',response);
  RETURN response || '{"__c03Replay":false}'::jsonb;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_update_policy_rule(policy_rule_id text, patch jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  target_licensee_id text := nullif(current_setting('app.licensee_id',true),'');
  replay record;
  updated record;
  result jsonb;
BEGIN
  IF policy_rule_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR jsonb_typeof(patch) IS DISTINCT FROM 'object' OR patch = '{}'::jsonb
     OR EXISTS (
       SELECT 1 FROM jsonb_object_keys(patch) AS keys(value)
        WHERE value NOT IN ('name','description','ruleType','isActive','threshold','windowMinutes',
                            'severity','autoCreateIncident','incidentSeverity','incidentPriority','actionConfig')
     ) THEN
    RAISE EXCEPTION 'C03_POLICY_UPDATE_INVALID' USING ERRCODE = '22023';
  END IF;

  IF target_licensee_id IS NULL THEN
    IF NOT app_rls.c03_session_valid() THEN
      RAISE EXCEPTION 'C03_POLICY_DENIED' USING ERRCODE = '42501';
    END IF;
    PERFORM app_rls.c03_require_platform_policy_actor('incident-response-policy-update');
    SELECT p."licenseeId" INTO target_licensee_id FROM public."PolicyRule" p WHERE p.id=policy_rule_id;
    IF target_licensee_id IS NULL THEN RAISE EXCEPTION 'C03_POLICY_DENIED' USING ERRCODE = '42501'; END IF;
    PERFORM set_config('app.licensee_id',target_licensee_id,true),
      set_config('app.c03_licensee_id',target_licensee_id,true);
  END IF;
  PERFORM 1 FROM app_rls.c03_require_policy_actor(target_licensee_id,'incident-response-policy-update');
  PERFORM 1
    FROM public."PolicyRule"
   WHERE id = policy_rule_id
     AND "licenseeId" = current_setting('app.licensee_id', true)
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_POLICY_DENIED' USING ERRCODE = '42501'; END IF;
  SELECT * INTO replay FROM app_rls.c03_policy_replay('update:' || policy_rule_id, patch);
  IF replay.replayed THEN
    RETURN replay.result || '{"__c03Replay":true}'::jsonb;
  END IF;

  UPDATE public."PolicyRule" p
     SET name = CASE WHEN patch ? 'name' THEN btrim(patch->>'name') ELSE p.name END,
         description = CASE WHEN patch ? 'description' THEN patch->>'description' ELSE p.description END,
         "ruleType" = CASE WHEN patch ? 'ruleType' THEN (patch->>'ruleType')::public."PolicyRuleType" ELSE p."ruleType" END,
         "isActive" = CASE WHEN patch ? 'isActive' THEN (patch->>'isActive')::boolean ELSE p."isActive" END,
         threshold = CASE WHEN patch ? 'threshold' THEN (patch->>'threshold')::integer ELSE p.threshold END,
         "windowMinutes" = CASE WHEN patch ? 'windowMinutes' THEN (patch->>'windowMinutes')::integer ELSE p."windowMinutes" END,
         severity = CASE WHEN patch ? 'severity' THEN (patch->>'severity')::public."AlertSeverity" ELSE p.severity END,
         "autoCreateIncident" = CASE WHEN patch ? 'autoCreateIncident' THEN (patch->>'autoCreateIncident')::boolean ELSE p."autoCreateIncident" END,
         "incidentSeverity" = CASE WHEN patch ? 'incidentSeverity' THEN NULLIF(patch->>'incidentSeverity','')::public."IncidentSeverity" ELSE p."incidentSeverity" END,
         "incidentPriority" = CASE WHEN patch ? 'incidentPriority' THEN NULLIF(patch->>'incidentPriority','')::public."IncidentPriority" ELSE p."incidentPriority" END,
         "actionConfig" = CASE WHEN patch ? 'actionConfig' THEN patch->'actionConfig' ELSE p."actionConfig" END,
         "updatedAt" = transaction_timestamp()
   WHERE p.id = policy_rule_id
  RETURNING id, "orgId", "licenseeId", "manufacturerId", "createdByUserId",
    name, description, "ruleType", "isActive", threshold, "windowMinutes",
    severity, "autoCreateIncident", "incidentSeverity", "incidentPriority",
    "actionConfig", "createdAt", "updatedAt" INTO updated;
  IF length(updated.name) NOT BETWEEN 3 AND 120 OR updated.threshold NOT BETWEEN 1 AND 100000
     OR updated."windowMinutes" NOT BETWEEN 1 AND 43200 THEN
    RAISE EXCEPTION 'C03_POLICY_UPDATE_INVALID' USING ERRCODE = '22023';
  END IF;
  result := to_jsonb(updated);
  PERFORM app_rls.c03_complete_policy_command('update:' || policy_rule_id, result);
  RETURN result || '{"__c03Replay":false}'::jsonb;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.c03_upsert_tenant_feature_flag(key text, enabled boolean, config jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
#variable_conflict use_column
DECLARE actor record; replay record; row record; response jsonb; approval_id text;
DECLARE payload jsonb;
BEGIN
  SELECT * INTO actor FROM app_rls.c03_require_governance_actor(ARRAY['sensitive-action-approval-approve']);
  IF key !~ '^[a-z0-9][a-z0-9_.-]{1,119}$' OR (config IS NOT NULL AND jsonb_typeof(config)<>'object')
     OR octet_length(COALESCE(config,'{}'::jsonb)::text)>65536 THEN
    RAISE EXCEPTION 'C03_FEATURE_FLAG_INVALID' USING ERRCODE='22023';
  END IF;
  payload := jsonb_build_object('licenseeId',actor.licensee_id,'key',key,'enabled',enabled,'config',config);
  approval_id := app_rls.c03_require_governance_approval('FEATURE_FLAG_UPSERT',payload);
  PERFORM set_config('app.c03_feature_flag_key',key,true);
  SELECT * INTO replay FROM app_rls.c03_governance_replay('feature-flag:'||key,payload);
  IF replay.replayed THEN RETURN replay.result || '{"__c03Replay":true}'::jsonb; END IF;
  INSERT INTO public."TenantFeatureFlag" (id,"licenseeId",key,enabled,config,"updatedByUserId","updatedAt")
  VALUES (gen_random_uuid()::text,actor.licensee_id,key,enabled,config,actor.user_id,transaction_timestamp())
  ON CONFLICT ("licenseeId",key) DO UPDATE SET enabled=EXCLUDED.enabled,config=EXCLUDED.config,
    "updatedByUserId"=EXCLUDED."updatedByUserId","updatedAt"=transaction_timestamp()
  RETURNING id,"licenseeId",key,enabled,config,"updatedByUserId","createdAt","updatedAt" INTO row;
  response := to_jsonb(row);
  PERFORM app_rls.c03_governance_audit('TENANT_FEATURE_FLAG_UPSERTED','TenantFeatureFlag',row.id,
    jsonb_build_object('key',key,'enabled',enabled,'approvalId',approval_id));
  PERFORM app_rls.c03_mark_governance_approval_executed(approval_id);
  PERFORM app_rls.c03_complete_governance_command('feature-flag:'||key,response);
  PERFORM set_config('app.c03_feature_flag_key','',true);
  RETURN response || '{"__c03Replay":false}'::jsonb;
END;
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.change_authenticated_password(p_expected_password_hash text, p_password_hash text, p_changed_at timestamp without time zone)
 RETURNS TABLE(changed boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; changed integer;
BEGIN
  IF p_expected_password_hash IS NULL OR p_password_hash !~ '^\$argon2(id|i|d)\$'
     OR p_changed_at IS NULL OR abs(extract(epoch FROM (p_changed_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'AUTH_PASSWORD_CHANGE_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id',true),
    current_setting('app.auth_session_id',true),
    current_setting('app.request_id',true)
  );
  PERFORM set_config('app.auth_closure_operation','password-change',true);
  UPDATE public."User" u SET "passwordHash"=p_password_hash,"updatedAt"=p_changed_at
   WHERE u.id=actor."userId" AND u."passwordHash"=p_expected_password_hash;
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 THEN RETURN QUERY SELECT false; RETURN; END IF;
  -- The existing outbox boundary requires the initiating session to still be live.
  INSERT INTO public."AuditLogOutbox"(id,payload,"requestId","organizationId","licenseeId","initiatingUserId","initiatingActorRoleSnapshot","expiresAt","updatedAt")
  VALUES (
    gen_random_uuid()::text,
    jsonb_build_object('userId',actor."userId",'action','AUTH_PASSWORD_CHANGED','entityType','User','entityId',actor."userId"),
    current_setting('app.request_id',true),nullif(actor."organizationId",''),nullif(actor."licenseeId",''),
    actor."userId",actor.role,p_changed_at+interval '1 day',p_changed_at
  );
  UPDATE public."RefreshToken" rt
     SET "revokedAt"=p_changed_at,"revokedReason"='PASSWORD_CHANGED',
         "sessionCapabilityRevokedAt"=p_changed_at,"sessionCapabilityRevokedReason"='PASSWORD_CHANGED'
   WHERE rt."userId"=actor."userId" AND rt."revokedAt" IS NULL;
  RETURN QUERY SELECT true;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.load_authenticated_manufacturer_scope(p_requested_licensee_id text, p_requested_org_id text, p_requested_scope_version text, p_purpose text, p_write_audit boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; selected record; scope_link record; selected_found boolean:=false;
  link_count integer:=0; primary_count integer:=0; links jsonb:='[]'::jsonb; audit_id text;
BEGIN
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id',true),
    current_setting('app.auth_session_id',true),
    current_setting('app.request_id',true)
  );
  IF actor.role NOT IN ('MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')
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
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.printing_create_job(p_capability text, p_purpose text, p_request_id text, p_batch_id text, p_printer_id text, p_quantity integer, p_range_start text, p_range_end text, p_print_mode text, p_payload_type text, p_print_lock_token_hash text, p_items jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  batch_row record;
  printer_row record;
  job_id text:=gen_random_uuid()::text;
  session_id text:=gen_random_uuid()::text;
  now_at timestamp without time zone:=transaction_timestamp();
  validation_at timestamp without time zone;
  item record;
  affected integer;
BEGIN
  IF p_purpose<>'printing-create-job'
     OR p_quantity NOT BETWEEN 1 AND 200000
     OR p_printer_id !~* '^[0-9a-f-]{36}$'
     OR p_print_mode NOT IN ('LOCAL_AGENT','NETWORK_DIRECT','NETWORK_IPP')
     OR p_payload_type NOT IN ('PDF','ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT','IPL','CPCL','ESC_POS','JSON','OTHER')
     OR jsonb_typeof(p_items)<>'array' OR jsonb_array_length(p_items)<>p_quantity
     OR (p_print_lock_token_hash IS NOT NULL AND p_print_lock_token_hash !~ '^[0-9a-f]{64}$')
  THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;

  SELECT * INTO STRICT actor FROM app_rls.printing_bind_actor(
    p_capability,p_purpose,p_request_id,p_batch_id
  );
  IF actor.role<>'MANUFACTURER_ADMIN' OR actor."batchManufacturerId" IS DISTINCT FROM actor."userId" THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('printing_batch_'||p_batch_id,0));
  SELECT b.id,b."licenseeId",b."lifecycleState",b."releasedAt",b."suspendedAt"
    INTO STRICT batch_row FROM public."Batch" b WHERE b.id=p_batch_id FOR UPDATE;
  IF batch_row."lifecycleState" NOT IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
     OR batch_row."releasedAt" IS NOT NULL OR batch_row."suspendedAt" IS NOT NULL
  THEN RAISE EXCEPTION 'INVALID_STATE_TRANSITION'; END IF;
  IF EXISTS (
    SELECT 1 FROM public."PrintJob" j JOIN public."PrintSession" ps ON ps."printJobId"=j.id
     WHERE j."batchId"=p_batch_id AND j."manufacturerId"=actor."userId"
       AND j.status IN ('PENDING','SENT','PAUSED') AND ps.status IN ('ACTIVE','PAUSED','RESUME_PENDING')
  ) THEN RAISE EXCEPTION 'ACTIVE_PRINT_JOB_EXISTS'; END IF;

  SELECT p.id,p."connectionType",p."commandLanguage",p."printerRegistrationId",p."nativePrinterId",
    p."assignedUserId",p."orgId",p."licenseeId"
    INTO printer_row FROM public."Printer" p
   WHERE p.id=p_printer_id AND p."isActive"
     AND p."licenseeId"=batch_row."licenseeId"
     AND (
       p."assignedUserId"=actor."userId"
       OR EXISTS (
         SELECT 1 FROM public."PrinterRegistration" pr
          WHERE pr.id=p."printerRegistrationId" AND pr."userId"=actor."userId"
            AND pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus" AND pr."revokedAt" IS NULL
       )
     );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PRINTING_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  IF printer_row."connectionType"::text<>p_print_mode AND NOT (
    printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" AND p_print_mode='LOCAL_AGENT'
  ) THEN RAISE EXCEPTION 'PRINTER_NOT_READY'; END IF;
  IF (
    printer_row."connectionType"='NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>'PDF'
  ) OR (
    printer_row."connectionType"<>'NETWORK_IPP'::public."PrinterConnectionType"
    AND p_payload_type<>CASE
      WHEN printer_row."commandLanguage"::text IN (
        'ZPL','TSPL','SBPL','EPL','DPL','HONEYWELL_DP','HONEYWELL_FINGERPRINT',
        'IPL','CPCL'
      ) THEN printer_row."commandLanguage"::text
      ELSE 'ZPL' END
  ) THEN RAISE EXCEPTION 'PRINTER_PAYLOAD_MISMATCH'; END IF;
  IF printer_row."connectionType"='LOCAL_AGENT'::public."PrinterConnectionType" THEN
    IF printer_row."printerRegistrationId" IS NULL THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
    PERFORM set_config('app.printing_registration_id',printer_row."printerRegistrationId",true);
    IF NOT EXISTS (
      SELECT 1 FROM public."PrinterAttestation" pa
      WHERE pa."printerRegistrationId"=printer_row."printerRegistrationId"
        AND pa."signatureValid" AND pa."trustValid"
        AND pa."expiresAt">(clock_timestamp() AT TIME ZONE 'UTC')
        AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
        AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')
          IN (printer_row.id,coalesce(printer_row."nativePrinterId",''))
        AND ((pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION' AND NOT EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" prior
          WHERE prior."registrationId"=pa."printerRegistrationId"
        )) OR EXISTS (
          SELECT 1 FROM public."PrinterAgentSession" s
          WHERE s.id=pa.metadata->>'sessionId' AND s."registrationId"=pa."printerRegistrationId"
            AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
            AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
            AND s."selectedPrinterId"=pa.metadata->>'selectedPrinterId'
            AND s.metadata->>'printerId'=printer_row.id
            AND s.metadata->>'manufacturerId'=printer_row."assignedUserId"
            AND s.metadata->>'orgId' IS NOT DISTINCT FROM printer_row."orgId"
            AND s.metadata->>'licenseeId' IS NOT DISTINCT FROM printer_row."licenseeId"
        ))
    ) THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  -- Lock registration before the printer FK, including non-key trust updates.
  IF printer_row."printerRegistrationId" IS NOT NULL THEN
    PERFORM 1 FROM public."PrinterRegistration" pr
      WHERE pr.id=printer_row."printerRegistrationId" AND pr."userId"=actor."userId"
        AND pr."orgId" IS NOT DISTINCT FROM printer_row."orgId"
        AND pr."licenseeId" IS NOT DISTINCT FROM printer_row."licenseeId"
        AND pr."trustStatus"='TRUSTED' AND pr."revokedAt" IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'PRINTER_ATTESTATION_STALE'; END IF;
  END IF;

  IF p_print_mode='LOCAL_AGENT' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('printing_printer_'||p_printer_id,0));
    PERFORM set_config('app.printing_execution_key','connector-execution:'||printer_row."printerRegistrationId",true);
    IF EXISTS (SELECT 1 FROM public."SystemCheckpoint" sc
      WHERE sc.key='connector-execution:'||printer_row."printerRegistrationId"
        AND (sc.value->>'state' IS DISTINCT FROM 'RELEASED' OR sc.value->>'activatedAt' IS NULL
          OR sc.value->>'printerId' IS DISTINCT FROM p_printer_id))
    THEN RAISE EXCEPTION 'RECOVERY_REQUIRED_BEFORE_NEW_PRINT'; END IF;
  END IF;

  PERFORM set_config('app.printing_job_id',job_id,true),
          set_config('app.printing_session_row_id',session_id,true),
          set_config('app.printing_printer_id',p_printer_id,true);
  INSERT INTO public."PrintJob"(
    id,"jobNumber","batchId","manufacturerId","printerId",status,"printMode","pipelineState",
    "payloadType",quantity,"itemCount","rangeStart","rangeEnd","printLockTokenHash","createdAt","updatedAt"
  ) VALUES (
    job_id,'PJ-'||to_char(now_at,'YYYYMMDD')||'-'||upper(substr(replace(job_id,'-',''),1,8)),
    p_batch_id,actor."userId",p_printer_id,'PENDING',p_print_mode::public."PrintDispatchMode",
    CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END::public."PrintPipelineState",
    p_payload_type::public."PrintPayloadType",p_quantity,p_quantity,p_range_start,p_range_end,
    p_print_lock_token_hash,now_at,now_at
  );
  INSERT INTO public."PrintSession"(
    id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",
    status,"totalItems","createdAt","updatedAt"
  ) VALUES (
    session_id,job_id,p_batch_id,actor."userId",printer_row."printerRegistrationId",p_printer_id,
    'ACTIVE',p_quantity,now_at,now_at
  );

  -- Sample after locking so a wait neither rejects valid issuance nor extends expiry.
  validation_at:=clock_timestamp() AT TIME ZONE 'UTC';
  FOR item IN SELECT value,row_number() OVER () AS seq FROM jsonb_array_elements(p_items)
  LOOP
    IF item.value->>'qrCodeId' !~* '^[0-9a-f-]{36}$'
       OR item.value->>'tokenNonce' !~ '^(?:[0-9a-f]{64}|[A-Za-z0-9_-]{22})$'
       OR item.value->>'tokenHash' !~ '^[0-9a-f]{64}$'
       OR item.value->>'tokenIssuedAt' IS NULL
       OR NOT isfinite((item.value->>'tokenIssuedAt')::timestamp without time zone)
       OR (item.value->>'tokenIssuedAt')::timestamp without time zone>validation_at
       OR item.value->>'tokenExpiresAt' IS NULL
       OR NOT isfinite((item.value->>'tokenExpiresAt')::timestamp without time zone)
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=(item.value->>'tokenIssuedAt')::timestamp without time zone
       OR (item.value->>'tokenExpiresAt')::timestamp without time zone<=validation_at
    THEN RAISE EXCEPTION 'PRINTING_INVALID_INPUT'; END IF;
    UPDATE public."QRCode" q SET
      status='ACTIVATED', "tokenNonce"=item.value->>'tokenNonce',
      "tokenIssuedAt"=(item.value->>'tokenIssuedAt')::timestamp without time zone,
      "tokenExpiresAt"=(item.value->>'tokenExpiresAt')::timestamp without time zone,
      "tokenHash"=item.value->>'tokenHash',"printJobId"=job_id,
      "issuanceMode"='GOVERNED_PRINT',"updatedAt"=now_at
     WHERE q.id=item.value->>'qrCodeId' AND q."batchId"=p_batch_id
       AND q."licenseeId"=batch_row."licenseeId"
       AND q.status='ALLOCATED' AND q."printJobId" IS NULL
       AND (p_range_start IS NULL OR q."displayCode">=p_range_start)
       AND (p_range_end IS NULL OR q."displayCode"<=p_range_end);
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'BATCH_BUSY'; END IF;
    INSERT INTO public."PrintItem"(
      id,"printSessionId","qrCodeId",code,state,"pipelineState","issueSequence","createdAt","updatedAt"
    ) SELECT gen_random_uuid()::text,session_id,q.id,q.code,'RESERVED','QUEUED',item.seq,now_at,now_at
      FROM public."QRCode" q WHERE q.id=item.value->>'qrCodeId';
  END LOOP;
  PERFORM app_rls.printing_write_audit(
    actor."userId",actor.role,actor."organizationId",actor."batchLicenseeId",
    'PRINT_JOB_CREATED','PrintJob',job_id,
    jsonb_build_object('batchId',p_batch_id,'printerId',p_printer_id,'quantity',p_quantity,'printSessionId',session_id)
  );
  RETURN jsonb_build_object(
    'job',jsonb_build_object('id',job_id,'batchId',p_batch_id,'manufacturerId',actor."userId",
      'printerId',p_printer_id,'status','PENDING','printMode',p_print_mode,'pipelineState',
      CASE WHEN p_print_mode='LOCAL_AGENT' THEN 'QUEUED' ELSE 'PREFLIGHT_OK' END,'quantity',p_quantity,'createdAt',now_at),
    'session',jsonb_build_object('id',session_id,'printJobId',job_id,'batchId',p_batch_id,
      'manufacturerId',actor."userId",'printerId',p_printer_id,'status','ACTIVE','totalItems',p_quantity),
    'preparedCount',p_quantity
  );
END
$function$;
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
          printer.metadata,printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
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
          printer.metadata,printer."createdAt",printer."updatedAt"
        FROM public."Printer" printer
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
          'diagnosticRecoveryRequired',diagnostic.pending,
          'eligibleForPrinting',pr."trustStatus"='TRUSTED'::public."PrinterTrustStatus"
            AND pa."expiresAt">transaction_timestamp() AND pa."trustValid" AND pa."signatureValid" AND pa.session_authorized
            AND coalesce((pa.metadata->>'connected')::boolean,false)
        AND (pa.metadata->>'source' IS DISTINCT FROM 'PERSISTENT_SESSION'
          OR pa.metadata->'printerHealth'->>'healthVersion'='1')
        AND NOT EXISTS (SELECT 1 FROM public."PrinterAttestation" newer
          WHERE newer."printerRegistrationId"=pa."printerRegistrationId"
            AND newer.metadata->>'source'='PERSISTENT_SESSION'
            AND (newer."createdAt",newer.id)>(pa."createdAt",pa.id))
            AND NOT diagnostic.pending
            AND coalesce(pa.metadata->>'selectedPrinterId',pa.metadata->>'printerId','')<>'',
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
      CROSS JOIN LATERAL (
        SELECT EXISTS (
          SELECT 1 FROM public."Printer" p
          WHERE p.id=pa.metadata->>'printerId'
            AND p."printerRegistrationId"=pr.id AND p."assignedUserId"=pr."userId"
            AND p."licenseeId" IS NOT DISTINCT FROM pr."licenseeId"
            AND p."orgId" IS NOT DISTINCT FROM pr."orgId"
            AND p."isActive" AND p."connectionType"='LOCAL_AGENT'
            AND p.metadata->'pendingLocalAgentTestLabel'->>'status' IS DISTINCT FROM 'CONFIRMED'
            AND (p.metadata->'pendingLocalAgentTestLabel' ? 'claimedAt'
              OR p.metadata->'pendingLocalAgentTestLabel'->>'status' IN ('CLAIMED','ACKED'))
        ) AS pending
      ) diagnostic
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
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.printing_run_projection(p_capability text, p_purpose text, p_request_id text, p_operation text, p_subject_id text, p_options jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  result jsonb;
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
        AND (nullif(p_options->>'batchId','') IS NULL OR b.id=p_options->>'batchId')
        AND EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml
          WHERE ml."manufacturerId"=actor_id AND ml."licenseeId"=b."licenseeId")
      ORDER BY j."createdAt" DESC,j.id DESC
      LIMIT LEAST(GREATEST(coalesce(NULLIF(p_options->>'limit','')::integer,100),1),500)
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
        ps."totalItems",ps."issuedItems",ps."confirmedItems",ps."frozenItems",
        pr.name AS printer_name, creation.actor_id, actor_user.name AS actor_name,
        CASE WHEN j.status='STOPPED' AND j."pipelineState"='NEEDS_OPERATOR_ACTION' THEN (
          SELECT CASE WHEN sc.value->>'state'='RELEASED' AND sc.value->>'activatedAt' IS NOT NULL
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
          SELECT CASE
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
    )),'{}'::jsonb) INTO run_summaries FROM facts;
    PERFORM set_config('app.printing_operation','printing-readiness',true),
      set_config('app.printing_run_projection_job_ids','[]',true),
      set_config('app.printing_run_projection_batch_ids','[]',true);
  END IF;

  IF run_summaries IS NULL THEN RETURN result; END IF;
  IF p_operation='JOB' THEN
    RETURN jsonb_set(result,'{job,runSummary}',run_summaries->target_job_id,true);
  END IF;
  RETURN (SELECT coalesce(jsonb_agg(row_data||jsonb_build_object('runSummary',run_summaries->(row_data->>'id'))
    ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(scoped_rows) WITH ORDINALITY rows(row_data,ordinal)
    WHERE run_ids ? (row_data->>'id'));
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.qr_bind_actor(p_capability text, p_purpose text, p_request_id text, p_target_licensee_id text)
 RETURNS TABLE("userId" text, role text, "organizationId" text, "licenseeId" text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; target_org text; scope_ids text;
BEGIN
  IF p_purpose NOT IN ('qr-range-allocate','qr-code-read','qr-code-read-enriched','qr-code-stats','qr-code-delete','qr-code-token-bind','qr-code-scope','qr-batch-command','qr-allocation-request-approve','qr-allocation-request-list','qr-allocation-request-create','qr-allocation-request-reject','qr-inventory-read','qr-scan-analytics','qr-audit-export')
     OR p_request_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR (p_target_licensee_id IS NOT NULL AND p_target_licensee_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
  THEN RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor FROM app_auth.require_authenticated_session(p_capability,p_purpose,p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN','ORG_ADMIN')
     OR (actor.role='ORG_ADMIN' AND p_purpose NOT IN ('qr-allocation-request-list','qr-allocation-request-create')) THEN
    RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.qr_session_id',actor."sessionId",true),
          set_config('app.qr_user_id',actor."userId",true),
          set_config('app.qr_role',actor.role,true),
          set_config('app.qr_organization_id',coalesce(actor."organizationId",''),true),
          set_config('app.qr_licensee_id',coalesce(actor."licenseeId",''),true),
          set_config('app.qr_target_licensee_id',coalesce(p_target_licensee_id,''),true),
          set_config('app.qr_target_organization_id','',true),
          set_config('app.qr_scope_licensee_ids','',true),
          set_config('app.qr_target_batch_id','',true),
          set_config('app.qr_source_batch_id','',true),
          set_config('app.qr_target_batch_ids','',true),
          set_config('app.qr_target_manufacturer_id','',true),
          set_config('app.qr_target_request_id','',true),
          set_config('app.qr_batch_action','',true),
          set_config('app.qr_target_code_ids','',true),
          set_config('app.qr_target_user_ids','',true),
          set_config('app.qr_operation',p_purpose,true),
          set_config('app.qr_audit_id','',true),
          set_config('app.qr_outbox_id','',true);
  IF actor.role='MANUFACTURER_ADMIN' THEN
    SELECT coalesce(string_agg(ml."licenseeId",',' ORDER BY ml."licenseeId"),'') INTO scope_ids
      FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=actor."userId";
    PERFORM set_config('app.qr_scope_licensee_ids',scope_ids,true);
  END IF;

  IF p_target_licensee_id IS NOT NULL THEN
    SELECT l."orgId" INTO target_org FROM public."Licensee" l
      WHERE l.id=p_target_licensee_id AND l."isActive" AND l."suspendedAt" IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    PERFORM set_config('app.qr_target_organization_id',target_org,true);
    IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=target_org AND o."isActive") THEN
      RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    IF actor.role IN ('LICENSEE_ADMIN','ORG_ADMIN') AND
       (actor."licenseeId" IS DISTINCT FROM p_target_licensee_id OR actor."organizationId" IS DISTINCT FROM target_org) THEN
      RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501';
    END IF;
    IF actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor."userId" AND ml."licenseeId"=p_target_licensee_id
    ) THEN RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  END IF;
  RETURN QUERY SELECT actor."userId"::text,actor.role::text,actor."organizationId"::text,actor."licenseeId"::text;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.qr_read_codes(p_capability text, p_purpose text, p_request_id text, p_licensee_id text, p_status text, p_query text, p_limit integer, p_offset integer)
 RETURNS TABLE(payload jsonb, total bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; page_ids text[]; decision_ids text[];
BEGIN
  SELECT * INTO STRICT actor FROM app_rls.qr_bind_actor(p_capability,p_purpose,p_request_id,p_licensee_id);
  IF p_purpose NOT IN ('qr-code-read','qr-code-read-enriched')
     OR p_limit NOT BETWEEN 1 AND (CASE WHEN p_purpose='qr-code-read-enriched' THEN 2000 ELSE 500000 END) OR p_offset<0
     OR (p_status IS NOT NULL AND p_status NOT IN ('DORMANT','ACTIVE','ALLOCATED','ACTIVATED','PRINTED','REDEEMED','BLOCKED','SCANNED'))
  THEN RAISE EXCEPTION 'QR_BOUNDARY_DENIED' USING ERRCODE='42501'; END IF;
  IF p_purpose='qr-code-read-enriched' THEN
    SELECT array_agg(selected.id) INTO page_ids FROM (
      SELECT q.id FROM public."QRCode" q
      JOIN public."Licensee" l ON l.id=q."licenseeId"
      WHERE (p_licensee_id IS NULL OR q."licenseeId"=p_licensee_id)
        AND (p_status IS NULL OR q.status::text=p_status)
        AND (nullif(btrim(p_query),'') IS NULL OR q.code ILIKE '%'||btrim(p_query)||'%' OR q."displayCode" ILIKE '%'||btrim(p_query)||'%')
      ORDER BY q."displayCode" NULLS LAST,q."createdAt",q.id LIMIT p_limit OFFSET p_offset
    ) selected;
    PERFORM set_config('app.qr_target_code_ids',coalesce(array_to_string(page_ids,','),''),true);
    SELECT array_agg(selected.id) INTO decision_ids FROM (
      SELECT DISTINCT ON (v."qrCodeId") v.id
      FROM public."VerificationDecision" v JOIN public."QRCode" q ON q.id=v."qrCodeId" AND q."licenseeId"=v."licenseeId"
      WHERE q.id=ANY(page_ids) ORDER BY v."qrCodeId",v."createdAt" DESC,v.id DESC
    ) selected;
    PERFORM set_config('app.qr_target_decision_ids',coalesce(array_to_string(decision_ids,','),''),true);
  END IF;
  RETURN QUERY WITH visible AS (
    SELECT q.id,q.code,q."displayCode",q."licenseeId",q."batchId",q.status,
      q."scanCount",q."createdAt",q."scannedAt",q."printedAt",
      l.name AS licensee_name,l.prefix,b.name AS batch_name,b."printedAt" AS batch_printed_at
    FROM public."QRCode" q JOIN public."Licensee" l ON l.id=q."licenseeId" LEFT JOIN public."Batch" b ON b.id=q."batchId"
    WHERE (p_licensee_id IS NULL OR q."licenseeId"=p_licensee_id)
      AND (p_status IS NULL OR q.status::text=p_status)
      AND (nullif(btrim(p_query),'') IS NULL OR q.code ILIKE '%'||btrim(p_query)||'%' OR q."displayCode" ILIKE '%'||btrim(p_query)||'%')
  ), page AS MATERIALIZED (
    SELECT * FROM visible WHERE p_purpose<>'qr-code-read-enriched'
    ORDER BY "displayCode" NULLS LAST,"createdAt",id LIMIT p_limit OFFSET p_offset
  ), selected_page AS MATERIALIZED (
    SELECT * FROM page UNION ALL SELECT * FROM visible WHERE p_purpose='qr-code-read-enriched' AND id=ANY(page_ids)
  ),
  enriched AS (
    SELECT page.*, CASE WHEN d.id IS NOT NULL THEN jsonb_build_object(
      'decisionId',d.id,'decisionVersion',d."decisionVersion",'outcome',d.outcome,'proofTier',d."proofTier",
      'publicOutcome',nullif(btrim(d.metadata->>'publicOutcome'),''),'riskDisposition',nullif(btrim(d.metadata->>'riskDisposition'),''),
      'messageKey',nullif(btrim(d.metadata->>'messageKey'),''),'riskBand',d."riskBand",'replacementStatus',d."replacementStatus",
      'customerTrustLevel',coalesce(trust."trustLevel",d."customerTrustLevel"),'customerTrustReviewState',coalesce(trust."reviewState"::text,'UNREVIEWED'),
      'printTrustState',nullif(btrim(snapshot."lifecycleSnapshot"->>'printTrustState'),''),'labelState',nullif(btrim(snapshot."lifecycleSnapshot"->>'labelState'),''),
      'reasonCodes',array_remove(array_remove(d."reasonCodes",NULL),''),'verifiedAt',to_char(d."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'degradationMode',d."degradationMode",'replacementChainId',nullif(btrim(d.metadata->>'replacementChainId'),''),
      'customerTrustCredentialId',trust.id
    ) END AS decision
    FROM selected_page page
    LEFT JOIN LATERAL (
      SELECT v.id,v."decisionVersion",v.outcome,v."proofTier",v.metadata,v."riskBand",v."replacementStatus",
        v."customerTrustLevel",v."reasonCodes",v."createdAt",v."degradationMode"
      FROM public."VerificationDecision" v
      WHERE p_purpose='qr-code-read-enriched' AND v."qrCodeId"=page.id AND v."licenseeId"=page."licenseeId"
      ORDER BY v."createdAt" DESC,v.id DESC LIMIT 1
    ) d ON true
    LEFT JOIN LATERAL (
      SELECT s."lifecycleSnapshot" FROM public."VerificationEvidenceSnapshot" s WHERE s."verificationDecisionId"=d.id
      ORDER BY s."createdAt" DESC,s.id DESC LIMIT 1
    ) snapshot ON d.id IS NOT NULL
    LEFT JOIN LATERAL (
      SELECT t.id,t."trustLevel",t."reviewState" FROM public."CustomerTrustCredential" t WHERE t."qrCodeId"=page.id
      ORDER BY t."updatedAt" DESC,t.id DESC LIMIT 1
    ) trust ON d.id IS NOT NULL
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id',id,'code',code,'displayCode',"displayCode",'licenseeId',"licenseeId",'batchId',"batchId",'status',status,
    'scanCount',"scanCount",'createdAt',"createdAt",'scannedAt',"scannedAt",'printedAt',"printedAt",
    'licensee',jsonb_build_object('name',licensee_name,'prefix',prefix),
    'batch',CASE WHEN "batchId" IS NULL THEN NULL ELSE jsonb_build_object('id',"batchId",'name',batch_name,'printedAt',batch_printed_at) END
  ) || CASE WHEN p_purpose='qr-code-read-enriched' THEN jsonb_build_object('latestDecision',decision) ELSE '{}'::jsonb END
  ORDER BY "displayCode" NULLS LAST,"createdAt",id),'[]'::jsonb),(SELECT count(*) FROM visible) FROM enriched;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.require_recent_sensitive_session(p_session_id text, p_checked_at timestamp without time zone, p_max_password_age_minutes integer, p_max_mfa_age_minutes integer)
 RETURNS TABLE(authorized boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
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
  SELECT rt."authenticatedAt",rt."mfaVerifiedAt" INTO session_row
    FROM public."RefreshToken" rt
   WHERE rt.id=p_session_id AND rt."userId"=actor."userId"
     AND rt."revokedAt" IS NULL AND rt."expiresAt">p_checked_at;
  RETURN QUERY SELECT FOUND
    AND session_row."authenticatedAt">=p_checked_at-(p_max_password_age_minutes*interval '1 minute')
    AND (
      actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
      OR session_row."mfaVerifiedAt">=p_checked_at-(p_max_mfa_age_minutes*interval '1 minute')
    );
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.revoke_refresh_token_by_id(p_session_id text, p_user_id text, p_reason text, p_revoked_at timestamp without time zone)
 RETURNS TABLE(revoked boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE changed integer;
BEGIN
  IF p_reason IS NULL OR p_reason NOT IN ('SESSION_REVOKED_BY_USER','LOGOUT','STEP_UP_REPLACED') OR p_revoked_at IS NULL
     OR (p_reason<>'SESSION_REVOKED_BY_USER' AND p_session_id IS DISTINCT FROM current_setting('app.auth_session_id',true))
     OR abs(extract(epoch FROM (p_revoked_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'AUTH_SESSION_REVOCATION_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM app_rls.b01_authenticated_actor(p_user_id,current_setting('app.auth_session_id',true),current_setting('app.request_id',true));
  PERFORM set_config('app.auth_session_operation','revoke-one',true),set_config('app.auth_session_target_id',p_session_id,true);
  UPDATE public."RefreshToken" rt SET "revokedAt"=clock_timestamp(),"revokedReason"=p_reason,"lastUsedAt"=clock_timestamp(),
    "sessionCapabilityRevokedAt"=clock_timestamp(),"sessionCapabilityRevokedReason"=p_reason
  WHERE rt.id=p_session_id AND rt."userId"=p_user_id AND rt."revokedAt" IS NULL;
  GET DIAGNOSTICS changed=ROW_COUNT;
  RETURN QUERY SELECT changed=1;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.risk_analytics_snapshot(p_capability text, p_purpose text, p_request_id text, p_licensee_id text, p_expected_user_id text, p_lookback_hours integer, p_limit integer, p_checked_at timestamp without time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record;
  tenant record;
  result jsonb;
  policy_payload jsonb;
  batches_payload jsonb;
  scans_payload jsonb;
  alerts_payload jsonb;
  qrs_payload jsonb;
  manufacturers_payload jsonb;
  manufacturer_links_payload jsonb;
  incidents_payload jsonb;
  policy_rules_payload jsonb;
  audit_id text := gen_random_uuid()::text;
  scan_count integer;
  batch_count integer;
  alert_count integer;
BEGIN
  IF p_purpose NOT IN ('tenant-risk-analytics','tenant-policy-config-read')
     OR p_request_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR p_licensee_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR p_expected_user_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
     OR p_lookback_hours NOT BETWEEN 1 AND 720
     OR p_limit NOT BETWEEN 1 AND 200
     OR p_checked_at IS NULL
  THEN RAISE EXCEPTION 'RISK_ANALYTICS_DENIED' USING ERRCODE='42501'; END IF;

  SELECT * INTO STRICT actor
    FROM app_auth.require_authenticated_session(p_capability,p_purpose,p_request_id);
  IF actor."userId" IS DISTINCT FROM p_expected_user_id
     OR actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
     OR (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND
         (actor."organizationId" IS NOT NULL OR actor."licenseeId" IS NOT NULL OR actor.assurance <> 'ADMIN_MFA'))
     OR (actor.role='LICENSEE_ADMIN' AND actor."licenseeId" IS DISTINCT FROM p_licensee_id)
  THEN RAISE EXCEPTION 'RISK_ANALYTICS_DENIED' USING ERRCODE='42501'; END IF;

  PERFORM set_config('app.risk_analytics_operation','snapshot',true),
          set_config('app.risk_analytics_user_id',actor."userId",true),
          set_config('app.risk_analytics_licensee_id',p_licensee_id,true),
          set_config('app.risk_analytics_organization_id','',true),
          set_config('app.risk_analytics_audit_id',audit_id,true);

  SELECT l.id,l."orgId" INTO tenant
    FROM public."Licensee" l
   WHERE l.id=p_licensee_id AND l."isActive" AND l."suspendedAt" IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'RISK_ANALYTICS_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.risk_analytics_organization_id',tenant."orgId",true);
  IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=tenant."orgId" AND o."isActive")
     OR (actor.role='LICENSEE_ADMIN' AND actor."organizationId" IS DISTINCT FROM tenant."orgId")
  THEN RAISE EXCEPTION 'RISK_ANALYTICS_DENIED' USING ERRCODE='42501'; END IF;

  IF p_purpose='tenant-policy-config-read' THEN
    SELECT to_jsonb(policy) INTO policy_payload FROM (
      SELECT p.id,p."licenseeId",p."autoBlockEnabled",p."autoBlockBatchOnVelocity",p."multiScanThreshold",
        p."geoDriftThresholdKm",p."velocitySpikeThresholdPerMin",p."stuckBatchHours",p."createdAt",p."updatedAt"
      FROM public."SecurityPolicy" p WHERE p."licenseeId"=p_licensee_id
    ) policy;
    RETURN coalesce(policy_payload,jsonb_build_object(
      'id',NULL,'licenseeId',p_licensee_id,'autoBlockEnabled',true,'autoBlockBatchOnVelocity',false,
      'multiScanThreshold',2,'geoDriftThresholdKm',300,'velocitySpikeThresholdPerMin',80,'stuckBatchHours',24,
      'createdAt',NULL,'updatedAt',NULL
    ));
  END IF;

  SELECT count(*) INTO batch_count FROM public."Batch" b WHERE b."licenseeId"=p_licensee_id;
  SELECT count(*) INTO scan_count FROM public."QrScanLog" s
   WHERE s."licenseeId"=p_licensee_id AND s."batchId" IS NOT NULL
     AND s."scannedAt" BETWEEN p_checked_at-(p_lookback_hours||' hours')::interval AND p_checked_at;
  SELECT count(*) INTO alert_count FROM public."PolicyAlert" a
   WHERE a."licenseeId"=p_licensee_id AND a."batchId" IS NOT NULL AND a."acknowledgedAt" IS NULL;
  IF batch_count>5000 OR scan_count>50000 OR alert_count>50000 THEN
    RAISE EXCEPTION 'RISK_ANALYTICS_DIMENSION_LIMIT' USING ERRCODE='22023';
  END IF;

  SELECT COALESCE(jsonb_build_object(
      'multiScanThreshold',p."multiScanThreshold",
      'geoDriftThresholdKm',p."geoDriftThresholdKm",
      'velocitySpikeThresholdPerMin',p."velocitySpikeThresholdPerMin"
    ),'{"multiScanThreshold":2,"geoDriftThresholdKm":300,"velocitySpikeThresholdPerMin":80}'::jsonb)
    INTO policy_payload
    FROM public."SecurityPolicy" p WHERE p."licenseeId"=p_licensee_id LIMIT 1;
  policy_payload := COALESCE(policy_payload,'{"multiScanThreshold":2,"geoDriftThresholdKm":300,"velocitySpikeThresholdPerMin":80}'::jsonb);

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id',b.id,'name',b.name,'licenseeId',b."licenseeId",'manufacturerId',b."manufacturerId"
    ) ORDER BY b.id),'[]'::jsonb)
    INTO batches_payload FROM public."Batch" b WHERE b."licenseeId"=p_licensee_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id',s.id,'licenseeId',s."licenseeId",'qrCodeId',s."qrCodeId",'batchId',s."batchId",
      'latitude',s.latitude,'longitude',s.longitude,'scannedAt',s."scannedAt",
      'qrCode',CASE WHEN q.id IS NULL THEN NULL ELSE jsonb_build_object('id',q.id,'licenseeId',q."licenseeId",'batchId',q."batchId") END,
      'batch',CASE WHEN b.id IS NULL THEN NULL ELSE jsonb_build_object('id',b.id,'licenseeId',b."licenseeId") END
    ) ORDER BY s."batchId",s."qrCodeId",s."scannedAt",s.id),'[]'::jsonb)
    INTO scans_payload
    FROM public."QrScanLog" s
    LEFT JOIN public."QRCode" q ON q.id=s."qrCodeId"
    LEFT JOIN public."Batch" b ON b.id=s."batchId"
   WHERE s."licenseeId"=p_licensee_id AND s."batchId" IS NOT NULL
     AND s."scannedAt" BETWEEN p_checked_at-(p_lookback_hours||' hours')::interval AND p_checked_at;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id',a.id,'licenseeId',a."licenseeId",'batchId',a."batchId",'qrCodeId',a."qrCodeId",
      'manufacturerId',a."manufacturerId",'incidentId',a."incidentId",
      'policyRuleId',a."policyRuleId",'acknowledgedAt',a."acknowledgedAt"
    ) ORDER BY a."batchId",a.id),'[]'::jsonb)
    INTO alerts_payload FROM public."PolicyAlert" a
   WHERE a."licenseeId"=p_licensee_id AND a."batchId" IS NOT NULL AND a."acknowledgedAt" IS NULL;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id',q.id,'licenseeId',q."licenseeId",'batchId',q."batchId",'scanCount',q."scanCount"
    ) ORDER BY q.id),'[]'::jsonb)
    INTO qrs_payload FROM public."QRCode" q WHERE q."licenseeId"=p_licensee_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('id',u.id,'name',u.name) ORDER BY u.id),'[]'::jsonb)
    INTO manufacturers_payload
    FROM public."User" u
   WHERE u.role IN (
       'MANUFACTURER_ADMIN'::public."UserRole",
       'MANUFACTURER'::public."UserRole",
       'MANUFACTURER_USER'::public."UserRole"
     )
     AND u."isActive" AND u.status='ACTIVE'::public."UserStatus"
     AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL
     AND EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=u.id AND ml."licenseeId"=p_licensee_id);

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'manufacturerId',ml."manufacturerId",'licenseeId',ml."licenseeId"
    ) ORDER BY ml."manufacturerId"),'[]'::jsonb)
    INTO manufacturer_links_payload
    FROM public."ManufacturerLicenseeLink" ml WHERE ml."licenseeId"=p_licensee_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('id',i.id,'licenseeId',i."licenseeId") ORDER BY i.id),'[]'::jsonb)
    INTO incidents_payload FROM public."Incident" i WHERE i."licenseeId"=p_licensee_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id',r.id,'licenseeId',r."licenseeId",'orgId',r."orgId",
      'manufacturerId',r."manufacturerId",'isActive',r."isActive"
    ) ORDER BY r.id),'[]'::jsonb)
    INTO policy_rules_payload
    FROM public."PolicyRule" r
   WHERE r."licenseeId"=p_licensee_id OR r."orgId"=tenant."orgId"
      OR EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml
        WHERE ml."licenseeId"=p_licensee_id AND ml."manufacturerId"=r."manufacturerId");

  result := jsonb_build_object(
    'organizationId',tenant."orgId",
    'policy',policy_payload,
    'batches',batches_payload,
    'scanLogs',scans_payload,
    'alerts',alerts_payload,
    'qrs',qrs_payload,
    'manufacturers',manufacturers_payload,
    'manufacturerLinks',manufacturer_links_payload,
    'incidents',incidents_payload,
    'policyRules',policy_rules_payload
  );

  INSERT INTO public."AuditLog"
    (id,"userId","orgId","licenseeId",action,"entityType","entityId",details)
  VALUES (audit_id,actor."userId",tenant."orgId",p_licensee_id,'RISK_ANALYTICS_READ','Licensee',p_licensee_id,
    jsonb_build_object('requestId',p_request_id,'purposeCode',p_purpose,'lookbackHours',p_lookback_hours,
      'limit',p_limit,'analyzedBatchCount',batch_count,'scanRows',scan_count,'openAlertRows',alert_count,
      'workflowId','workflow-internal-backend-src-services-analytics-service-ts-get-risk-analytics',
      'route','GET /api/analytics/risk-scores'));

  RETURN result;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.session_c_admin_command(p_capability text, p_purpose text, p_request_id text, p_command text, payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  actor record; target text; target_licensee text; target_org text; target_role text; new_user_id text;
  result jsonb; patch jsonb; hard_delete boolean; remaining record; affected integer:=0;
  idempotency_key text; key_hash text; request_hash text; prior record;
  audit_details jsonb:=coalesce(payload->'audit','{}'::jsonb); audit_action text; audit_entity text; audit_licensee text;
BEGIN
  IF jsonb_typeof(payload)<>'object' OR p_purpose IS DISTINCT FROM 'administration-'||p_command
     OR p_command NOT IN ('create-licensee','update-licensee','delete-licensee','create-user','update-user','delete-user','restore-manufacturer') THEN
    RAISE EXCEPTION 'SESSION_C_UNKNOWN_COMMAND' USING ERRCODE='42501';
  END IF;
  SELECT * INTO STRICT actor FROM app_rls.session_c_bind_admin(p_capability,p_purpose,p_request_id,p_command NOT LIKE '%licensee');

  IF p_command='create-licensee' THEN
    target:=payload->>'id'; idempotency_key:=NULLIF(btrim(payload->>'idempotencyKey'),'');
    IF target !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR length(btrim(coalesce(payload->'licensee'->>'name',''))) NOT BETWEEN 2 AND 200
       OR upper(coalesce(payload->'licensee'->>'prefix','')) !~ '^[A-Z0-9]{1,5}$'
       OR lower(coalesce(payload->'admin'->>'email','')) !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
       OR length(btrim(coalesce(payload->'admin'->>'name',''))) NOT BETWEEN 2 AND 120
       OR (NOT coalesce((payload->'admin'->>'sendInvite')::boolean,false) AND coalesce(payload->'admin'->>'passwordHash','') NOT LIKE '$argon2%') THEN
      RAISE EXCEPTION 'SESSION_C_INVALID_INPUT';
    END IF;
    PERFORM app_rls.session_c_set_target(target,target,NULL,lower(payload->'admin'->>'email'),upper(payload->'licensee'->>'prefix'));
    IF idempotency_key IS NOT NULL THEN
      key_hash:=encode(sha256(convert_to(actor."userId"||'|'||p_purpose||'|'||idempotency_key,'UTF8')),'hex');
      request_hash:=encode(sha256(convert_to((payload-'idempotencyKey'-'id'-'audit')::text,'UTF8')),'hex');
      PERFORM set_config('app.admin_mutation_idempotency_hash',key_hash,true),pg_advisory_xact_lock(hashtextextended(key_hash,0));
      SELECT "requestHash","completedAt","responsePayload" INTO prior FROM public."ActionIdempotencyKey" WHERE "keyHash"=key_hash FOR UPDATE;
      IF FOUND THEN
        IF prior."requestHash" IS DISTINCT FROM request_hash THEN RAISE EXCEPTION 'SESSION_C_IDEMPOTENCY_CONFLICT'; END IF;
        IF prior."completedAt" IS NULL THEN RAISE EXCEPTION 'SESSION_C_IDEMPOTENCY_IN_PROGRESS'; END IF;
        RETURN coalesce(prior."responsePayload",'{}'::jsonb)||'{"replayed":true}'::jsonb;
      END IF;
      INSERT INTO public."ActionIdempotencyKey" (id,"keyHash",action,scope,"requestHash","expiresAt")
      VALUES (gen_random_uuid()::text,key_hash,'licensee.create',actor."userId",request_hash,transaction_timestamp()+interval '30 minutes');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(upper(payload->'licensee'->>'prefix'),0));
    IF EXISTS (SELECT 1 FROM public."Licensee" WHERE prefix=upper(payload->'licensee'->>'prefix'))
       OR EXISTS (SELECT 1 FROM public."User" WHERE email=lower(payload->'admin'->>'email')) THEN
      RAISE EXCEPTION 'SESSION_C_DUPLICATE_LICENSEE_OR_ADMIN';
    END IF;
    INSERT INTO public."Organization" (id,name,"isActive","updatedAt") VALUES
      (target,payload->'licensee'->>'name',coalesce((payload->'licensee'->>'isActive')::boolean,true),transaction_timestamp());
    INSERT INTO public."Licensee" (id,"orgId",name,prefix,description,"brandName",location,website,"supportEmail","supportPhone","isActive","updatedAt") VALUES
      (target,target,payload->'licensee'->>'name',upper(payload->'licensee'->>'prefix'),payload->'licensee'->>'description',payload->'licensee'->>'brandName',
       payload->'licensee'->>'location',payload->'licensee'->>'website',payload->'licensee'->>'supportEmail',payload->'licensee'->>'supportPhone',
       coalesce((payload->'licensee'->>'isActive')::boolean,true),transaction_timestamp());
    IF NOT coalesce((payload->'admin'->>'sendInvite')::boolean,false) THEN
      new_user_id:=gen_random_uuid()::text; PERFORM app_rls.session_c_set_target(target,target,new_user_id,lower(payload->'admin'->>'email'),upper(payload->'licensee'->>'prefix'));
      INSERT INTO public."User" (id,email,"passwordHash",name,role,"orgId","licenseeId",status,"isActive","emailVerifiedAt","updatedAt") VALUES
        (new_user_id,lower(payload->'admin'->>'email'),payload->'admin'->>'passwordHash',payload->'admin'->>'name','LICENSEE_ADMIN'::public."UserRole",
         target,target,'ACTIVE'::public."UserStatus",true,transaction_timestamp(),transaction_timestamp());
    END IF;
    SELECT jsonb_build_object('licensee',jsonb_build_object(
      'id',l.id,'orgId',l."orgId",'name',l.name,'prefix',l.prefix,'description',l.description,
      'brandName',l."brandName",'location',l.location,'website',l.website,'supportEmail',l."supportEmail",
      'supportPhone',l."supportPhone",'metadata',l.metadata,'isActive',l."isActive",
      'suspendedAt',l."suspendedAt",'suspendedReason',l."suspendedReason",
      'createdAt',l."createdAt",'updatedAt',l."updatedAt"
    ),'adminUser',(
      SELECT app_rls.session_c_user_projection(u.id) FROM public."User" u WHERE u."licenseeId"=target AND u.role='LICENSEE_ADMIN'::public."UserRole" LIMIT 1
    ),'replayed',false) INTO result FROM public."Licensee" l WHERE l.id=target;
    PERFORM app_rls.session_c_write_audit(actor."userId",target,target,
      CASE WHEN coalesce((payload->'admin'->>'sendInvite')::boolean,false) THEN 'CREATE_LICENSEE_WITH_ADMIN_INVITE' ELSE 'CREATE_LICENSEE_WITH_ADMIN' END,
      'Licensee',target,jsonb_build_object('workflowId','workflow-http-backend-src-controllers-licensee-controller-ts-create-licensee','requestId',p_request_id,
        'purposeCode',p_purpose,'licenseeName',payload->'licensee'->>'name','prefix',upper(payload->'licensee'->>'prefix'),
        'adminEmail',audit_details->>'adminEmail','sendInvite',coalesce((payload->'admin'->>'sendInvite')::boolean,false)),
      audit_details->>'ipHash',audit_details->>'userAgent');
    IF key_hash IS NOT NULL THEN UPDATE public."ActionIdempotencyKey" SET "statusCode"=201,"responsePayload"=result,"completedAt"=transaction_timestamp() WHERE "keyHash"=key_hash; END IF;
    RETURN result;
  END IF;

  target:=payload->>'id';
  IF target !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN RAISE EXCEPTION 'SESSION_C_INVALID_INPUT'; END IF;
  PERFORM app_rls.session_c_set_target(NULL,NULL,target,NULL,NULL),pg_advisory_xact_lock(hashtextextended(target,0));

  IF p_command IN ('update-licensee','delete-licensee') THEN
    PERFORM app_rls.session_c_set_target(target,NULL,NULL,NULL,NULL);
    SELECT id,"orgId" INTO target_licensee,target_org FROM public."Licensee" WHERE id=target;
    IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_LICENSEE_NOT_FOUND'; END IF;
    PERFORM app_rls.session_c_set_target(target_licensee,target_org,NULL,NULL,NULL);
    PERFORM 1 FROM public."Licensee" WHERE id=target AND "orgId"=target_org FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_LICENSEE_NOT_FOUND'; END IF;
    IF p_command='update-licensee' THEN
      patch:=coalesce(payload->'patch','{}'::jsonb);
      IF jsonb_typeof(patch)<>'object' OR EXISTS (SELECT 1 FROM jsonb_object_keys(patch) k WHERE k NOT IN ('name','description','brandName','location','website','supportEmail','supportPhone','isActive')) THEN RAISE EXCEPTION 'SESSION_C_INVALID_INPUT'; END IF;
      UPDATE public."Licensee" SET
        name=CASE WHEN patch?'name' THEN patch->>'name' ELSE name END,
        description=CASE WHEN patch?'description' THEN patch->>'description' ELSE description END,
        "brandName"=CASE WHEN patch?'brandName' THEN patch->>'brandName' ELSE "brandName" END,
        location=CASE WHEN patch?'location' THEN patch->>'location' ELSE location END,
        website=CASE WHEN patch?'website' THEN patch->>'website' ELSE website END,
        "supportEmail"=CASE WHEN patch?'supportEmail' THEN patch->>'supportEmail' ELSE "supportEmail" END,
        "supportPhone"=CASE WHEN patch?'supportPhone' THEN patch->>'supportPhone' ELSE "supportPhone" END,
        "isActive"=CASE WHEN patch?'isActive' THEN (patch->>'isActive')::boolean ELSE "isActive" END,"updatedAt"=transaction_timestamp()
      WHERE id=target;
      SELECT jsonb_build_object('licensee',jsonb_build_object(
        'id',l.id,'orgId',l."orgId",'name',l.name,'prefix',l.prefix,'description',l.description,
        'brandName',l."brandName",'location',l.location,'website',l.website,'supportEmail',l."supportEmail",
        'supportPhone',l."supportPhone",'metadata',l.metadata,'isActive',l."isActive",
        'suspendedAt',l."suspendedAt",'suspendedReason',l."suspendedReason",
        'createdAt',l."createdAt",'updatedAt',l."updatedAt"
      )) INTO result FROM public."Licensee" l WHERE l.id=target;
      PERFORM app_rls.session_c_write_audit(actor."userId",target_org,target,'UPDATE_LICENSEE','Licensee',target,
        jsonb_build_object('workflowId','workflow-http-backend-src-controllers-licensee-controller-ts-update-licensee','requestId',p_request_id,'purposeCode',p_purpose,'changed',coalesce(audit_details->'changed','[]'::jsonb)),audit_details->>'ipHash',audit_details->>'userAgent');
      RETURN result;
    END IF;
    IF EXISTS (SELECT 1 FROM public."User" WHERE "licenseeId"=target) OR EXISTS (SELECT 1 FROM public."Batch" WHERE "licenseeId"=target)
       OR EXISTS (SELECT 1 FROM public."QRRange" WHERE "licenseeId"=target) OR EXISTS (SELECT 1 FROM public."QRCode" WHERE "licenseeId"=target) THEN
      RAISE EXCEPTION 'SESSION_C_LICENSEE_LINKED_DATA';
    END IF;
    DELETE FROM public."Licensee" WHERE id=target;
    PERFORM app_rls.session_c_write_audit(actor."userId",target_org,NULL,'HARD_DELETE_LICENSEE','Licensee',target,
      jsonb_build_object('workflowId','workflow-http-backend-src-controllers-licensee-controller-ts-delete-licensee','requestId',p_request_id,'purposeCode',p_purpose),audit_details->>'ipHash',audit_details->>'userAgent');
    RETURN jsonb_build_object('licenseeId',target_licensee,'organizationId',target_org);
  END IF;

  IF p_command='create-user' THEN
    target_licensee:=payload->>'licenseeId'; target_role:=payload->>'role'; new_user_id:=gen_random_uuid()::text;
    IF target_licensee !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR target_role NOT IN ('LICENSEE_ADMIN','MANUFACTURER_ADMIN') OR lower(coalesce(payload->>'email','')) !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
       OR coalesce(payload->>'passwordHash','') NOT LIKE '$argon2%' THEN RAISE EXCEPTION 'SESSION_C_INVALID_INPUT'; END IF;
    IF actor.role='LICENSEE_ADMIN' AND (actor."licenseeId" IS DISTINCT FROM target_licensee OR target_role<>'MANUFACTURER_ADMIN') THEN RAISE EXCEPTION 'SESSION_C_FOREIGN_SCOPE'; END IF;
    PERFORM app_rls.session_c_set_target(target_licensee,NULL,new_user_id,lower(payload->>'email'),NULL),
            pg_advisory_xact_lock(hashtextextended(target_licensee,0));
    SELECT l."orgId" INTO target_org FROM public."Licensee" l
      WHERE l.id=target_licensee AND l."isActive" AND l."suspendedAt" IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_LICENSEE_NOT_FOUND'; END IF;
    IF actor.role='LICENSEE_ADMIN' AND actor."organizationId" IS DISTINCT FROM target_org THEN RAISE EXCEPTION 'SESSION_C_FOREIGN_SCOPE'; END IF;
    PERFORM app_rls.session_c_set_target(target_licensee,target_org,new_user_id,lower(payload->>'email'),NULL);
    IF NOT EXISTS (SELECT 1 FROM public."Organization" o WHERE o.id=target_org AND o."isActive") THEN
      RAISE EXCEPTION 'SESSION_C_LICENSEE_NOT_FOUND';
    END IF;
    BEGIN
      INSERT INTO public."User" (id,email,"passwordHash",name,role,"orgId","licenseeId",location,website,status,"isActive","emailVerifiedAt","updatedAt") VALUES
        (new_user_id,lower(payload->>'email'),payload->>'passwordHash',payload->>'name',target_role::public."UserRole",target_org,target_licensee,
         payload->>'location',payload->>'website','ACTIVE'::public."UserStatus",true,transaction_timestamp(),transaction_timestamp());
    EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'SESSION_C_DUPLICATE_USER'; END;
    IF target_role='MANUFACTURER_ADMIN' THEN INSERT INTO public."ManufacturerLicenseeLink" ("manufacturerId","licenseeId","isPrimary","updatedAt") VALUES (new_user_id,target_licensee,true,transaction_timestamp()); END IF;
    result:=jsonb_build_object('user',app_rls.session_c_user_projection(new_user_id),'licenseeId',target_licensee,'organizationId',target_org);
    PERFORM app_rls.session_c_write_audit(actor."userId",target_org,target_licensee,'CREATE_USER','User',new_user_id,
      jsonb_build_object('workflowId','workflow-http-backend-src-controllers-user-controller-ts-create-user','requestId',p_request_id,'purposeCode',p_purpose,'role',target_role),audit_details->>'ipHash',audit_details->>'userAgent');
    RETURN result;
  END IF;

  SELECT u."licenseeId",u."orgId",u.role::text INTO target_licensee,target_org,target_role FROM public."User" u WHERE u.id=target FOR UPDATE;
  IF NOT FOUND OR target_role<>'MANUFACTURER_ADMIN' OR target=actor."userId" THEN RAISE EXCEPTION 'SESSION_C_USER_NOT_FOUND'; END IF;
  PERFORM app_rls.session_c_set_target(target_licensee,target_org,target,NULL,NULL);
  IF actor.role='LICENSEE_ADMIN' AND NOT EXISTS (SELECT 1 FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=target AND ml."licenseeId"=actor."licenseeId") THEN RAISE EXCEPTION 'SESSION_C_FOREIGN_SCOPE'; END IF;

  IF p_command='update-user' THEN
    patch:=coalesce(payload->'patch','{}'::jsonb);
    IF jsonb_typeof(patch)<>'object' OR EXISTS (SELECT 1 FROM jsonb_object_keys(patch) k WHERE k NOT IN ('name','email','passwordHash','isActive','licenseeId','location','website'))
       OR (patch?'passwordHash' AND patch->>'passwordHash' NOT LIKE '$argon2%') THEN RAISE EXCEPTION 'SESSION_C_INVALID_INPUT'; END IF;
    IF patch?'licenseeId' THEN
      IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN RAISE EXCEPTION 'SESSION_C_WRONG_ROLE'; END IF;
      target_licensee:=patch->>'licenseeId'; PERFORM app_rls.session_c_set_target(target_licensee,NULL,target,NULL,NULL);
      SELECT l."orgId" INTO target_org FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId" WHERE l.id=target_licensee AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
      IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_C_LICENSEE_NOT_FOUND'; END IF;
      PERFORM app_rls.session_c_set_target(target_licensee,target_org,target,NULL,NULL);
      UPDATE public."ManufacturerLicenseeLink" SET "isPrimary"=false,"updatedAt"=transaction_timestamp() WHERE "manufacturerId"=target AND "isPrimary";
      INSERT INTO public."ManufacturerLicenseeLink" ("manufacturerId","licenseeId","isPrimary","updatedAt") VALUES (target,target_licensee,true,transaction_timestamp())
      ON CONFLICT ("manufacturerId","licenseeId") DO UPDATE SET "isPrimary"=true,"updatedAt"=transaction_timestamp();
    END IF;
    UPDATE public."User" SET name=CASE WHEN patch?'name' THEN patch->>'name' ELSE name END,email=CASE WHEN patch?'email' THEN lower(patch->>'email') ELSE email END,
      "passwordHash"=CASE WHEN patch?'passwordHash' THEN patch->>'passwordHash' ELSE "passwordHash" END,location=CASE WHEN patch?'location' THEN patch->>'location' ELSE location END,
      website=CASE WHEN patch?'website' THEN patch->>'website' ELSE website END,"licenseeId"=target_licensee,"orgId"=target_org,
      "isActive"=CASE WHEN patch?'isActive' THEN (patch->>'isActive')::boolean ELSE "isActive" END,
      status=CASE WHEN patch?'isActive' AND NOT (patch->>'isActive')::boolean THEN 'DISABLED'::public."UserStatus" WHEN patch?'isActive' THEN 'ACTIVE'::public."UserStatus" ELSE status END,
      "deletedAt"=CASE WHEN patch?'isActive' AND NOT (patch->>'isActive')::boolean THEN transaction_timestamp() WHEN patch?'isActive' THEN NULL ELSE "deletedAt" END,
      "disabledAt"=CASE WHEN patch?'isActive' AND NOT (patch->>'isActive')::boolean THEN transaction_timestamp() WHEN patch?'isActive' THEN NULL ELSE "disabledAt" END,"updatedAt"=transaction_timestamp() WHERE id=target;
    IF (patch?'isActive' AND NOT (patch->>'isActive')::boolean) OR patch?'passwordHash' THEN
      UPDATE public."RefreshToken" SET "revokedAt"=transaction_timestamp(),"revokedReason"='ACCOUNT_SECURITY_CHANGE',
        "sessionCapabilityRevokedAt"=coalesce("sessionCapabilityRevokedAt",transaction_timestamp()),"sessionCapabilityRevokedReason"=coalesce("sessionCapabilityRevokedReason",'ACCOUNT_SECURITY_CHANGE')
      WHERE "userId"=target AND "revokedAt" IS NULL;
    END IF;
    result:=jsonb_build_object('user',app_rls.session_c_user_projection(target),'licenseeId',target_licensee,'organizationId',target_org,'scopedLicenseeId',CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor."licenseeId" ELSE target_licensee END);
    PERFORM app_rls.session_c_write_audit(actor."userId",target_org,target_licensee,'UPDATE_USER','User',target,
      jsonb_build_object('workflowId','workflow-http-backend-src-controllers-user-controller-ts-update-user','requestId',p_request_id,'purposeCode',p_purpose,'changed',coalesce(audit_details->'changed','[]'::jsonb)),audit_details->>'ipHash',audit_details->>'userAgent');
    RETURN result;
  END IF;

  IF p_command='delete-user' THEN
    hard_delete:=coalesce((payload->>'hard')::boolean,false);
    IF hard_delete THEN
      IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN RAISE EXCEPTION 'SESSION_C_WRONG_ROLE'; END IF;
      UPDATE public."Batch" SET "manufacturerId"=NULL,"updatedAt"=transaction_timestamp() WHERE "manufacturerId"=target; GET DIAGNOSTICS affected=ROW_COUNT;
      DELETE FROM public."User" WHERE id=target; audit_action:='HARD_DELETE_MANUFACTURER'; audit_licensee:=target_licensee;
      result:=jsonb_build_object('deletedId',target,'hard',true,'unassignedBatches',affected);
    ELSIF actor.role='LICENSEE_ADMIN' THEN
      target_licensee:=actor."licenseeId"; target_org:=actor."organizationId"; PERFORM app_rls.session_c_set_target(target_licensee,target_org,target,NULL,NULL);
      IF EXISTS (SELECT 1 FROM public."Batch" WHERE "manufacturerId"=target AND "licenseeId"=target_licensee) THEN RAISE EXCEPTION 'SESSION_C_ASSIGNED_BATCHES'; END IF;
      DELETE FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"=target AND "licenseeId"=target_licensee;
      SELECT "licenseeId","isPrimary" INTO remaining FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"=target ORDER BY "isPrimary" DESC,"createdAt" LIMIT 1 FOR UPDATE;
      IF NOT FOUND THEN
        UPDATE public."User" SET "isActive"=false,status='DISABLED'::public."UserStatus","deletedAt"=transaction_timestamp(),"disabledAt"=transaction_timestamp(),"licenseeId"=NULL,"orgId"=NULL,"updatedAt"=transaction_timestamp() WHERE id=target;
        UPDATE public."RefreshToken" SET "revokedAt"=transaction_timestamp(),"revokedReason"='ACCOUNT_DISABLED',"sessionCapabilityRevokedAt"=coalesce("sessionCapabilityRevokedAt",transaction_timestamp()),"sessionCapabilityRevokedReason"=coalesce("sessionCapabilityRevokedReason",'ACCOUNT_DISABLED') WHERE "userId"=target AND "revokedAt" IS NULL;
      ELSE
        UPDATE public."ManufacturerLicenseeLink" SET "isPrimary"=("licenseeId"=remaining."licenseeId"),"updatedAt"=transaction_timestamp() WHERE "manufacturerId"=target;
        UPDATE public."User" SET "licenseeId"=remaining."licenseeId","orgId"=(SELECT "orgId" FROM public."Licensee" WHERE id=remaining."licenseeId"),"updatedAt"=transaction_timestamp() WHERE id=target;
      END IF;
      audit_action:='UNLINK_MANUFACTURER_FROM_LICENSEE'; audit_licensee:=target_licensee;
      result:=jsonb_build_object('deletedId',target,'hard',false,'unlinkedLicenseeId',target_licensee);
    ELSE
      UPDATE public."User" SET "isActive"=false,status='DISABLED'::public."UserStatus","deletedAt"=transaction_timestamp(),"disabledAt"=transaction_timestamp(),"updatedAt"=transaction_timestamp() WHERE id=target;
      UPDATE public."RefreshToken" SET "revokedAt"=transaction_timestamp(),"revokedReason"='ACCOUNT_DISABLED',"sessionCapabilityRevokedAt"=coalesce("sessionCapabilityRevokedAt",transaction_timestamp()),"sessionCapabilityRevokedReason"=coalesce("sessionCapabilityRevokedReason",'ACCOUNT_DISABLED') WHERE "userId"=target AND "revokedAt" IS NULL;
      audit_action:='SOFT_DELETE_MANUFACTURER'; audit_licensee:=target_licensee;
      result:=jsonb_build_object('deletedId',target,'hard',false,'id',target,'isActive',false,'deletedAt',transaction_timestamp());
    END IF;
    PERFORM app_rls.session_c_write_audit(actor."userId",target_org,audit_licensee,audit_action,'User',target,
      jsonb_build_object('workflowId','workflow-http-backend-src-controllers-user-controller-ts-delete-user','requestId',p_request_id,'purposeCode',p_purpose,'hard',hard_delete),audit_details->>'ipHash',audit_details->>'userAgent');
    RETURN jsonb_build_object('licenseeId',audit_licensee,'organizationId',target_org,'auditAction',audit_action,'response',result);
  END IF;

  IF p_command='restore-manufacturer' THEN
    IF actor.role='LICENSEE_ADMIN' THEN target_licensee:=actor."licenseeId"; target_org:=actor."organizationId"; END IF;
    IF target_licensee IS NULL OR NOT EXISTS (SELECT 1 FROM public."Licensee" l JOIN public."Organization" o ON o.id=l."orgId" WHERE l.id=target_licensee AND l."orgId"=target_org AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive") THEN RAISE EXCEPTION 'SESSION_C_FOREIGN_SCOPE'; END IF;
    PERFORM app_rls.session_c_set_target(target_licensee,target_org,target,NULL,NULL);
    INSERT INTO public."ManufacturerLicenseeLink" ("manufacturerId","licenseeId","isPrimary","updatedAt")
    SELECT target,target_licensee,NOT EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml WHERE ml."manufacturerId"=target AND ml."isPrimary"
    ),transaction_timestamp()
    ON CONFLICT ("manufacturerId","licenseeId") DO UPDATE SET "updatedAt"=transaction_timestamp();
    UPDATE public."User" SET "isActive"=true,status='ACTIVE'::public."UserStatus","deletedAt"=NULL,"disabledAt"=NULL,"licenseeId"=target_licensee,"orgId"=target_org,"updatedAt"=transaction_timestamp() WHERE id=target;
    result:=jsonb_build_object('id',target,'isActive',true,'deletedAt',NULL);
    PERFORM app_rls.session_c_write_audit(actor."userId",target_org,target_licensee,'RESTORE_MANUFACTURER','User',target,
      jsonb_build_object('workflowId','workflow-http-backend-src-controllers-user-controller-ts-restore-manufacturer','requestId',p_request_id,'purposeCode',p_purpose,'licenseeId',target_licensee),audit_details->>'ipHash',audit_details->>'userAgent');
    RETURN jsonb_build_object('licenseeId',target_licensee,'organizationId',target_org,'auditAction','RESTORE_MANUFACTURER','response',result);
  END IF;
  RAISE EXCEPTION 'SESSION_C_UNKNOWN_COMMAND';
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.update_authenticated_profile(p_name text, p_email_change_requested boolean, p_audit_pending_email text, p_changed_at timestamp without time zone)
 RETURNS TABLE(id text, email text, name text, role text, "licenseeId" text, "orgId" text, "emailVerifiedAt" timestamp without time zone, "pendingEmail" text, "pendingEmailRequestedAt" timestamp without time zone, "isActive" boolean, status text, "deletedAt" timestamp without time zone, "disabledAt" timestamp without time zone, "createdAt" timestamp without time zone, "licenseeRecordId" text, "licenseeName" text, "licenseePrefix" text, "licenseeBrandName" text, "licenseeOrgId" text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE actor record; audit_id text := gen_random_uuid()::text;
BEGIN
  IF p_changed_at IS NULL OR abs(extract(epoch FROM (p_changed_at-clock_timestamp())))>300
     OR (p_name IS NOT NULL AND length(btrim(p_name)) NOT BETWEEN 2 AND 80)
     OR (p_email_change_requested AND NOT EXISTS (
       SELECT 1 FROM public."User" pending_actor
        WHERE pending_actor.id=current_setting('app.user_id',true)
          AND lower(pending_actor."pendingEmail")=lower(btrim(coalesce(p_audit_pending_email,'')))
     )) THEN
    RAISE EXCEPTION 'AUTH_PROFILE_UPDATE_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id',true),
    current_setting('app.auth_session_id',true),
    current_setting('app.request_id',true)
  );
  PERFORM set_config('app.auth_closure_operation','profile-update',true);
  UPDATE public."User" u SET name=coalesce(btrim(p_name),u.name),"updatedAt"=p_changed_at
   WHERE u.id=actor."userId";
  IF NOT FOUND THEN RAISE EXCEPTION 'AUTH_PROFILE_UPDATE_DENIED' USING ERRCODE='42501'; END IF;
  INSERT INTO public."AuditLogOutbox"(id,payload,"requestId","organizationId","licenseeId","initiatingUserId","initiatingActorRoleSnapshot","expiresAt","updatedAt")
  VALUES (
    audit_id,
    jsonb_build_object('userId',actor."userId",'action','AUTH_PROFILE_UPDATED','entityType','User','entityId',actor."userId",
      'details',jsonb_build_object('nameChanged',p_name IS NOT NULL,'emailChangeRequested',p_email_change_requested)),
    current_setting('app.request_id',true),nullif(actor."organizationId",''),nullif(actor."licenseeId",''),
    actor."userId",actor.role,p_changed_at+interval '1 day',p_changed_at
  );
  IF p_email_change_requested THEN
    INSERT INTO public."AuditLogOutbox"(id,payload,"requestId","organizationId","licenseeId","initiatingUserId","initiatingActorRoleSnapshot","expiresAt","updatedAt")
    VALUES (
      gen_random_uuid()::text,
      jsonb_build_object('userId',actor."userId",'action','AUTH_EMAIL_CHANGE_REQUESTED','entityType','User','entityId',actor."userId"),
      current_setting('app.request_id',true),nullif(actor."organizationId",''),nullif(actor."licenseeId",''),
      actor."userId",actor.role,p_changed_at+interval '1 day',p_changed_at
    );
  END IF;
  RETURN QUERY SELECT a.* FROM app_rls.load_authenticated_actor() a;
END
$function$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("suspendedAt") ON TABLE public."Batch" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("suspendedReason") ON TABLE public."Batch" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("claimedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("createdAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("customerEmail") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("customerUserId") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("lastAssertionAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("lastVerifiedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("linkedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("reviewNote") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("reviewNote") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("reviewState") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("reviewedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("reviewedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("reviewedByUserId") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("reviewedByUserId") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("revokedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("revokedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("revokedReason") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("revokedReason") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("source") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("trustLevel") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("updatedAt") ON TABLE public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("cutoffAt") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("finishedAt") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("id") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("licenseeId") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("mode") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("recordsEvaluated") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("recordsExported") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("recordsPurged") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("startedAt") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("startedByUserId") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("status") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("summary") ON TABLE public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("slaDueAt") ON TABLE public."Incident" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("checks") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("createdAt") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("duplicateCount") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("ext") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("fileSize") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("id") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("incidentEvidenceId") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("incidentId") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("mimeType") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("riskScore") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("seenInOtherIncidents") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("sha256") ON TABLE public."IncidentEvidenceFingerprint" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT INSERT ("completedAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("completedAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("completedAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("containmentAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("containmentAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("containmentAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("currentStage") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("currentStage") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("documentationAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("documentationAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("documentationAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("id") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("incidentId") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("intakeAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("intakeAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("resolutionAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("resolutionAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("resolutionAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("reviewAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("reviewAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("reviewAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("slaDueAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("slaDueAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("updatedAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("updatedAt") ON TABLE public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("suspendedAt") ON TABLE public."Licensee" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("suspendedReason") ON TABLE public."Licensee" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("acknowledgedAt") ON TABLE public."PolicyAlert" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("acknowledgedByUserId") ON TABLE public."PolicyAlert" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("underInvestigationAt") ON TABLE public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("underInvestigationAt") ON TABLE public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("underInvestigationReason") ON TABLE public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("underInvestigationReason") ON TABLE public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("accuracy") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("code") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("customerUserId") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("locationRegion") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("ownershipId") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("ownershipMatchMethod") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("userAgent") ON TABLE public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("batchId") ON TABLE public."ScanMetricsHourlyRollup" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("licenseeId") ON TABLE public."ScanMetricsHourlyRollup" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT INSERT ("autoBlockBatchOnVelocity") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("autoBlockBatchOnVelocity") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("autoBlockBatchOnVelocity") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("autoBlockEnabled") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("autoBlockEnabled") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("autoBlockEnabled") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("createdAt") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("geoDriftThresholdKm") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("geoDriftThresholdKm") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("id") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("id") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("licenseeId") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("multiScanThreshold") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("multiScanThreshold") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("stuckBatchHours") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("stuckBatchHours") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("stuckBatchHours") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("updatedAt") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("updatedAt") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("updatedAt") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT INSERT ("velocitySpikeThresholdPerMin") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("velocitySpikeThresholdPerMin") ON TABLE public."SecurityPolicy" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("customerEmail") ON TABLE public."SupportTicket" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("firstResponseAt") ON TABLE public."SupportTicket" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("priority") ON TABLE public."SupportTicket" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT UPDATE ("slaDueAt") ON TABLE public."SupportTicket" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT UPDATE ("disabledReason") ON TABLE public."User" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("customerTrustLevel") ON TABLE public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("decisionVersion") ON TABLE public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("degradationMode") ON TABLE public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("proofTier") ON TABLE public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner";
GRANT SELECT ("reasonCodes") ON TABLE public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
GRANT SELECT ("lifecycleSnapshot") ON TABLE public."VerificationEvidenceSnapshot" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "printing_run_projection_auditlog_select" ON public."AuditLog" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = 'printing-manufacturer-run-projection'::text) AND (current_setting('app.printing_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND (action = 'PRINT_JOB_CREATED'::text) AND ("entityType" = 'PrintJob'::text) AND ("entityId" IN ( SELECT jsonb_array_elements_text(COALESCE((NULLIF(current_setting('app.printing_run_projection_job_ids'::text, true), ''::text))::jsonb, '[]'::jsonb)) AS jsonb_array_elements_text))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_batch_update" ON public."Batch" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_batch_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_BATCH'::text, 'REINSTATE_BATCH'::text])))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_batch_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_BATCH'::text, 'REINSTATE_BATCH'::text]))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_customertrustcredential_select" ON public."CustomerTrustCredential" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-trust-review'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("qrCodeId" = current_setting('app.c03_ir_qr_id'::text, true)) AND (id = current_setting('app.c03_ir_credential_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND (EXISTS ( SELECT 1
   FROM public."QRCode" q
  WHERE (q.id = "CustomerTrustCredential"."qrCodeId")))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND ("qrCodeId" = current_setting('app.c03_ir_qr_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_customertrustcredential_update" ON public."CustomerTrustCredential" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-trust-review'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("qrCodeId" = current_setting('app.c03_ir_qr_id'::text, true)) AND (id = current_setting('app.c03_ir_credential_id'::text, true)))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-trust-review'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("qrCodeId" = current_setting('app.c03_ir_qr_id'::text, true)) AND (id = current_setting('app.c03_ir_credential_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_evidenceretentionjob_select" ON public."EvidenceRetentionJob" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.c03_retention_job_id'::text, true)) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ("startedByUserId" = current_setting('app.user_id'::text, true)) AND (mode = 'PREVIEW'::text) AND (status = 'PREVIEW'::public."EvidenceRetentionJobStatus") AND ("recordsPurged" = 0)));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_incidentevidencefingerprint_select" ON public."IncidentEvidenceFingerprint" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'incident-evidence-audit-export'::text) AND ("incidentId" = current_setting('app.c03_incident_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_incidenthandoff_insert" ON public."IncidentHandoff" AS PERMISSIVE FOR INSERT TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_incidenthandoff_update" ON public."IncidentHandoff" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_licensee_update" ON public."Licensee" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (id = current_setting('app.c03_licensee_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_ORG'::text, 'REINSTATE_ORG'::text])))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (id = current_setting('app.c03_licensee_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_ORG'::text, 'REINSTATE_ORG'::text]))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "b03_authenticated_policyalert_update" ON public."PolicyAlert" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (id = current_setting('app.b03_policy_alert_id'::text, true)) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))))) WITH CHECK ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (id = current_setting('app.b03_policy_alert_id'::text, true)) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_qrcode_update" ON public."QRCode" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['FLAG_QR_UNDER_INVESTIGATION'::text, 'UNFLAG_QR_UNDER_INVESTIGATION'::text]))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ((id = NULLIF(current_setting('app.c03_block_qr_id'::text, true), ''::text)) OR ("batchId" = NULLIF(current_setting('app.c03_block_batch_id'::text, true), ''::text)))))) WITH CHECK (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['FLAG_QR_UNDER_INVESTIGATION'::text, 'UNFLAG_QR_UNDER_INVESTIGATION'::text]))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ((id = NULLIF(current_setting('app.c03_block_qr_id'::text, true), ''::text)) OR ("batchId" = NULLIF(current_setting('app.c03_block_batch_id'::text, true), ''::text))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_refreshtoken_update" ON public."RefreshToken" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_ORG'::text, 'SUSPEND_MANUFACTURER_USERS'::text])) AND ("userId" = ANY (string_to_array(current_setting('app.c03_ir_session_users'::text, true), ','::text))))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_ORG'::text, 'SUSPEND_MANUFACTURER_USERS'::text])) AND ("userId" = ANY (string_to_array(current_setting('app.c03_ir_session_users'::text, true), ','::text)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "b03_authenticated_scanmetricshourlyrollup_select" ON public."ScanMetricsHourlyRollup" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'batch-sla-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "b03_authenticated_securitypolicy_insert" ON public."SecurityPolicy" AS PERMISSIVE FOR INSERT TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'security-policy-update'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "b03_authenticated_securitypolicy_select" ON public."SecurityPolicy" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'security-policy-update'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'batch-sla-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "b03_authenticated_securitypolicy_update" ON public."SecurityPolicy" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'security-policy-update'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) WITH CHECK ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'security-policy-update'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_supportticket_insert" ON public."SupportTicket" AS PERMISSIVE FOR INSERT TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_supportticket_select" ON public."SupportTicket" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_supportticket_update" ON public."SupportTicket" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_supportticketmessage_insert" ON public."SupportTicketMessage" AS PERMISSIVE FOR INSERT TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("ticketId" = current_setting('app.c03_ir_ticket_id'::text, true)) AND ("actorType" = 'SYSTEM'::public."IncidentActorType") AND ("actorUserId" = current_setting('app.user_id'::text, true)) AND (EXISTS ( SELECT 1
   FROM public."SupportTicket" t
  WHERE (t.id = "SupportTicketMessage"."ticketId")))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_user_update" ON public."User" AS PERMISSIVE FOR UPDATE TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = ANY (string_to_array(current_setting('app.c03_ir_users'::text, true), ','::text))) AND ("deletedAt" IS NULL) AND (role = ANY (ARRAY['MANUFACTURER'::public."UserRole", 'MANUFACTURER_ADMIN'::public."UserRole", 'MANUFACTURER_USER'::public."UserRole"])) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_MANUFACTURER_USERS'::text, 'REINSTATE_MANUFACTURER_USERS'::text])))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = ANY (string_to_array(current_setting('app.c03_ir_users'::text, true), ','::text))) AND ("deletedAt" IS NULL) AND (role = ANY (ARRAY['MANUFACTURER'::public."UserRole", 'MANUFACTURER_ADMIN'::public."UserRole", 'MANUFACTURER_USER'::public."UserRole"])) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_MANUFACTURER_USERS'::text, 'REINSTATE_MANUFACTURER_USERS'::text]))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "c03_capability_verificationdecision_select" ON public."VerificationDecision" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
CREATE POLICY "qr_system_verificationevidencesnapshot_select" ON public."VerificationEvidenceSnapshot" AS PERMISSIVE FOR SELECT TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-code-read-enriched'::text) AND ("verificationDecisionId" = ANY (string_to_array(current_setting('app.qr_target_decision_ids'::text, true), ','::text)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_actionidempotencykey_insert" ON public."ActionIdempotencyKey" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((app_rls.c03_session_valid() AND (action = 'c03-compliance-start'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (action = 'c03-public-incident'::text) AND (scope = current_setting('app.c03_public_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (action = ANY (ARRAY['c03-incident-evidence'::text, 'c03-alert-link'::text])))) OR ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-compliance-report'::text) AND (action = 'c03-governance-compliance-report'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND (action = ('c03-governance-feature-flag:'::text || current_setting('app.c03_feature_flag_key'::text, true))) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (action = 'c03-governance-retention-preview'::text) AND (scope = current_setting('app.licensee_id'::text, true)) AND ("keyHash" = encode(sha256(convert_to(((((('c03-governance|'::text || scope) || '|'::text) || current_setting('app.user_id'::text, true)) || '|retention-preview|'::text) || current_setting('app.request_id'::text, true)), 'UTF8'::name)), 'hex'::text)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true)) AND (scope = current_setting('app.licensee_id'::text, true)) AND (((current_setting('app.purpose'::text, true) = 'incident-response-policy-create'::text) AND (action = 'c03-policy-create'::text)) OR ((current_setting('app.purpose'::text, true) = 'incident-response-policy-update'::text) AND (action ~ '^c03-policy-update:[0-9a-f-]{36}$'::text))) AND ("keyHash" = ((((((('c03-policy:'::text || scope) || ':'::text) || current_setting('app.c03_user_id'::text, true)) || ':'::text) || substr(action, 12)) || ':'::text) || current_setting('app.request_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_actionidempotencykey_select" ON public."ActionIdempotencyKey" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (action = 'c03-compliance-start'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (action = 'c03-public-incident'::text)) OR (app_rls.c03_session_valid() AND (action = ANY (ARRAY['c03-incident-evidence'::text, 'c03-alert-link'::text])))) OR ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-compliance-report'::text) AND (action = 'c03-governance-compliance-report'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND (action = ('c03-governance-feature-flag:'::text || current_setting('app.c03_feature_flag_key'::text, true))) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (action = 'c03-governance-retention-preview'::text) AND (scope = current_setting('app.licensee_id'::text, true)) AND ("keyHash" = encode(sha256(convert_to(((((('c03-governance|'::text || scope) || '|'::text) || current_setting('app.user_id'::text, true)) || '|retention-preview|'::text) || current_setting('app.request_id'::text, true)), 'UTF8'::name)), 'hex'::text)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true)) AND (scope = current_setting('app.licensee_id'::text, true)) AND (((current_setting('app.purpose'::text, true) = 'incident-response-policy-create'::text) AND (action = 'c03-policy-create'::text)) OR ((current_setting('app.purpose'::text, true) = 'incident-response-policy-update'::text) AND (action ~ '^c03-policy-update:[0-9a-f-]{36}$'::text))) AND ("keyHash" = ((((((('c03-policy:'::text || scope) || ':'::text) || current_setting('app.c03_user_id'::text, true)) || ':'::text) || substr(action, 12)) || ':'::text) || current_setting('app.request_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_actionidempotencykey_update" ON public."ActionIdempotencyKey" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (action = 'c03-compliance-start'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (action = 'c03-public-incident'::text) AND (scope = current_setting('app.c03_public_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (action = ANY (ARRAY['c03-incident-evidence'::text, 'c03-alert-link'::text])))) OR ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-compliance-report'::text) AND (action = 'c03-governance-compliance-report'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND (action = ('c03-governance-feature-flag:'::text || current_setting('app.c03_feature_flag_key'::text, true))) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (action = 'c03-governance-retention-preview'::text) AND (scope = current_setting('app.licensee_id'::text, true)) AND ("keyHash" = encode(sha256(convert_to(((((('c03-governance|'::text || scope) || '|'::text) || current_setting('app.user_id'::text, true)) || '|retention-preview|'::text) || current_setting('app.request_id'::text, true)), 'UTF8'::name)), 'hex'::text)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true)) AND (scope = current_setting('app.licensee_id'::text, true)) AND (((current_setting('app.purpose'::text, true) = 'incident-response-policy-create'::text) AND (action = 'c03-policy-create'::text)) OR ((current_setting('app.purpose'::text, true) = 'incident-response-policy-update'::text) AND (action ~ '^c03-policy-update:[0-9a-f-]{36}$'::text))) AND ("keyHash" = ((((((('c03-policy:'::text || scope) || ':'::text) || current_setting('app.c03_user_id'::text, true)) || ':'::text) || substr(action, 12)) || ':'::text) || current_setting('app.request_id'::text, true)))))) WITH CHECK (((app_rls.c03_session_valid() AND (action = 'c03-compliance-start'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (action = 'c03-public-incident'::text) AND (scope = current_setting('app.c03_public_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (action = ANY (ARRAY['c03-incident-evidence'::text, 'c03-alert-link'::text])))) OR ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-compliance-report'::text) AND (action = 'c03-governance-compliance-report'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND (action = ('c03-governance-feature-flag:'::text || current_setting('app.c03_feature_flag_key'::text, true))) AND (scope = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (action = 'c03-governance-retention-preview'::text) AND (scope = current_setting('app.licensee_id'::text, true)) AND ("keyHash" = encode(sha256(convert_to(((((('c03-governance|'::text || scope) || '|'::text) || current_setting('app.user_id'::text, true)) || '|retention-preview|'::text) || current_setting('app.request_id'::text, true)), 'UTF8'::name)), 'hex'::text)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (scope = current_setting('app.c03_licensee_id'::text, true)) AND (scope = current_setting('app.licensee_id'::text, true)) AND (((current_setting('app.purpose'::text, true) = 'incident-response-policy-create'::text) AND (action = 'c03-policy-create'::text)) OR ((current_setting('app.purpose'::text, true) = 'incident-response-policy-update'::text) AND (action ~ '^c03-policy-update:[0-9a-f-]{36}$'::text))) AND ("keyHash" = ((((((('c03-policy:'::text || scope) || ':'::text) || current_setting('app.c03_user_id'::text, true)) || ':'::text) || substr(action, 12)) || ':'::text) || current_setting('app.request_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_allocationevent_insert" ON public."AllocationEvent" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-range-allocate'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ("createdByUserId" = current_setting('app.qr_user_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_auditlog_insert" ON public."AuditLog" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'security-policy-update'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)) AND (action = 'UPDATE_SECURITY_POLICY'::text) AND ("entityType" = 'SecurityPolicy'::text) AND ("entityId" = current_setting('app.b03_policy_id'::text, true)) AND ("userId" = current_setting('app.b03_actor_id'::text, true))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (action = 'ACKNOWLEDGE_POLICY_ALERT'::text) AND ("entityType" = 'PolicyAlert'::text) AND ("entityId" = current_setting('app.b03_policy_alert_id'::text, true)) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (((current_setting('app.b03_operation'::text, true) = 'incident-email-complete'::text) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))) OR ((current_setting('app.b03_operation'::text, true) = ANY (ARRAY['support-ticket-update'::text, 'support-ticket-message'::text])) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND ("entityType" = 'SupportTicket'::text) AND ("entityId" = current_setting('app.b03_support_ticket_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_auditlog_select" ON public."AuditLog" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c02_audit_trace_session_valid() AND (current_setting('app.purpose'::text, true) = 'platform-fraud-report-response'::text) AND (current_setting('app.auth_assurance'::text, true) = 'mfa-verified'::text) AND (current_setting('app.role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.c02_fraud_report_id'::text, true)) AND (action = 'CUSTOMER_FRAUD_REPORT'::text)) OR (app_rls.c02_audit_trace_session_valid() AND ("licenseeId" = current_setting('app.licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_auditlog_insert" ON public."AuditLog" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (id = current_setting('app.qr_audit_id'::text, true)) AND ("userId" = current_setting('app.qr_user_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b01_auth_closure_auditlogoutbox_insert" ON public."AuditLogOutbox" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_closure_user_id'::text, true) <> ''::text) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.b01_preauth_user_id'::text, true)) AND (((current_setting('app.auth_closure_operation'::text, true) = ANY (ARRAY['login-mfa-challenge'::text, 'login-session-create'::text])) AND ((payload ->> 'action'::text) = ANY (ARRAY['AUTH_MFA_CHALLENGE_ISSUED'::text, 'AUTH_LOGIN_SUCCESS'::text, 'AUTH_LOGIN_SUCCESS_RECENT_ADMIN_MFA'::text]))) OR ((current_setting('app.auth_closure_operation'::text, true) = 'login-risk-block-audit'::text) AND ((payload ->> 'action'::text) = 'AUTH_LOGIN_BLOCKED_RISK'::text) AND ((payload ->> 'entityType'::text) = 'User'::text) AND ((payload ->> 'entityId'::text) = current_setting('app.auth_closure_user_id'::text, true)) AND (((payload -> 'details'::text) ->> 'riskScore'::text) = current_setting('app.auth_closure_risk_score'::text, true)) AND (((payload -> 'details'::text) ->> 'riskLevel'::text) = current_setting('app.auth_closure_risk_level'::text, true)) AND ("jobType" = 'AUDIT_LOG_RECOVERY'::text) AND ("requestId" = current_setting('app.auth_closure_request_id'::text, true)) AND ("requestId" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ("payloadDigest" = encode(sha256(convert_to((payload)::text, 'UTF8'::name)), 'hex'::text)) AND ("idempotencyKey" = encode(sha256(convert_to(((('AUDIT_LOG_RECOVERY:'::text || "requestId") || ':'::text) || "payloadDigest"), 'UTF8'::name)), 'hex'::text)) AND (NOT ("organizationId" IS DISTINCT FROM NULLIF(current_setting('app.auth_closure_organization_id'::text, true), ''::text))) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.auth_closure_licensee_id'::text, true), ''::text))) AND ("initiatingUserId" = current_setting('app.auth_closure_user_id'::text, true)) AND ("initiatingActorRoleSnapshot" = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text, 'LICENSEE_ADMIN'::text, 'MANUFACTURER'::text, 'MANUFACTURER_ADMIN'::text, 'MANUFACTURER_USER'::text])))) AND ((payload ->> 'userId'::text) = current_setting('app.auth_closure_user_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" auth_session
  WHERE ((auth_session.id = current_setting('app.auth_closure_session_id'::text, true)) AND (auth_session."userId" = current_setting('app.auth_closure_user_id'::text, true)) AND (auth_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (auth_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (auth_session."sessionCapabilityRevokedAt" IS NULL) AND (auth_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (auth_session."revokedAt" IS NULL) AND (auth_session."expiresAt" > clock_timestamp())))) AND (((current_setting('app.auth_closure_operation'::text, true) = ANY (ARRAY['profile-update'::text, 'password-change'::text, 'mfa-enrollment-complete'::text, 'mfa-disable'::text, 'mfa-challenge-create'::text, 'mfa-challenge-fail'::text, 'mfa-challenge-complete'::text, 'mfa-webauthn-registration-complete'::text, 'mfa-webauthn-delete'::text])) AND ((payload ->> 'action'::text) = ANY (ARRAY['AUTH_PROFILE_UPDATED'::text, 'AUTH_PASSWORD_CHANGED'::text, 'AUTH_MFA_ENROLLED'::text, 'AUTH_MFA_REPLACED'::text, 'AUTH_MFA_DISABLED'::text, 'AUTH_MFA_CHALLENGE_ISSUED'::text, 'AUTH_MFA_CHALLENGE_EXPIRED'::text, 'AUTH_MFA_FAILURE'::text, 'AUTH_MFA_TOO_MANY_ATTEMPTS'::text, 'AUTH_MFA_BACKUP_CODE_USED'::text, 'AUTH_MFA_SUCCESS'::text, 'AUTH_MFA_LOGIN_COMPLETE'::text, 'AUTH_WEBAUTHN_ENROLLED'::text, 'AUTH_WEBAUTHN_CREDENTIAL_REMOVED'::text]))) OR ((current_setting('app.auth_closure_operation'::text, true) = 'authenticated-session-create'::text) AND ((payload ->> 'action'::text) = ANY (ARRAY['AUTH_LOGIN_SUCCESS'::text, 'AUTH_LOGIN_SUCCESS_RECENT_ADMIN_MFA'::text]))) OR ((current_setting('app.auth_closure_operation'::text, true) = 'profile-update'::text) AND ((payload ->> 'action'::text) = 'AUTH_EMAIL_CHANGE_REQUESTED'::text) AND ((payload ->> 'entityType'::text) = 'User'::text) AND ((payload ->> 'entityId'::text) = current_setting('app.auth_closure_user_id'::text, true))) OR ((current_setting('app.auth_closure_operation'::text, true) = 'manufacturer-scope-read'::text) AND ((payload ->> 'action'::text) = ANY (ARRAY['MANUFACTURER_BOOTSTRAP_READ'::text, 'MANUFACTURER_SCOPE_SWITCH'::text])))) AND ((payload ->> 'userId'::text) = current_setting('app.auth_closure_user_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_batch_select" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'scan-log-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) AND ((current_setting('app.b03_actor_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR ("manufacturerId" = current_setting('app.b03_actor_id'::text, true)))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'batch-sla-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-list'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'incident-scope-read'::text)) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'attention-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) AND ((current_setting('app.b03_actor_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR ("manufacturerId" = current_setting('app.b03_actor_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_batch_select" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_batch_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = ANY (ARRAY[current_setting('app.c03_ir_qr_batch_id'::text, true), current_setting('app.c03_ir_scan_batch_id'::text, true)]))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND (id = NULLIF(current_setting('app.c03_block_batch_id'::text, true), ''::text))) OR (app_rls.risk_analytics_session_valid() AND ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_batch_delete" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))) AND ((id = current_setting('app.qr_source_batch_id'::text, true)) OR (id = ANY (string_to_array(current_setting('app.qr_target_batch_ids'::text, true), ','::text))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_batch_insert" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-batch-command'::text])) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND (id = current_setting('app.qr_target_batch_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_batch_select" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text)))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.analytics_rollup_operation'::text, true) = ANY (ARRAY['inventory'::text, 'scan-hourly'::text])))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_batch_update" ON public."Batch" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))) AND (id = current_setting('app.qr_source_batch_id'::text, true)))) WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))) AND (id = current_setting('app.qr_source_batch_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_customertrustcredential_select" ON public."CustomerTrustCredential" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-scan-analytics'::text) AND (EXISTS ( SELECT 1
   FROM public."QRCode" decision_q
  WHERE ((decision_q.id = "CustomerTrustCredential"."qrCodeId") AND (decision_q."licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ((current_setting('app.qr_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR (EXISTS ( SELECT 1
           FROM public."Batch" decision_b
          WHERE ((decision_b.id = decision_q."batchId") AND (decision_b."licenseeId" = decision_q."licenseeId") AND (decision_b."manufacturerId" = current_setting('app.qr_user_id'::text, true)))))))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-code-read-enriched'::text) AND ("qrCodeId" = ANY (string_to_array(current_setting('app.qr_target_code_ids'::text, true), ','::text))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_evidenceretentionjob_insert" ON public."EvidenceRetentionJob" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.c03_retention_job_id'::text, true)) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ("startedByUserId" = current_setting('app.user_id'::text, true)) AND (mode = 'PREVIEW'::text) AND (status = 'PREVIEW'::public."EvidenceRetentionJobStatus") AND ("recordsPurged" = 0)));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_incident_insert" ON public."Incident" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-create'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (id = current_setting('app.c03_incident_id'::text, true)) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND ("reportedBy" = 'ADMIN'::public."IncidentReportedBy") AND ("qrCodeValue" = current_setting('app.c03_ir_qr_code'::text, true)) AND (status = 'NEW'::public."IncidentStatus")) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (current_setting('app.c03_public_operation'::text, true) = 'incident-create'::text) AND ("qrCodeId" = current_setting('app.c03_public_qr_id'::text, true)) AND ("licenseeId" = current_setting('app.c03_public_licensee_id'::text, true)) AND ("reportedBy" = 'CUSTOMER'::public."IncidentReportedBy"))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_incident_select" ON public."Incident" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) OR ((current_setting('app.c03_licensee_id'::text, true) = ''::text) AND (id = current_setting('app.c03_incident_id'::text, true))))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) OR (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (current_setting('app.c03_public_operation'::text, true) = 'incident-history-read'::text) AND ("qrCodeId" = current_setting('app.c03_public_qr_id'::text, true))) OR (app_rls.c03_session_valid() AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ((id = current_setting('app.c03_incident_id'::text, true)) OR (current_setting('app.purpose'::text, true) = 'incident-list'::text)))) OR (app_rls.risk_analytics_session_valid() AND ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_incident_update" ON public."Incident" TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND ((current_setting('app.purpose'::text, true) = 'incident-update'::text) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-update'::text))) AND (id = current_setting('app.c03_incident_id'::text, true)) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) WITH CHECK ((app_rls.c03_session_valid() AND ((current_setting('app.purpose'::text, true) = 'incident-update'::text) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-update'::text))) AND (id = current_setting('app.c03_incident_id'::text, true)) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_incidentcommunication_update" ON public."IncidentCommunication" TO "mscqr_prd_rls_phase2_auth_owner" USING ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'incident-email-complete'::text) AND (id = current_setting('app.b03_delivery_id'::text, true)) AND ("incidentId" = current_setting('app.b03_incident_id'::text, true)))) WITH CHECK ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'incident-email-complete'::text) AND (id = current_setting('app.b03_delivery_id'::text, true)) AND ("incidentId" = current_setting('app.b03_incident_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_incidentevidence_select" ON public."IncidentEvidence" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_operation'::text, true) = 'incident-evidence-read'::text) AND ("storageKey" = current_setting('app.c03_storage_key'::text, true))) OR (app_rls.c03_session_valid() AND ("incidentId" = current_setting('app.c03_incident_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'governance-retention-preview'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (EXISTS ( SELECT 1
   FROM public."Incident" i
  WHERE ((i.id = "IncidentEvidence"."incidentId") AND (i."licenseeId" = current_setting('app.licensee_id'::text, true))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_incidenthandoff_select" ON public."IncidentHandoff" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (EXISTS ( SELECT 1
   FROM public."Incident" i
  WHERE ((i.id = "IncidentHandoff"."incidentId") AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true)))))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = ANY (ARRAY['ir-incident-create'::text, 'ir-incident-update'::text])) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c01_administration_licensee_update" ON public."Licensee" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.admin_mutation_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.admin_mutation_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.admin_mutation_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.admin_mutation_operation'::text, true) = ANY (ARRAY['administration-create-licensee'::text, 'administration-update-licensee'::text, 'administration-delete-licensee'::text, 'administration-create-user'::text, 'administration-update-user'::text, 'administration-delete-user'::text, 'administration-restore-manufacturer'::text, 'auth-invite-create'::text, 'licensee-admin-invite-resend'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" admin_session
  WHERE ((admin_session.id = current_setting('app.admin_mutation_session_id'::text, true)) AND (admin_session."userId" = current_setting('app.admin_mutation_user_id'::text, true)) AND (admin_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (admin_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (admin_session."sessionCapabilityRevokedAt" IS NULL) AND (admin_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (admin_session."revokedAt" IS NULL) AND (admin_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.admin_mutation_operation'::text, true) = ANY (ARRAY['administration-update-licensee'::text, 'administration-delete-licensee'::text])) AND (id = current_setting('app.admin_mutation_target_licensee_id'::text, true)) AND ("orgId" = current_setting('app.admin_mutation_target_organization_id'::text, true)))) WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.admin_mutation_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.admin_mutation_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.admin_mutation_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.admin_mutation_operation'::text, true) = ANY (ARRAY['administration-create-licensee'::text, 'administration-update-licensee'::text, 'administration-delete-licensee'::text, 'administration-create-user'::text, 'administration-update-user'::text, 'administration-delete-user'::text, 'administration-restore-manufacturer'::text, 'auth-invite-create'::text, 'licensee-admin-invite-resend'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" admin_session
  WHERE ((admin_session.id = current_setting('app.admin_mutation_session_id'::text, true)) AND (admin_session."userId" = current_setting('app.admin_mutation_user_id'::text, true)) AND (admin_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (admin_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (admin_session."sessionCapabilityRevokedAt" IS NULL) AND (admin_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (admin_session."revokedAt" IS NULL) AND (admin_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.admin_mutation_operation'::text, true) = ANY (ARRAY['administration-update-licensee'::text, 'administration-delete-licensee'::text])) AND (id = current_setting('app.admin_mutation_target_licensee_id'::text, true)) AND ("orgId" = current_setting('app.admin_mutation_target_organization_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_licensee_select" ON public."Licensee" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c02_audit_trace_session_valid() AND (id = current_setting('app.licensee_id'::text, true)) AND "isActive" AND ("suspendedAt" IS NULL)) OR (app_rls.c03_session_valid() AND ((id = current_setting('app.c03_licensee_id'::text, true)) AND "isActive" AND ("suspendedAt" IS NULL) AND ((current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((id = current_setting('app.c03_actor_licensee_id'::text, true)) AND ("orgId" = current_setting('app.c03_actor_organization_id'::text, true)))))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (id = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR (id = current_setting('app.c03_licensee_id'::text, true)))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (id = current_setting('app.c03_public_licensee_id'::text, true)) AND "isActive" AND ("suspendedAt" IS NULL)) OR (app_rls.risk_analytics_session_valid() AND (id = current_setting('app.risk_analytics_licensee_id'::text, true)) AND "isActive" AND ("suspendedAt" IS NULL))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_licensee_select" ON public."Licensee" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND ((current_setting('app.qr_target_licensee_id'::text, true) = ''::text) OR (id = current_setting('app.qr_target_licensee_id'::text, true))) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND (id = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'ORG_ADMIN'::text) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-allocation-request-list'::text, 'qr-allocation-request-create'::text])) AND (id = current_setting('app.qr_licensee_id'::text, true))) OR (current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_manufacturerlicenseelink_select" ON public."ManufacturerLicenseeLink" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (("manufacturerId" = current_setting('app.qr_user_id'::text, true)) OR ((current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ("manufacturerId" = current_setting('app.qr_target_manufacturer_id'::text, true)) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_notification_insert" ON public."Notification" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (type = 'policy_alert_acknowledged'::text) AND (channel = 'WEB'::public."NotificationChannel") AND ((data ->> 'alertId'::text) = current_setting('app.b03_policy_alert_id'::text, true)) AND ((data ->> 'licenseeId'::text) = current_setting('app.b03_licensee_id'::text, true)) AND (EXISTS ( SELECT 1
   FROM public."User" target
  WHERE ((target.id = "Notification"."userId") AND ((("Notification".audience = 'SUPER_ADMIN'::public."NotificationAudience") AND ((target.role)::text = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text]))) OR (("Notification".audience = 'LICENSEE_ADMIN'::public."NotificationAudience") AND ((target.role)::text = 'LICENSEE_ADMIN'::text) AND (target."licenseeId" = current_setting('app.b03_licensee_id'::text, true)))))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (((current_setting('app.b03_operation'::text, true) = 'notification-write'::text) AND (("userId" = current_setting('app.b03_target_user_id'::text, true)) OR (current_setting('app.b03_target_user_id'::text, true) = ''::text))) OR ((current_setting('app.b03_operation'::text, true) = 'support-report-notification'::text) AND ((audience)::text = 'SUPER_ADMIN'::text) AND ((channel)::text = 'WEB'::text) AND (type = 'support_issue_reported'::text) AND ((data ->> 'supportReportId'::text) = current_setting('app.b03_support_report_id'::text, true)) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.b03_licensee_id'::text, true), ''::text))) AND (EXISTS ( SELECT 1
   FROM public."User" u
  WHERE ((u.id = "Notification"."userId") AND (u.role = ANY (ARRAY['SUPER_ADMIN'::public."UserRole", 'PLATFORM_SUPER_ADMIN'::public."UserRole"])))))) OR ((current_setting('app.b03_operation'::text, true) = 'support-report-response'::text) AND (id = current_setting('app.b03_notification_id'::text, true)) AND (type = 'support_issue_response'::text) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.b03_licensee_id'::text, true), ''::text))) AND (NOT ("userId" IS DISTINCT FROM NULLIF(current_setting('app.b03_target_user_id'::text, true), ''::text))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_notification_select" ON public."Notification" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND ((current_setting('app.b03_operation'::text, true) = 'notification-read'::text) OR (id = current_setting('app.b03_notification_id'::text, true)) OR ((current_setting('app.b03_operation'::text, true) = 'notification-read-all'::text) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND (channel = 'WEB'::public."NotificationChannel")))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'support-report-response'::text) AND (current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((data ->> 'supportReportId'::text) = current_setting('app.b03_support_report_id'::text, true)) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.b03_licensee_id'::text, true), ''::text))) AND (NOT ("userId" IS DISTINCT FROM NULLIF(current_setting('app.b03_target_user_id'::text, true), ''::text)))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.system_identity'::text, true) = 'identity-worker'::text) AND (current_setting('app.job_type'::text, true) = 'SUPPORT_RESPONSE_EMAIL'::text) AND (current_setting('app.b03_operation'::text, true) = ANY (ARRAY['support-email-claim'::text, 'support-email-complete'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((current_setting('app.b03_operation'::text, true) = 'support-email-claim'::text) OR (id = current_setting('app.b03_notification_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_notification_update" ON public."Notification" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = ANY (ARRAY['notification-read-update'::text, 'notification-email-update'::text])) AND ((id = current_setting('app.b03_notification_id'::text, true)) OR ("userId" = current_setting('app.b03_actor_id'::text, true)))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'notification-read-all'::text) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND (channel = 'WEB'::public."NotificationChannel")) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'support-report-response'::text) AND (current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((data ->> 'supportReportId'::text) = current_setting('app.b03_support_report_id'::text, true)) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.b03_licensee_id'::text, true), ''::text))) AND (NOT ("userId" IS DISTINCT FROM NULLIF(current_setting('app.b03_target_user_id'::text, true), ''::text)))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.system_identity'::text, true) = 'identity-worker'::text) AND (current_setting('app.job_type'::text, true) = 'SUPPORT_RESPONSE_EMAIL'::text) AND (current_setting('app.b03_operation'::text, true) = ANY (ARRAY['support-email-claim'::text, 'support-email-complete'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((current_setting('app.b03_operation'::text, true) = 'support-email-claim'::text) OR (id = current_setting('app.b03_notification_id'::text, true)))))) WITH CHECK (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = ANY (ARRAY['notification-read-update'::text, 'notification-email-update'::text])) AND ((id = current_setting('app.b03_notification_id'::text, true)) OR ("userId" = current_setting('app.b03_actor_id'::text, true)))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'notification-read-all'::text) AND ("userId" = current_setting('app.b03_actor_id'::text, true)) AND (channel = 'WEB'::public."NotificationChannel")) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'support-report-response'::text) AND (current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((data ->> 'supportReportId'::text) = current_setting('app.b03_support_report_id'::text, true)) AND (NOT ("licenseeId" IS DISTINCT FROM NULLIF(current_setting('app.b03_licensee_id'::text, true), ''::text))) AND (NOT ("userId" IS DISTINCT FROM NULLIF(current_setting('app.b03_target_user_id'::text, true), ''::text)))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.system_identity'::text, true) = 'identity-worker'::text) AND (current_setting('app.job_type'::text, true) = 'SUPPORT_RESPONSE_EMAIL'::text) AND (current_setting('app.b03_operation'::text, true) = ANY (ARRAY['support-email-claim'::text, 'support-email-complete'::text])) AND (channel = 'EMAIL'::public."NotificationChannel") AND (type = 'support_issue_response'::text) AND ((current_setting('app.b03_operation'::text, true) = 'support-email-claim'::text) OR (id = current_setting('app.b03_notification_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_organization_select" ON public."Organization" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (id = current_setting('app.qr_target_organization_id'::text, true)) AND "isActive"));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_policyalert_select" ON public."PolicyAlert" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (id = current_setting('app.b03_policy_alert_id'::text, true)) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-list'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'attention-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) AND ((current_setting('app.b03_actor_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR ("manufacturerId" = current_setting('app.b03_actor_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_policyalert_select" ON public."PolicyAlert" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND ("incidentId" IN ( SELECT i.id
   FROM public."Incident" i
  WHERE ((i.id = current_setting('app.c03_incident_id'::text, true)) AND (i."licenseeId" = current_setting('app.c03_licensee_id'::text, true)))))) OR (app_rls.c03_session_valid() AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ("incidentId" = current_setting('app.c03_incident_id'::text, true))) OR (app_rls.risk_analytics_session_valid() AND ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_policyalert_select" ON public."PolicyAlert" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-audit-export'::text) AND ("batchId" = current_setting('app.qr_source_batch_id'::text, true)) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "printing_lifecycle_printer_delete" ON public."Printer" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-delete'::text) AND (id = current_setting('app.printing_printer_id'::text, true)) AND (NOT (EXISTS ( SELECT 1
   FROM public."PrintJob" j
  WHERE (j."printerId" = current_setting('app.printing_printer_id'::text, true))))) AND (NOT (EXISTS ( SELECT 1
   FROM public."PrintSession" ps
  WHERE (ps."printerId" = current_setting('app.printing_printer_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "printing_lifecycle_printer_update" ON public."Printer" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (((current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-printer-admin-update'::text, 'printing-printer-admin-delete'::text, 'printing-printer-admin-audit_test'::text, 'printing-printer-admin-audit_test_label_attention'::text, 'printing-printer-admin-audit_test_label_confirmed'::text, 'printing-printer-admin-audit_test_label_queued'::text, 'printing-printer-admin-audit_discovery'::text, 'printing-test-label-queue'::text, 'printing-printer-admin-maintenance_request'::text, 'printing-printer-admin-maintenance_status'::text, 'printing-printer-admin-maintenance_inventory'::text, 'printing-printer-admin-maintenance_authorize'::text, 'printing-printer-admin-maintenance_consume'::text, 'printing-printer-admin-maintenance_verify'::text, 'printing-printer-admin-maintenance_release'::text, 'printing-printer-admin-diagnostic_lease'::text, 'printing-printer-admin-diagnostic_complete'::text, 'printing-printer-admin-diagnostic_abort'::text])) AND (id = current_setting('app.printing_printer_id'::text, true))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-retire'::text) AND ("assignedUserId" = current_setting('app.printing_user_id'::text, true)) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true)))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-relink'::text) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ("assignedUserId" = current_setting('app.printing_user_id'::text, true)))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-connector-registration-heartbeat'::text) AND ("assignedUserId" = current_setting('app.printing_user_id'::text, true)) AND ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_operation'::text, true) ~~ 'printing-connector-%'::text) AND (current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-connector-identity'::text, 'printing-connector-session'::text, 'printing-connector-claim'::text, 'printing-connector-ack'::text, 'printing-connector-confirm'::text, 'printing-connector-fail'::text, 'printing-connector-intent'::text, 'printing-connector-abort'::text, 'printing-connector-gateway-claim'::text, 'printing-connector-gateway-ack'::text, 'printing-connector-gateway-confirm'::text, 'printing-connector-gateway-fail'::text, 'printing-connector-gateway-check_dispatch'::text, 'printing-connector-test-label-claim'::text, 'printing-connector-test-label-ack'::text, 'printing-connector-test-label-confirm'::text, 'printing-connector-test-label-fail'::text])) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ((current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-connector-claim'::text, 'printing-connector-ack'::text, 'printing-connector-confirm'::text, 'printing-connector-fail'::text, 'printing-connector-intent'::text, 'printing-connector-abort'::text])) AND ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true))) OR (("gatewayId" = current_setting('app.printing_gateway_id'::text, true)) AND ("gatewaySecretHash" = current_setting('app.printing_gateway_secret_hash'::text, true))))))) WITH CHECK ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (((current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-printer-admin-update'::text, 'printing-printer-admin-delete'::text, 'printing-printer-admin-audit_test'::text, 'printing-printer-admin-audit_test_label_attention'::text, 'printing-printer-admin-audit_test_label_confirmed'::text, 'printing-printer-admin-audit_test_label_queued'::text, 'printing-printer-admin-audit_discovery'::text, 'printing-test-label-queue'::text, 'printing-printer-admin-maintenance_request'::text, 'printing-printer-admin-maintenance_status'::text, 'printing-printer-admin-maintenance_inventory'::text, 'printing-printer-admin-maintenance_authorize'::text, 'printing-printer-admin-maintenance_consume'::text, 'printing-printer-admin-maintenance_verify'::text, 'printing-printer-admin-maintenance_release'::text, 'printing-printer-admin-diagnostic_lease'::text, 'printing-printer-admin-diagnostic_complete'::text, 'printing-printer-admin-diagnostic_abort'::text])) AND (id = current_setting('app.printing_printer_id'::text, true))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-retire'::text) AND ("assignedUserId" = current_setting('app.printing_user_id'::text, true)) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true)))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-relink'::text) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ("assignedUserId" = current_setting('app.printing_user_id'::text, true)))) OR ((current_setting('app.printing_operation'::text, true) = 'printing-connector-registration-heartbeat'::text) AND ("assignedUserId" = current_setting('app.printing_user_id'::text, true)) AND ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_operation'::text, true) ~~ 'printing-connector-%'::text) AND (current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-connector-identity'::text, 'printing-connector-session'::text, 'printing-connector-claim'::text, 'printing-connector-ack'::text, 'printing-connector-confirm'::text, 'printing-connector-fail'::text, 'printing-connector-intent'::text, 'printing-connector-abort'::text, 'printing-connector-gateway-claim'::text, 'printing-connector-gateway-ack'::text, 'printing-connector-gateway-confirm'::text, 'printing-connector-gateway-fail'::text, 'printing-connector-gateway-check_dispatch'::text, 'printing-connector-test-label-claim'::text, 'printing-connector-test-label-ack'::text, 'printing-connector-test-label-confirm'::text, 'printing-connector-test-label-fail'::text])) AND ((id = current_setting('app.printing_printer_id'::text, true)) OR ((current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-connector-claim'::text, 'printing-connector-ack'::text, 'printing-connector-confirm'::text, 'printing-connector-fail'::text, 'printing-connector-intent'::text, 'printing-connector-abort'::text])) AND ("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true))) OR (("gatewayId" = current_setting('app.printing_gateway_id'::text, true)) AND ("gatewaySecretHash" = current_setting('app.printing_gateway_secret_hash'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "printing_lifecycle_printsession_select" ON public."PrintSession" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-printer-admin-maintenance_inventory'::text, 'printing-printer-admin-maintenance_authorize'::text, 'printing-printer-admin-maintenance_consume'::text, 'printing-printer-admin-maintenance_verify'::text, 'printing-printer-admin-maintenance_release'::text])) AND ("printerId" IN ( SELECT jsonb_array_elements_text((NULLIF(current_setting('app.printing_maintenance_printers'::text, true), ''::text))::jsonb) AS jsonb_array_elements_text))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-diagnostic_lease'::text) AND ("printerId" = current_setting('app.printing_printer_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (("batchId" = current_setting('app.printing_batch_id'::text, true)) OR (id = current_setting('app.printing_session_row_id'::text, true)))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_operation'::text, true) ~~ 'printing-connector-%'::text) AND (((current_setting('app.printing_operation'::text, true) = 'printing-connector-gateway-claim'::text) AND ("printerId" = current_setting('app.printing_printer_id'::text, true))) OR (id = current_setting('app.printing_session_row_id'::text, true)) OR (("printJobId" = current_setting('app.printing_job_id'::text, true)) AND (("printerRegistrationId" = current_setting('app.printing_registration_id'::text, true)) OR ((current_setting('app.printing_operation'::text, true) = ANY (ARRAY['printing-connector-gateway-claim'::text, 'printing-connector-gateway-ack'::text, 'printing-connector-gateway-confirm'::text, 'printing-connector-gateway-fail'::text])) AND ("printerId" = current_setting('app.printing_printer_id'::text, true))))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.printing_operation'::text, true) ~~ 'printing-worker-%'::text)) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = 'printing-printer-admin-delete'::text) AND ("printerId" = current_setting('app.printing_printer_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrallocationrequest_insert" ON public."QrAllocationRequest" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-allocation-request-create'::text) AND (current_setting('app.qr_role'::text, true) = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text, 'SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.qr_target_request_id'::text, true)) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ("requestedByUserId" = current_setting('app.qr_user_id'::text, true)) AND (status = 'PENDING'::public."QrAllocationRequestStatus")));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrallocationrequest_select" ON public."QrAllocationRequest" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (((current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-allocation-request-approve'::text, 'qr-allocation-request-reject'::text])) AND (current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.qr_target_request_id'::text, true))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-allocation-request-list'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['LICENSEE_ADMIN'::text, 'ORG_ADMIN'::text])) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true)))) AND ((current_setting('app.qr_target_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-allocation-request-create'::text) AND (id = current_setting('app.qr_target_request_id'::text, true)) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ("requestedByUserId" = current_setting('app.qr_user_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrallocationrequest_update" ON public."QrAllocationRequest" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-allocation-request-approve'::text, 'qr-allocation-request-reject'::text])) AND (current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.qr_target_request_id'::text, true)))) WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-allocation-request-approve'::text, 'qr-allocation-request-reject'::text])) AND (current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (id = current_setting('app.qr_target_request_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_qrcode_select" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'scan-log-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) AND ((current_setting('app.b03_actor_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR (EXISTS ( SELECT 1
   FROM public."Batch" b
  WHERE ((b.id = "QRCode"."batchId") AND (b."licenseeId" = "QRCode"."licenseeId") AND (b."manufacturerId" = current_setting('app.b03_actor_id'::text, true))))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-list'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR ((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'incident-scope-read'::text)) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'attention-read'::text) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_qrcode_select" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND ("batchId" = NULLIF(current_setting('app.c03_ir_auto_batch_id'::text, true), ''::text))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-create'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (code = current_setting('app.c03_ir_qr_code'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_qr_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.purpose'::text, true) = 'public-incident-intake'::text) AND (current_setting('app.c03_public_operation'::text, true) = 'incident-qr-read'::text) AND (code = current_setting('app.c03_public_code'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ("licenseeId" = current_setting('app.licensee_id'::text, true)) AND ((id = NULLIF(current_setting('app.c03_block_qr_id'::text, true), ''::text)) OR ("batchId" = NULLIF(current_setting('app.c03_block_batch_id'::text, true), ''::text)))) OR (app_rls.risk_analytics_session_valid() AND ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "printing_run_projection_qrcode_select" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.printing_session_id'::text, true) <> ''::text) AND (current_setting('app.printing_operation'::text, true) = 'printing-manufacturer-run-projection'::text) AND (current_setting('app.printing_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND (id IN ( SELECT pi."qrCodeId"
   FROM (public."PrintItem" pi
     JOIN public."PrintSession" ps ON ((ps.id = pi."printSessionId")))
  WHERE ((ps."printJobId" IN ( SELECT jsonb_array_elements_text(COALESCE((NULLIF(current_setting('app.printing_run_projection_job_ids'::text, true), ''::text))::jsonb, '[]'::jsonb)) AS jsonb_array_elements_text)) AND (ps."batchId" IN ( SELECT jsonb_array_elements_text(COALESCE((NULLIF(current_setting('app.printing_run_projection_batch_ids'::text, true), ''::text))::jsonb, '[]'::jsonb)) AS jsonb_array_elements_text)) AND (ps."manufacturerId" = current_setting('app.printing_user_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrcode_delete" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-code-delete'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrcode_insert" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-range-allocate'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ("batchId" = current_setting('app.qr_target_batch_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrcode_select" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text)))))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.analytics_rollup_operation'::text, true) = 'inventory'::text))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrcode_update" ON public."QRCode" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (((current_setting('app.qr_operation'::text, true) = 'qr-code-token-bind'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))) AND (((current_setting('app.qr_batch_action'::text, true) = 'CREATE_BATCH'::text) AND ("batchId" IS NULL) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))) OR (id = ANY (string_to_array(current_setting('app.qr_target_code_ids'::text, true), ','::text))) OR ("batchId" = ANY (string_to_array(current_setting('app.qr_target_batch_ids'::text, true), ','::text))) OR ("batchId" = current_setting('app.qr_source_batch_id'::text, true))))))) WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (((current_setting('app.qr_operation'::text, true) = 'qr-code-token-bind'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))) AND (((current_setting('app.qr_batch_action'::text, true) = 'CREATE_BATCH'::text) AND ("batchId" IS NULL) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))) OR (id = ANY (string_to_array(current_setting('app.qr_target_code_ids'::text, true), ','::text))) OR ("batchId" = ANY (string_to_array(current_setting('app.qr_target_batch_ids'::text, true), ','::text))) OR ("batchId" = current_setting('app.qr_source_batch_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrrange_insert" ON public."QRRange" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-range-allocate'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrrange_select" ON public."QRRange" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_qrscanlog_select" ON public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'scan-log-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) AND ((current_setting('app.b03_actor_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR (EXISTS ( SELECT 1
   FROM public."Batch" b
  WHERE ((b.id = "QrScanLog"."batchId") AND (b."licenseeId" = "QrScanLog"."licenseeId") AND (b."manufacturerId" = current_setting('app.b03_actor_id'::text, true))))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'batch-sla-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'attention-read'::text) AND (((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND ((current_setting('app.b03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))) OR ((current_setting('app.b03_actor_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true))) OR ((current_setting('app.b03_actor_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_qrscanlog_select" ON public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_scan_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND ((current_setting('app.c03_licensee_id'::text, true) = ''::text) OR ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = current_setting('app.c03_ir_scan_id'::text, true))) OR (app_rls.risk_analytics_session_valid() AND ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_qrscanlog_select" ON public."QrScanLog" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_worker'::name) AND (current_setting('app.analytics_rollup_operation'::text, true) = 'scan-hourly'::text)) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-scan-analytics'::text) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ((current_setting('app.qr_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ((current_setting('app.qr_role'::text, true) = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.qr_licensee_id'::text, true))) OR ((current_setting('app.qr_role'::text, true) = 'MANUFACTURER_ADMIN'::text) AND ("licenseeId" = ANY (string_to_array(current_setting('app.qr_scope_licensee_ids'::text, true), ','::text))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b01_auth_closure_refreshtoken_select" ON public."RefreshToken" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (id = current_setting('app.auth_closure_session_id'::text, true)) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true)) AND ("sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND ("sessionCapabilityHashVersion" = 'sha256-v1'::text) AND ("sessionCapabilityRevokedAt" IS NULL) AND ("sessionCapabilityExpiresAt" > clock_timestamp()) AND ("revokedAt" IS NULL) AND ("expiresAt" > clock_timestamp())) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.auth_closure_operation'::text, true) = ANY (ARRAY['session-list'::text, 'sensitive-session-read'::text])) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.auth_session_operation'::text, true) = 'revoke-one'::text) AND (id = current_setting('app.auth_session_target_id'::text, true)) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_closure_user_id'::text, true) <> ''::text) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.b01_preauth_user_id'::text, true)) AND (current_setting('app.auth_closure_operation'::text, true) = 'login-risk-read'::text) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b01_auth_closure_refreshtoken_update" ON public."RefreshToken" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.auth_session_operation'::text, true) = 'revoke-one'::text) AND (id = current_setting('app.auth_session_target_id'::text, true)) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (((current_setting('app.auth_closure_operation'::text, true) = 'password-step-up'::text) AND (id = current_setting('app.auth_closure_session_id'::text, true))) OR ((current_setting('app.auth_closure_operation'::text, true) = ANY (ARRAY['session-revoke-all'::text, 'password-change'::text, 'mfa-disable'::text])) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true))))))) WITH CHECK ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.auth_session_operation'::text, true) = 'revoke-one'::text) AND (id = current_setting('app.auth_session_target_id'::text, true)) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.auth_closure_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.auth_closure_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (((current_setting('app.auth_closure_operation'::text, true) = 'password-step-up'::text) AND (id = current_setting('app.auth_closure_session_id'::text, true))) OR ((current_setting('app.auth_closure_operation'::text, true) = ANY (ARRAY['session-revoke-all'::text, 'password-change'::text, 'mfa-disable'::text])) AND ("userId" = current_setting('app.auth_closure_user_id'::text, true)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_refreshtoken_select" ON public."RefreshToken" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (id = current_setting('app.auth_session_id'::text, true)) AND ("userId" = current_setting('app.user_id'::text, true)) AND ("sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND ("sessionCapabilityHashVersion" = 'sha256-v1'::text) AND ("sessionCapabilityRevokedAt" IS NULL) AND ("sessionCapabilityExpiresAt" > clock_timestamp()) AND ("revokedAt" IS NULL) AND ("expiresAt" > clock_timestamp())) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (current_setting('app.c03_ir_action'::text, true) = ANY (ARRAY['SUSPEND_ORG'::text, 'SUSPEND_MANUFACTURER_USERS'::text])) AND ("userId" = ANY (string_to_array(current_setting('app.c03_ir_session_users'::text, true), ','::text))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "public_verification_securityeventoutbox_insert" ON public."SecurityEventOutbox" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.public_verification_operation'::text, true) ~~ 'public-verification-%'::text) AND (id = current_setting('app.public_verification_outbox_id'::text, true)) AND ((current_setting('app.public_verification_operation'::text, true) <> 'public-verification-csp-report'::text) OR (("eventType" = 'CSP_VIOLATION'::text) AND ("jobType" = 'CSP_VIOLATION'::text) AND ("requestId" = current_setting('app.public_verification_request_id'::text, true)) AND ("organizationId" IS NULL) AND ("licenseeId" IS NULL) AND ("manufacturerId" IS NULL) AND ("initiatingUserId" IS NULL)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_securityeventoutbox_insert" ON public."SecurityEventOutbox" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (id = current_setting('app.qr_outbox_id'::text, true)) AND ("initiatingUserId" = current_setting('app.qr_user_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "public_verification_supportissuereport_select" ON public."SupportIssueReport" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_preauth'::name) AND (current_setting('app.public_verification_operation'::text, true) ~~ 'public-verification-%'::text) AND (((id = current_setting('app.public_verification_target_id'::text, true)) AND (current_setting('app.public_verification_operation'::text, true) = 'public-verification-support-delivery'::text)) OR ((current_setting('app.public_verification_operation'::text, true) = 'public-verification-support-track'::text) AND ("referenceCode" = current_setting('app.public_verification_code'::text, true)) AND ("reporterUserId" IS NULL) AND ("publicEmail" IS NOT NULL) AND (('sha256-v1:'::text || encode(sha256(convert_to(lower("publicEmail"), 'UTF8'::name)), 'hex'::text)) = current_setting('app.public_verification_idempotency_hash'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_tenantfeatureflag_insert" ON public."TenantFeatureFlag" TO "mscqr_prd_rls_phase2_auth_owner" WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (key = current_setting('app.c03_feature_flag_key'::text, true)) AND ("updatedByUserId" = current_setting('app.user_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_tenantfeatureflag_select" ON public."TenantFeatureFlag" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c03_session_valid() AND (current_setting('app.c03_operation'::text, true) = 'governance-feature-flag-list'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true))) OR (app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (key = current_setting('app.c03_feature_flag_key'::text, true)))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_tenantfeatureflag_update" ON public."TenantFeatureFlag" TO "mscqr_prd_rls_phase2_auth_owner" USING ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (key = current_setting('app.c03_feature_flag_key'::text, true)))) WITH CHECK ((app_rls.c03_session_valid() AND (current_setting('app.purpose'::text, true) = 'sensitive-action-approval-approve'::text) AND (current_setting('app.c03_operation'::text, true) = 'sensitive-action-approval-review'::text) AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND (NULLIF(current_setting('app.c03_feature_flag_key'::text, true), ''::text) IS NOT NULL) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (key = current_setting('app.c03_feature_flag_key'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_traceevent_select" ON public."TraceEvent" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-audit-export'::text) AND ("batchId" = current_setting('app.qr_source_batch_id'::text, true)) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "b03_authenticated_user_select" ON public."User" TO "mscqr_prd_rls_phase2_auth_owner" USING (((( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'batch-sla-read'::text) AND (EXISTS ( SELECT 1
   FROM public."Batch" b
  WHERE (b."manufacturerId" = "User".id)))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-ack'::text) AND (((role)::text = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR (((role)::text = 'LICENSEE_ADMIN'::text) AND ("licenseeId" = current_setting('app.b03_licensee_id'::text, true))))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND (current_setting('app.b03_operation'::text, true) = 'policy-alert-list'::text) AND (id = ANY (string_to_array(current_setting('app.b03_policy_alert_user_ids'::text, true), ','::text)))) OR (( SELECT app_rls.b03_authenticated_context_valid() AS b03_authenticated_context_valid) AND (clock_timestamp() < ( SELECT app_rls.operational_read_session_deadline() AS operational_read_session_deadline)) AND ((id = current_setting('app.b03_actor_id'::text, true)) OR (current_setting('app.b03_operation'::text, true) = 'superadmin-read'::text) OR (current_setting('app.b03_operation'::text, true) ~~ 'support-ticket-%'::text) OR ((current_setting('app.b03_operation'::text, true) = 'support-report-notification'::text) AND ((role)::text = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text]))) OR ((current_setting('app.b03_operation'::text, true) = 'support-report-list'::text) AND ((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR (EXISTS ( SELECT 1
   FROM public."SupportIssueReport" r
  WHERE ((r."reporterUserId" = current_setting('app.b03_actor_id'::text, true)) AND (r."licenseeId" = current_setting('app.b03_actor_licensee_id'::text, true)) AND (r."respondedByUserId" = r.id)))))) OR ((current_setting('app.b03_operation'::text, true) = ANY (ARRAY['notification-write'::text, 'actor-read'::text, 'support-report-response'::text])) AND ((current_setting('app.b03_actor_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) OR ("licenseeId" = current_setting('app.b03_licensee_id'::text, true)) OR (id = current_setting('app.b03_target_user_id'::text, true))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c01_administration_user_select" ON public."User" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.admin_mutation_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.admin_mutation_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.admin_mutation_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.admin_mutation_operation'::text, true) = ANY (ARRAY['administration-create-licensee'::text, 'administration-update-licensee'::text, 'administration-delete-licensee'::text, 'administration-create-user'::text, 'administration-update-user'::text, 'administration-delete-user'::text, 'administration-restore-manufacturer'::text, 'auth-invite-create'::text, 'licensee-admin-invite-resend'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" admin_session
  WHERE ((admin_session.id = current_setting('app.admin_mutation_session_id'::text, true)) AND (admin_session."userId" = current_setting('app.admin_mutation_user_id'::text, true)) AND (admin_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (admin_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (admin_session."sessionCapabilityRevokedAt" IS NULL) AND (admin_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (admin_session."revokedAt" IS NULL) AND (admin_session."expiresAt" > clock_timestamp())))) AND ((id = current_setting('app.admin_mutation_user_id'::text, true)) OR (id = current_setting('app.admin_mutation_target_user_id'::text, true)) OR (email = current_setting('app.admin_mutation_target_email'::text, true)) OR ((current_setting('app.admin_mutation_operation'::text, true) = 'licensee-admin-invite-resend'::text) AND ("licenseeId" = current_setting('app.admin_mutation_target_licensee_id'::text, true)) AND ((role)::text = 'LICENSEE_ADMIN'::text)) OR ((current_setting('app.admin_mutation_operation'::text, true) = 'administration-delete-licensee'::text) AND ("licenseeId" = current_setting('app.admin_mutation_target_licensee_id'::text, true)) AND ("orgId" = current_setting('app.admin_mutation_target_organization_id'::text, true))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "c03_capability_user_select" ON public."User" TO "mscqr_prd_rls_phase2_auth_owner" USING (((app_rls.c02_audit_trace_session_valid() AND ((id = current_setting('app.user_id'::text, true)) OR ((current_setting('app.purpose'::text, true) = ANY (ARRAY['platform-audit-log-read'::text, 'platform-audit-csv-export'::text, 'tenant-audit-csv-export'::text])) AND ("licenseeId" = current_setting('app.licensee_id'::text, true))))) OR ((app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (id = ANY (string_to_array(current_setting('app.c03_ir_users'::text, true), ','::text))) AND ("deletedAt" IS NULL) AND (role = ANY (ARRAY['MANUFACTURER'::public."UserRole", 'MANUFACTURER_ADMIN'::public."UserRole", 'MANUFACTURER_USER'::public."UserRole"]))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-action'::text) AND (current_setting('app.c03_assurance'::text, true) = 'ADMIN_MFA'::text) AND ("licenseeId" = current_setting('app.c03_licensee_id'::text, true)) AND (current_setting('app.c03_ir_action'::text, true) = 'SUSPEND_ORG'::text))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-list'::text) AND (EXISTS ( SELECT 1
   FROM public."Incident" i
  WHERE (i."assignedToUserId" = "User".id)))) OR (app_rls.c03_session_valid() AND (current_setting('app.c03_role'::text, true) = ANY (ARRAY['SUPER_ADMIN'::text, 'PLATFORM_SUPER_ADMIN'::text])) AND (current_setting('app.purpose'::text, true) = 'ir-incident-detail'::text) AND (id = ANY (string_to_array(current_setting('app.c03_ir_detail_user_ids'::text, true), ','::text)))) OR (app_rls.risk_analytics_session_valid() AND ((id = current_setting('app.risk_analytics_user_id'::text, true)) OR ("licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)) OR (EXISTS ( SELECT 1
   FROM public."ManufacturerLicenseeLink" ml
  WHERE ((ml."manufacturerId" = "User".id) AND (ml."licenseeId" = current_setting('app.risk_analytics_licensee_id'::text, true)))))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_user_select" ON public."User" TO "mscqr_prd_rls_phase2_auth_owner" USING (((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (((current_setting('app.qr_operation'::text, true) = 'qr-batch-command'::text) AND (role = 'MANUFACTURER_ADMIN'::public."UserRole") AND "isActive" AND (status = 'ACTIVE'::public."UserStatus") AND ("disabledAt" IS NULL) AND ("deletedAt" IS NULL) AND (id = current_setting('app.qr_target_manufacturer_id'::text, true))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-audit-export'::text) AND ((id = current_setting('app.qr_target_manufacturer_id'::text, true)) OR (id = ANY (string_to_array(current_setting('app.qr_target_user_ids'::text, true), ','::text))))) OR ((current_setting('app.qr_operation'::text, true) = 'qr-allocation-request-list'::text) AND (id = ANY (string_to_array(current_setting('app.qr_target_user_ids'::text, true), ','::text)))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
ALTER POLICY "qr_system_verificationdecision_select" ON public."VerificationDecision" TO "mscqr_prd_rls_phase2_auth_owner" USING ((((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-scan-analytics'::text) AND (EXISTS ( SELECT 1
   FROM public."QRCode" decision_q
  WHERE ((decision_q.id = "VerificationDecision"."qrCodeId") AND (decision_q."licenseeId" = current_setting('app.qr_target_licensee_id'::text, true)) AND ((current_setting('app.qr_role'::text, true) <> 'MANUFACTURER_ADMIN'::text) OR (EXISTS ( SELECT 1
           FROM public."Batch" decision_b
          WHERE ((decision_b.id = decision_q."batchId") AND (decision_b."licenseeId" = decision_q."licenseeId") AND (decision_b."manufacturerId" = current_setting('app.qr_user_id'::text, true))))))))) AND ("licenseeId" = current_setting('app.qr_target_licensee_id'::text, true))) OR ((CURRENT_USER = 'mscqr_prd_rls_phase2_auth_owner'::name) AND (SESSION_USER = 'mscqr_prd_rls_phase2_app'::name) AND (current_setting('app.auth_session_verified'::text, true) = '1'::text) AND (current_setting('app.qr_session_id'::text, true) = current_setting('app.auth_session_id'::text, true)) AND (current_setting('app.qr_user_id'::text, true) = current_setting('app.user_id'::text, true)) AND (current_setting('app.qr_role'::text, true) = current_setting('app.role'::text, true)) AND (current_setting('app.qr_operation'::text, true) = ANY (ARRAY['qr-range-allocate'::text, 'qr-code-read'::text, 'qr-code-read-enriched'::text, 'qr-code-stats'::text, 'qr-code-delete'::text, 'qr-code-token-bind'::text, 'qr-code-scope'::text, 'qr-batch-command'::text, 'qr-allocation-request-approve'::text, 'qr-allocation-request-list'::text, 'qr-allocation-request-create'::text, 'qr-allocation-request-reject'::text, 'qr-inventory-read'::text, 'qr-scan-analytics'::text, 'qr-audit-export'::text])) AND (EXISTS ( SELECT 1
   FROM public."RefreshToken" qr_session
  WHERE ((qr_session.id = current_setting('app.qr_session_id'::text, true)) AND (qr_session."userId" = current_setting('app.qr_user_id'::text, true)) AND (qr_session."sessionCapabilityHash" = current_setting('app.auth_session_hash'::text, true)) AND (qr_session."sessionCapabilityHashVersion" = 'sha256-v1'::text) AND (qr_session."sessionCapabilityRevokedAt" IS NULL) AND (qr_session."sessionCapabilityExpiresAt" > clock_timestamp()) AND (qr_session."revokedAt" IS NULL) AND (qr_session."expiresAt" > clock_timestamp())))) AND (current_setting('app.qr_operation'::text, true) = 'qr-code-read-enriched'::text) AND ("qrCodeId" = ANY (string_to_array(current_setting('app.qr_target_code_ids'::text, true), ','::text))))));
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA "app_rls" FROM "mscqr_prd_rls_phase2_auth_owner";
