-- Capability-bound notification and incident-email persistence.
-- {{AUTH_OWNER}} owns these functions; runtime roles receive exact EXECUTE only.

CREATE OR REPLACE FUNCTION app_rls.b03_authenticated_context_valid()
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  IF session_user <> {{APP_ROLE}}
     OR current_setting('app.auth_session_verified',true) <> '1'
     OR current_setting('app.b03_actor_id',true) IS DISTINCT FROM current_setting('app.user_id',true)
  THEN RETURN false; END IF;

  RETURN EXISTS (
    SELECT 1 FROM public."RefreshToken" session_row
     WHERE session_row.id=current_setting('app.auth_session_id',true)
       AND session_row."userId"=current_setting('app.b03_actor_id',true)
       AND session_row."sessionCapabilityHash"=current_setting('app.auth_session_hash',true)
       AND session_row."sessionCapabilityHashVersion"='sha256-v1'
       AND session_row."sessionCapabilityRevokedAt" IS NULL
       AND session_row."sessionCapabilityExpiresAt">clock_timestamp()
       AND session_row."revokedAt" IS NULL
       AND session_row."expiresAt">clock_timestamp()
  );
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_authenticated_context_valid() FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_require_authenticated_actor(p_request_id text)
RETURNS TABLE(user_id text, role text, organization_id text, licensee_id text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
BEGIN
  IF p_request_id IS NULL OR length(p_request_id) NOT BETWEEN 1 AND 128
     OR p_request_id !~ '^[!-~]+$'
     OR p_request_id IS DISTINCT FROM current_setting('app.request_id', true) THEN
    RAISE EXCEPTION 'B03_AUTHENTICATED_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;

  SELECT * INTO actor
  FROM app_rls.b01_authenticated_actor(
    current_setting('app.user_id', true),
    current_setting('app.auth_session_id', true),
    p_request_id
  );

  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','MANUFACTURER_ADMIN') THEN
    RAISE EXCEPTION 'B03_AUTHENTICATED_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM set_config('app.b03_actor_id', actor."userId", true),
          set_config('app.b03_actor_role', actor.role, true),
          set_config('app.b03_actor_org_id', coalesce(actor."organizationId", ''), true),
          set_config('app.b03_actor_licensee_id', coalesce(actor."licenseeId", ''), true);

  RETURN QUERY SELECT actor."userId"::text, actor.role::text,
    actor."organizationId"::text, actor."licenseeId"::text;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_assert_requested_scope(
  p_licensee_id text,
  p_organization_id text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor_role text := current_setting('app.b03_actor_role', true);
DECLARE actor_id text := current_setting('app.b03_actor_id', true);
DECLARE actor_licensee text := nullif(current_setting('app.b03_actor_licensee_id', true), '');
DECLARE actor_org text := nullif(current_setting('app.b03_actor_org_id', true), '');
BEGIN
  IF actor_role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN
    IF p_licensee_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public."Licensee" l
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE l.id=p_licensee_id
        AND (p_organization_id IS NULL OR o.id=p_organization_id)
        AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
    ) THEN
      RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
    END IF;
  ELSIF actor_role='LICENSEE_ADMIN' THEN
    IF p_licensee_id IS DISTINCT FROM actor_licensee
       OR (p_organization_id IS NOT NULL AND p_organization_id IS DISTINCT FROM actor_org) THEN
      RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
    END IF;
  ELSIF actor_role='MANUFACTURER_ADMIN' THEN
    IF p_licensee_id IS NULL OR NOT EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      JOIN public."Licensee" l ON l.id=ml."licenseeId"
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=actor_id AND ml."licenseeId"=p_licensee_id
        AND (p_organization_id IS NULL OR p_organization_id=actor_org)
        AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
    ) THEN
      RAISE EXCEPTION 'B03_TENANT_SCOPE_DENIED' USING ERRCODE='42501';
    END IF;
  ELSE
    RAISE EXCEPTION 'B03_AUTHENTICATED_BOUNDARY_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM set_config('app.b03_licensee_id', coalesce(p_licensee_id, ''), true),
          set_config('app.b03_organization_id', coalesce(p_organization_id, ''), true);
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_primary_superadmin_email()
RETURNS TABLE(email text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  PERFORM app_rls.b03_require_authenticated_actor(current_setting('app.request_id', true));
  PERFORM set_config('app.b03_operation','superadmin-read',true);
  RETURN QUERY
  SELECT u.email::text
  FROM public."User" u
  WHERE u.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
    AND u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL
  ORDER BY u."createdAt",u.id
  LIMIT 1;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_superadmin_alert_emails()
RETURNS TABLE(email text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  PERFORM app_rls.b03_require_authenticated_actor(current_setting('app.request_id', true));
  PERFORM set_config('app.b03_operation','superadmin-read',true);
  RETURN QUERY
  SELECT u.email::text
  FROM public."User" u
  WHERE u.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
    AND u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL
  ORDER BY u."createdAt",u.id
  LIMIT 100;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_resolve_incident_email_actor(p_actor_user_id text)
RETURNS TABLE(id text,email text,name text,role text,active boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
BEGIN
  SELECT * INTO actor
  FROM app_rls.b03_require_authenticated_actor(current_setting('app.request_id', true));
  IF p_actor_user_id IS DISTINCT FROM actor.user_id THEN
    RAISE EXCEPTION 'B03_INCIDENT_EMAIL_ACTOR_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','actor-read',true);
  RETURN QUERY
  SELECT u.id::text,u.email::text,u.name::text,u.role::text,
    (u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL)
  FROM public."User" u WHERE u.id=actor.user_id;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_create_role_notifications(
  p_audience text,p_title text,p_body text,p_type text,p_licensee_id text,p_organization_id text,
  p_incident_id text,p_data jsonb,p_channels text[],p_request_id text
) RETURNS TABLE(
  "notificationId" text,"userId" text,"userEmail" text,"userRole" text,
  "userLicenseeId" text,"userOrganizationId" text,"channel" text,
  "writeResult" jsonb,"sideEffectRequired" boolean
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_create_user_notification(
  p_user_id text,p_title text,p_body text,p_type text,p_licensee_id text,p_organization_id text,
  p_incident_id text,p_data jsonb,p_channel text,p_request_id text
) RETURNS TABLE(
  "notificationId" text,"userId" text,"userEmail" text,"userRole" text,
  "userLicenseeId" text,"userOrganizationId" text,"channel" text,
  "writeResult" jsonb,"sideEffectRequired" boolean,"notification" jsonb
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE recipient record;
DECLARE notification_id text := gen_random_uuid()::text;
DECLARE projection jsonb;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_channel NOT IN ('WEB','EMAIL') OR p_title IS NULL OR length(p_title) NOT BETWEEN 1 AND 255
     OR p_body IS NULL OR length(p_body) NOT BETWEEN 1 AND 10000
     OR p_type IS NULL OR length(p_type) NOT BETWEEN 1 AND 128
     OR octet_length(coalesce(p_data,'null'::jsonb)::text)>65536 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(p_licensee_id,p_organization_id);
  PERFORM set_config('app.b03_operation','notification-write',true),
          set_config('app.b03_target_user_id',p_user_id,true);
  SELECT u.id,u.email,u.role::text AS role,u."licenseeId",u."orgId" INTO recipient
  FROM public."User" u
  WHERE u.id=p_user_id AND u."isActive" AND u.status='ACTIVE'
    AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL;
  IF NOT FOUND
     OR (actor.role='LICENSEE_ADMIN' AND recipient."licenseeId" IS DISTINCT FROM actor.licensee_id)
     OR (actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
       SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=recipient."licenseeId"
     )) THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_TARGET_DENIED' USING ERRCODE='42501';
  END IF;
  IF p_licensee_id IS NOT NULL AND recipient."licenseeId" IS DISTINCT FROM p_licensee_id THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_TARGET_DENIED' USING ERRCODE='42501';
  END IF;

  INSERT INTO public."Notification"(
    id,"userId","orgId","licenseeId","incidentId",audience,channel,type,title,body,data,"updatedAt"
  ) VALUES (
    notification_id,recipient.id,coalesce(p_organization_id,recipient."orgId"),
    coalesce(p_licensee_id,recipient."licenseeId"),p_incident_id,'ALL',
    p_channel::public."NotificationChannel",p_type,p_title,p_body,p_data,clock_timestamp()
  );
  SELECT jsonb_build_object(
    'id',notification_id,'userId',recipient.id,'orgId',coalesce(p_organization_id,recipient."orgId"),
    'licenseeId',coalesce(p_licensee_id,recipient."licenseeId"),'incidentId',p_incident_id,
    'audience','ALL','channel',p_channel,'type',p_type,'title',p_title,'body',p_body,
    'data',p_data,'readAt',NULL,'emailedAt',NULL,'createdAt',clock_timestamp(),'updatedAt',clock_timestamp()
  ) INTO projection;
  RETURN QUERY SELECT notification_id,recipient.id::text,recipient.email::text,recipient.role,
    recipient."licenseeId"::text,recipient."orgId"::text,p_channel,
    jsonb_build_object('count',1),true,projection;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_mark_notification_emailed(
  p_notification_id text,p_emailed_at timestamp without time zone,p_request_id text
) RETURNS TABLE(updated boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE changed integer;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_emailed_at IS NULL OR abs(extract(epoch FROM (p_emailed_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.b03_operation','notification-email-update',true),
          set_config('app.b03_notification_id',p_notification_id,true);
  UPDATE public."Notification" n SET "emailedAt"=coalesce(n."emailedAt",p_emailed_at),"updatedAt"=clock_timestamp()
  WHERE n.id=p_notification_id AND (
    actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
    OR n."userId"=actor.user_id
    OR (actor.role='LICENSEE_ADMIN' AND n."licenseeId"=actor.licensee_id)
    OR (actor.role='MANUFACTURER_ADMIN' AND EXISTS (
      SELECT 1 FROM public."ManufacturerLicenseeLink" ml
      WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=n."licenseeId"
    ))
  );
  GET DIAGNOSTICS changed=ROW_COUNT;
  RETURN QUERY SELECT changed=1;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_list_notifications_for_user(
  p_user_id text,p_limit integer,p_offset integer,p_unread_only boolean,
  p_cursor_created_at timestamp without time zone,p_cursor_id text,p_request_id text
) RETURNS TABLE(notifications jsonb,total integer,unread integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE audience_value text;
DECLARE rows_json jsonb;
DECLARE total_count integer;
DECLARE unread_count integer;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_user_id IS DISTINCT FROM actor.user_id OR p_limit NOT BETWEEN 1 AND 100
     OR p_offset NOT BETWEEN 0 AND 1000000 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_READ_DENIED' USING ERRCODE='42501';
  END IF;
  audience_value:=CASE actor.role
    WHEN 'SUPER_ADMIN' THEN 'SUPER_ADMIN'
    WHEN 'PLATFORM_SUPER_ADMIN' THEN 'SUPER_ADMIN'
    WHEN 'LICENSEE_ADMIN' THEN 'LICENSEE_ADMIN'
    ELSE 'MANUFACTURER'
  END;
  PERFORM set_config('app.b03_operation','notification-read',true);

  WITH visible AS (
    SELECT n.id,n."userId",n."orgId",n."licenseeId",n."incidentId",n.audience,n.channel,
      n.type,n.title,n.body,n.data,n."readAt",n."emailedAt",n."createdAt",n."updatedAt"
    FROM public."Notification" n
    WHERE n.channel='WEB'
      AND (n."userId"=actor.user_id OR (
        n."userId" IS NULL AND n.audience::text IN ('ALL',audience_value)
        AND (
          actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          OR n."licenseeId" IS NULL
          OR (actor.role='LICENSEE_ADMIN' AND n."licenseeId"=actor.licensee_id)
          OR (actor.role='MANUFACTURER_ADMIN' AND EXISTS (
            SELECT 1 FROM public."ManufacturerLicenseeLink" ml
            WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=n."licenseeId"
          ))
        )
      ))
      AND NOT (actor.role='LICENSEE_ADMIN' AND lower(n.type)=ANY(ARRAY[
        'manufacturer_batch_assigned','manufacturer_print_job_created','manufacturer_print_job_confirmed',
        'system_print_job_created','system_print_job_completed','system_print_job_failed','system_printer_status_changed'
      ]))
  ), page AS (
    SELECT * FROM visible
    WHERE (NOT p_unread_only OR "readAt" IS NULL)
      AND (p_cursor_created_at IS NULL OR ("createdAt",id)<(p_cursor_created_at,p_cursor_id))
    ORDER BY "createdAt" DESC,id DESC
    LIMIT p_limit OFFSET CASE WHEN p_cursor_created_at IS NULL THEN p_offset ELSE 0 END
  )
  SELECT
    (SELECT coalesce(jsonb_agg(to_jsonb(page) ORDER BY "createdAt" DESC,id DESC),'[]'::jsonb) FROM page),
    (SELECT count(*)::integer FROM visible WHERE (NOT p_unread_only OR "readAt" IS NULL)),
    (SELECT count(*)::integer FROM visible WHERE "readAt" IS NULL)
  INTO rows_json,total_count,unread_count;
  RETURN QUERY SELECT rows_json,
    CASE WHEN p_cursor_created_at IS NULL THEN total_count ELSE NULL END,
    unread_count;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_mark_notification_read(
  p_notification_id text,p_user_id text,p_read_at timestamp without time zone,p_request_id text
) RETURNS TABLE(notification jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE selected record;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_user_id IS DISTINCT FROM actor.user_id OR p_read_at IS NULL
     OR abs(extract(epoch FROM (p_read_at-clock_timestamp())))>300 THEN
    RAISE EXCEPTION 'B03_NOTIFICATION_READ_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','notification-read-update',true),
          set_config('app.b03_notification_id',p_notification_id,true);
  SELECT n.id,n."userId",n."orgId",n."licenseeId",n."incidentId",n.audience,n.channel,
    n.type,n.title,n.body,n.data,n."readAt",n."emailedAt",n."createdAt",n."updatedAt"
    INTO selected FROM public."Notification" n
  WHERE n.id=p_notification_id AND n.channel='WEB' AND n."userId"=actor.user_id
  FOR UPDATE;
  IF NOT FOUND THEN RETURN QUERY SELECT NULL::jsonb; RETURN; END IF;
  UPDATE public."Notification" n
  SET "readAt"=coalesce(n."readAt",p_read_at),"updatedAt"=clock_timestamp()
  WHERE n.id=selected.id
  RETURNING n.id,n."userId",n."orgId",n."licenseeId",n."incidentId",n.audience,n.channel,
    n.type,n.title,n.body,n.data,n."readAt",n."emailedAt",n."createdAt",n."updatedAt"
    INTO selected;
  RETURN QUERY SELECT to_jsonb(selected);
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_mark_all_notifications_read(
  p_user_id text,p_read_at timestamp without time zone,p_request_id text
) RETURNS TABLE(count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_attention_queue_projection(
  p_licensee_id text,p_since timestamp without time zone,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE incidents jsonb;
DECLARE alerts jsonb;
DECLARE tickets jsonb;
DECLARE audits jsonb;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_since IS NULL
     OR p_since < clock_timestamp()-interval '25 hours'
     OR p_since > clock_timestamp()+interval '1 minute'
     OR (p_licensee_id IS NOT NULL AND p_licensee_id !~ '^[0-9a-fA-F-]{36}$') THEN
    RAISE EXCEPTION 'B03_ATTENTION_QUEUE_DENIED' USING ERRCODE='42501';
  END IF;
  IF actor.role IN ('LICENSEE_ADMIN','MANUFACTURER_ADMIN') AND p_licensee_id IS NULL THEN
    RAISE EXCEPTION 'B03_ATTENTION_QUEUE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM app_rls.b03_assert_requested_scope(
    p_licensee_id,
    CASE WHEN actor.role='LICENSEE_ADMIN' THEN actor.organization_id ELSE NULL END
  );
  PERFORM set_config('app.b03_operation','attention-read',true);

  WITH visible AS MATERIALIZED (
    SELECT i.id,i."qrCodeValue",i.severity::text AS severity,i.status::text AS status,i."createdAt"
    FROM public."Incident" i
    WHERE i.status::text=ANY(ARRAY[
      'NEW','TRIAGED','TRIAGE','INVESTIGATING','CONTAINMENT','ERADICATION',
      'RECOVERY','AWAITING_CUSTOMER','AWAITING_LICENSEE','REOPENED'
    ])
      AND (p_licensee_id IS NULL OR i."licenseeId"=p_licensee_id)
      AND (actor.role<>'MANUFACTURER_ADMIN' OR
        EXISTS (
          SELECT 1 FROM public."QRCode" q JOIN public."Batch" b ON b.id=q."batchId"
          WHERE q.id=i."qrCodeId" AND b."manufacturerId"=actor.user_id
        ) OR EXISTS (
          SELECT 1 FROM public."QrScanLog" s JOIN public."Batch" b ON b.id=s."batchId"
          WHERE s.id=i."scanEventId" AND b."manufacturerId"=actor.user_id
        )
      )
  )
  SELECT jsonb_build_object(
    'count',count(*)::integer,
    'latest',(SELECT jsonb_build_object(
      'id',v.id,'qrCodeValue',v."qrCodeValue",'severity',v.severity,
      'status',v.status,'createdAt',v."createdAt"
    ) FROM visible v ORDER BY v."createdAt" DESC,v.id DESC LIMIT 1)
  ) INTO incidents FROM visible;

  WITH visible AS MATERIALIZED (
    SELECT a.id,a."alertType"::text AS "alertType",a.severity::text AS severity,
      a.message,a."createdAt"
    FROM public."PolicyAlert" a
    WHERE a."acknowledgedAt" IS NULL
      AND (p_licensee_id IS NULL OR a."licenseeId"=p_licensee_id)
      AND (actor.role<>'MANUFACTURER_ADMIN' OR a."manufacturerId"=actor.user_id)
  )
  SELECT jsonb_build_object(
    'count',count(*)::integer,
    'latest',(SELECT jsonb_build_object(
      'id',v.id,'alertType',v."alertType",'severity',v.severity,
      'message',v.message,'createdAt',v."createdAt"
    ) FROM visible v ORDER BY v."createdAt" DESC,v.id DESC LIMIT 1)
  ) INTO alerts FROM visible;

  WITH visible AS MATERIALIZED (
    SELECT t.id,t."referenceCode",t.status::text AS status,t.priority::text AS priority,t."updatedAt"
    FROM public."SupportTicket" t
    WHERE actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
      AND t.status::text=ANY(ARRAY['OPEN','IN_PROGRESS','WAITING_CUSTOMER'])
      AND (p_licensee_id IS NULL OR t."licenseeId"=p_licensee_id)
  )
  SELECT jsonb_build_object(
    'count',count(*)::integer,
    'latest',(SELECT jsonb_build_object(
      'id',v.id,'referenceCode',v."referenceCode",'status',v.status,
      'priority',v.priority,'updatedAt',v."updatedAt"
    ) FROM visible v ORDER BY v."updatedAt" DESC,v.id DESC LIMIT 1)
  ) INTO tickets FROM visible;

  WITH visible AS MATERIALIZED (
    SELECT a.id,a.action,a."entityType",a."entityId",a."createdAt"
    FROM public."AuditLog" a
    WHERE a."createdAt">=p_since
      AND (
        (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          AND (p_licensee_id IS NULL OR a."licenseeId"=p_licensee_id))
        OR (actor.role='LICENSEE_ADMIN' AND a."licenseeId"=actor.licensee_id)
        OR (actor.role='MANUFACTURER_ADMIN' AND a."userId"=actor.user_id)
      )
  )
  SELECT jsonb_build_object(
    'count',count(*)::integer,
    'latest',(SELECT jsonb_build_object(
      'id',v.id,'action',v.action,'entityType',v."entityType",
      'entityId',v."entityId",'createdAt',v."createdAt"
    ) FROM visible v ORDER BY v."createdAt" DESC,v.id DESC LIMIT 1)
  ) INTO audits FROM visible;

  RETURN jsonb_build_object(
    'incidents',incidents,'policyAlerts',alerts,
    'supportTickets',tickets,'auditEvents',audits
  );
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_resolve_incident_notification_scope(p_incident_id text)
RETURNS TABLE("incidentId" text,"licenseeId" text,"manufacturerOrganizationId" text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE incident_scope record;
BEGIN
  SELECT * INTO actor
  FROM app_rls.b03_require_authenticated_actor(current_setting('app.request_id', true));
  PERFORM set_config('app.b03_operation','incident-scope-read',true),
          set_config('app.b03_incident_id',p_incident_id,true);
  SELECT i.id,i."licenseeId",manufacturer."orgId" INTO incident_scope
  FROM public."Incident" i
  LEFT JOIN public."QRCode" qr ON qr.id=i."qrCodeId"
  LEFT JOIN public."Batch" b ON b.id=qr."batchId"
  LEFT JOIN public."User" manufacturer ON manufacturer.id=b."manufacturerId"
  WHERE i.id=p_incident_id;
  IF NOT FOUND
     OR (actor.role='LICENSEE_ADMIN' AND incident_scope."licenseeId" IS DISTINCT FROM actor.licensee_id)
     OR (actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
       SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=incident_scope."licenseeId"
     )) THEN
    RAISE EXCEPTION 'B03_INCIDENT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;
  RETURN QUERY SELECT incident_scope.id::text,incident_scope."licenseeId"::text,
    incident_scope."orgId"::text;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_claim_incident_email_delivery(
  p_incident_id text,p_licensee_id text,p_actor_user_id text,p_sender_mode text,
  p_to_address text,p_subject text,p_body_preview text,p_attempted_from text,p_used_from text,
  p_reply_to text,p_template text,p_request_id text,p_idempotency_key text,p_payload_digest text
) RETURNS TABLE(
  "deliveryId" text,"disposition" text,"delivered" boolean,"providerMessageId" text,
  "emailErrorCode" text,"attemptedFrom" text,"usedFrom" text,"replyTo" text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE incident_scope record;
DECLARE existing record;
DECLARE delivery_id text := gen_random_uuid()::text;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF p_sender_mode NOT IN ('actor','system') OR p_to_address IS NULL OR length(p_to_address) NOT BETWEEN 3 AND 320
     OR p_to_address !~ '^[^[:space:]@]+@[^[:space:]@]+$'
     OR p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 998
     OR length(coalesce(p_body_preview,''))>500
     OR p_idempotency_key !~ '^[0-9a-f]{64}$' OR p_payload_digest !~ '^[0-9a-f]{64}$'
     OR (p_sender_mode='actor' AND p_actor_user_id IS DISTINCT FROM actor.user_id) THEN
    RAISE EXCEPTION 'B03_INCIDENT_EMAIL_INPUT_DENIED' USING ERRCODE='22023';
  END IF;
  PERFORM set_config('app.b03_operation','incident-email-write',true),
          set_config('app.b03_incident_id',p_incident_id,true);
  SELECT i.id,i."licenseeId" INTO incident_scope
  FROM public."Incident" i WHERE i.id=p_incident_id;
  IF NOT FOUND OR (p_licensee_id IS NOT NULL AND p_licensee_id IS DISTINCT FROM incident_scope."licenseeId")
     OR (actor.role='LICENSEE_ADMIN' AND actor.licensee_id IS DISTINCT FROM incident_scope."licenseeId")
     OR (actor.role='MANUFACTURER_ADMIN' AND NOT EXISTS (
       SELECT 1 FROM public."ManufacturerLicenseeLink" ml
       WHERE ml."manufacturerId"=actor.user_id AND ml."licenseeId"=incident_scope."licenseeId"
     )) THEN
    RAISE EXCEPTION 'B03_INCIDENT_SCOPE_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM set_config('app.b03_licensee_id',coalesce(incident_scope."licenseeId",''),true);
  SELECT k.id,k."requestHash",k."statusCode",k."responsePayload",k."completedAt"
    INTO existing FROM public."ActionIdempotencyKey" k
  WHERE k."keyHash"=p_idempotency_key FOR UPDATE;
  IF FOUND THEN
    IF existing."requestHash" IS DISTINCT FROM p_payload_digest THEN
      RAISE EXCEPTION 'B03_IDEMPOTENCY_CONFLICT' USING ERRCODE='23505';
    END IF;
    RETURN QUERY SELECT existing."responsePayload"->>'deliveryId',
      CASE
        WHEN existing."completedAt" IS NULL THEN 'IN_FLIGHT'
        WHEN existing."statusCode"=200 THEN 'REPLAY_SENT'
        ELSE 'REPLAY_FAILED'
      END,
      existing."statusCode"=200,
      existing."responsePayload"->>'providerMessageId',
      existing."responsePayload"->>'emailErrorCode',
      existing."responsePayload"->>'attemptedFrom',
      existing."responsePayload"->>'usedFrom',
      existing."responsePayload"->>'replyTo';
    RETURN;
  END IF;

  INSERT INTO public."ActionIdempotencyKey"(
    id,"keyHash",action,scope,"requestHash","responsePayload","expiresAt"
  ) VALUES (
    gen_random_uuid()::text,p_idempotency_key,'b03-incident-email',p_incident_id,
    p_payload_digest,jsonb_build_object('deliveryId',delivery_id),clock_timestamp()+interval '1 day'
  );
  INSERT INTO public."IncidentCommunication"(
    id,"incidentId",direction,channel,"toAddress",subject,"bodyPreview","attemptedFrom",
    "usedFrom","replyTo",status
  ) VALUES (
    delivery_id,p_incident_id,'OUTBOUND','EMAIL',lower(p_to_address),p_subject,p_body_preview,
    p_attempted_from,p_used_from,p_reply_to,'QUEUED'
  );
  RETURN QUERY SELECT delivery_id,'CLAIMED',false,NULL::text,NULL::text,
    p_attempted_from,p_used_from,p_reply_to;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_complete_incident_email_delivery(
  p_delivery_id text,p_idempotency_key text,p_provider_message_id text,p_email_error_code text,
  p_status text,p_smtp_config_source text,p_used_from text,p_completed_at timestamp without time zone
) RETURNS TABLE("communicationId" text,"eventId" text,"auditLogId" text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_list_policy_alerts(
  p_licensee_id text,p_alert_type text,p_severity text,p_acknowledged boolean,
  p_limit integer,p_offset integer,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_list_policy_alerts(text,text,text,boolean,integer,integer,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_acknowledge_policy_alert(p_alert_id text,p_ip_hash text,p_request_id text,p_mfa_age_minutes integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_acknowledge_policy_alert(text,text,text,integer) FROM PUBLIC;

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

CREATE OR REPLACE FUNCTION app_rls.b03_create_support_issue_report(
  p_licensee_id text,p_organization_id text,p_title text,p_description text,
  p_source_path text,p_page_url text,p_auto_detected boolean,
  p_screenshot_path text,p_screenshot_mime text,p_screenshot_size integer,
  p_diagnostics jsonb,p_ip_hash text,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE report_id text := gen_random_uuid()::text;
DECLARE created_at timestamp without time zone := (clock_timestamp() AT TIME ZONE 'UTC')::timestamp(3);
BEGIN
  IF current_setting('app.purpose',true)<>'support-report-create'
     OR p_request_id IS NULL OR p_request_id IS DISTINCT FROM current_setting('app.request_id',true)
     OR length(btrim(coalesce(p_title,''))) NOT BETWEEN 5 AND 160
     OR length(coalesce(p_description,''))>5000
     OR length(coalesce(p_source_path,''))>500
     OR length(coalesce(p_page_url,''))>1200
     OR octet_length(coalesce(p_diagnostics::text,''))>250000
     OR (p_ip_hash IS NOT NULL AND p_ip_hash !~ '^[0-9a-f]{12}:[0-9a-f]{64}$')
     OR length(coalesce(p_screenshot_path,''))>191
     OR length(coalesce(p_screenshot_mime,''))>80
     OR (p_screenshot_size IS NOT NULL AND p_screenshot_size NOT BETWEEN 0 AND 10000000) THEN
    RAISE EXCEPTION 'B03_SUPPORT_REPORT_DENIED' USING ERRCODE='42501';
  END IF;

  SELECT * INTO actor FROM app_rls.revalidate_authenticated_actor(
    current_setting('app.user_id',true),current_setting('app.auth_session_id',true),
    p_licensee_id,p_organization_id,created_at,p_request_id
  );
  IF NOT FOUND OR actor.role NOT IN (
    'SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','ORG_ADMIN',
    'MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER'
  ) OR (actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND actor."licenseeId" IS NULL) THEN
    RAISE EXCEPTION 'B03_SUPPORT_REPORT_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM set_config('app.b03_actor_id',actor."userId",true),
          set_config('app.b03_actor_role',actor.role,true),
          set_config('app.b03_operation','support-report-create',true),
          set_config('app.b03_support_report_id',report_id,true),
          set_config('app.b03_licensee_id',coalesce(actor."licenseeId",''),true);
  INSERT INTO public."SupportIssueReport"(
    id,"reporterUserId","reporterRole","licenseeId",title,description,
    "sourcePath","pageUrl","autoDetected","screenshotPath","screenshotMime",
    "screenshotSize",diagnostics,"createdAt","updatedAt"
  ) VALUES (
    report_id,actor."userId",actor.role::public."UserRole",actor."licenseeId",
    btrim(p_title),nullif(btrim(coalesce(p_description,'')),''),
    nullif(btrim(coalesce(p_source_path,'')),''),nullif(btrim(coalesce(p_page_url,'')),''),
    coalesce(p_auto_detected,false),p_screenshot_path,p_screenshot_mime,
    p_screenshot_size,p_diagnostics,created_at,created_at
  );
  INSERT INTO public."AuditLogOutbox"(id,payload,"updatedAt") VALUES (
    gen_random_uuid()::text,
    jsonb_build_object('userId',actor."userId",'orgId',p_organization_id,
      'licenseeId',actor."licenseeId",'action','SUPPORT_ISSUE_REPORTED',
      'entityType','SupportIssueReport','entityId',report_id,
      'details',jsonb_build_object('autoDetected',coalesce(p_auto_detected,false),
        'sourcePath',p_source_path,'screenshotAttached',p_screenshot_path IS NOT NULL),
      'ipHash',p_ip_hash),created_at
  );
  PERFORM set_config('app.b03_operation','support-report-notification',true);
  INSERT INTO public."Notification"(
    id,"userId","orgId","licenseeId",audience,channel,type,title,body,data,"updatedAt"
  )
  SELECT gen_random_uuid()::text,u.id,p_organization_id,actor."licenseeId",
    'SUPER_ADMIN'::public."NotificationAudience",'WEB'::public."NotificationChannel",
    'support_issue_reported','New support issue reported',
    'A support issue was submitted: ' || btrim(p_title),
    jsonb_build_object('supportReportId',report_id,'sourcePath',p_source_path,
      'pageUrl',p_page_url,'reporterUserId',actor."userId",'reporterRole',actor.role,
      'targetRoute','/support'),created_at
  FROM public."User" u
  WHERE u.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
    AND u."isActive" AND u.status='ACTIVE' AND u."deletedAt" IS NULL AND u."disabledAt" IS NULL;
  RETURN jsonb_build_object(
    'id',report_id,'status','OPEN',
    'createdAt',to_char(created_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'reporterUserId',actor."userId",'reporterRole',actor.role,
    'licenseeId',actor."licenseeId",'title',btrim(p_title),
    'sourcePath',p_source_path,'pageUrl',p_page_url
  );
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_require_authenticated_actor(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_assert_requested_scope(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_primary_superadmin_email() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_superadmin_alert_emails() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_resolve_incident_email_actor(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_create_role_notifications(text,text,text,text,text,text,text,jsonb,text[],text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_create_user_notification(text,text,text,text,text,text,text,jsonb,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_mark_notification_emailed(text,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_list_notifications_for_user(text,integer,integer,boolean,timestamp without time zone,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_mark_notification_read(text,text,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_mark_all_notifications_read(text,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_attention_queue_projection(text,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_resolve_incident_notification_scope(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_claim_incident_email_delivery(text,text,text,text,text,text,text,text,text,text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_complete_incident_email_delivery(text,text,text,text,text,text,text,timestamp without time zone) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_list_support_tickets(text,text,text,text,integer,integer,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_get_support_ticket(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_update_support_ticket(text,text,text,boolean,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_add_support_ticket_message(text,text,boolean,timestamp without time zone,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_create_support_issue_report(text,text,text,text,text,text,boolean,text,text,integer,jsonb,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_list_support_issue_reports(
  p_limit integer,p_offset integer,p_licensee_id text,
  p_actor_licensee_id text,p_actor_organization_id text,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE reports jsonb;
DECLARE total_count integer;
BEGIN
  IF current_setting('app.purpose',true)<>'support-report-list'
     OR p_request_id IS DISTINCT FROM current_setting('app.request_id',true)
     OR p_limit NOT BETWEEN 1 AND 200 OR p_offset NOT BETWEEN 0 AND 5000
     OR (p_licensee_id IS NOT NULL AND p_licensee_id !~* '^[0-9a-f-]{36}$') THEN
    RAISE EXCEPTION 'B03_SUPPORT_REPORT_READ_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.revalidate_authenticated_actor(
    current_setting('app.user_id',true),current_setting('app.auth_session_id',true),
    p_actor_licensee_id,p_actor_organization_id,clock_timestamp()::timestamp without time zone,p_request_id
  );
  IF NOT FOUND OR actor.role NOT IN (
    'SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','ORG_ADMIN',
    'MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER'
  ) OR (actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND
    (actor."licenseeId" IS NULL OR p_licensee_id IS NOT NULL)) THEN
    RAISE EXCEPTION 'B03_SUPPORT_REPORT_READ_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_actor_id',actor."userId",true),
          set_config('app.b03_actor_role',actor.role,true),
          set_config('app.b03_actor_licensee_id',coalesce(actor."licenseeId",''),true),
          set_config('app.b03_licensee_id',coalesce(actor."licenseeId",''),true),
          set_config('app.b03_operation','support-report-list',true);
  WITH visible AS NOT MATERIALIZED (
    SELECT r.id,r."reporterUserId",r."reporterRole",r."licenseeId",r."referenceCode",
      r."publicName",r."publicEmail",r."issueType",r."verificationCode",r."productReference",
      r.priority,r.title,r.description,r.status,r."internalNote",r."responseMessage",
      r."respondedAt",r."respondedByUserId",r."emailDeliveryStatus",r."emailErrorCode",
      r."acknowledgementEmailDeliveryStatus",r."acknowledgementEmailErrorCode",
      r."sourcePath",r."pageUrl",r."autoDetected",r."screenshotPath",r."screenshotMime",
      r."screenshotSize",r.diagnostics,r."createdAt",r."updatedAt"
    FROM public."SupportIssueReport" r
    WHERE (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR
      (r."reporterUserId"=actor."userId" AND r."licenseeId"=actor."licenseeId"))
      AND (p_licensee_id IS NULL OR r."licenseeId"=p_licensee_id)
  ), page AS (
    SELECT * FROM visible ORDER BY "createdAt" DESC,id DESC LIMIT p_limit OFFSET p_offset
  )
  SELECT (SELECT coalesce(jsonb_agg(
    (CASE WHEN actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') THEN to_jsonb(page)
      ELSE to_jsonb(page)-'internalNote'-'emailErrorCode'-'acknowledgementEmailErrorCode' END)
    || jsonb_build_object(
      'createdAt',to_char(page."createdAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'updatedAt',to_char(page."updatedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'respondedAt',to_char(page."respondedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
    || jsonb_build_object(
      'reporterUser',(SELECT jsonb_build_object('id',u.id,'name',u.name,'email',u.email,'role',u.role)
        FROM public."User" u WHERE u.id=page."reporterUserId"),
      'respondedByUser',(SELECT jsonb_build_object('id',u.id,'name',u.name,'role',u.role)
        || CASE WHEN actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
          THEN jsonb_build_object('email',u.email) ELSE '{}'::jsonb END
        FROM public."User" u WHERE u.id=page."respondedByUserId"),
      'licensee',(SELECT jsonb_build_object('id',l.id,'name',l.name,'prefix',l.prefix)
        FROM public."Licensee" l WHERE l.id=page."licenseeId")
    ) ORDER BY page."createdAt" DESC,page.id),'[]'::jsonb) FROM page),
    (SELECT count(*)::integer FROM visible) INTO reports,total_count;
  RETURN jsonb_build_object('reports',reports,'total',total_count,'limit',p_limit,'offset',p_offset);
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_support_issue_screenshot_access(
  p_file_name text,p_actor_licensee_id text,p_actor_organization_id text,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE report record;
BEGIN
  IF current_setting('app.purpose',true)<>'support-report-screenshot'
     OR p_request_id IS DISTINCT FROM current_setting('app.request_id',true)
     OR p_file_name IS NULL OR length(p_file_name) NOT BETWEEN 1 AND 191 THEN
    RAISE EXCEPTION 'B03_SUPPORT_SCREENSHOT_DENIED' USING ERRCODE='42501';
  END IF;
  SELECT * INTO actor FROM app_rls.revalidate_authenticated_actor(
    current_setting('app.user_id',true),current_setting('app.auth_session_id',true),
    p_actor_licensee_id,p_actor_organization_id,clock_timestamp()::timestamp without time zone,p_request_id
  );
  IF NOT FOUND OR actor.role NOT IN (
    'SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN','ORG_ADMIN',
    'MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER'
  ) OR (actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') AND actor."licenseeId" IS NULL) THEN
    RAISE EXCEPTION 'B03_SUPPORT_SCREENSHOT_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_actor_id',actor."userId",true),
          set_config('app.b03_actor_role',actor.role,true),
          set_config('app.b03_actor_licensee_id',coalesce(actor."licenseeId",''),true),
          set_config('app.b03_operation','support-report-screenshot',true);
  SELECT r.id,r."screenshotMime" INTO report FROM public."SupportIssueReport" r
  WHERE r."screenshotPath"=p_file_name
    AND (actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN') OR
      (r."reporterUserId"=actor."userId" AND r."licenseeId"=actor."licenseeId"))
  ORDER BY r."createdAt" DESC,r.id DESC LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jsonb_build_object('id',report.id,'mime',report."screenshotMime");
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_list_support_issue_reports(integer,integer,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_support_issue_screenshot_access(text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_respond_support_issue_report(
  p_report_id text,p_message text,p_status text,p_ip_hash text,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE report record;
DECLARE replay record;
DECLARE recipient text;
DECLARE tenant_org_id text;
DECLARE response_at timestamp without time zone := (clock_timestamp() AT TIME ZONE 'UTC')::timestamp(3);
DECLARE response_iso text;
DECLARE response_key text;
DECLARE email_id text;
DECLARE web_id text;
DECLARE delivery_state text;
DECLARE superseded_count integer;
DECLARE in_flight_count integer;
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR current_setting('app.purpose',true)<>'support-report-response'
     OR p_report_id !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR length(btrim(coalesce(p_message,''))) NOT BETWEEN 5 AND 5000
     OR (p_ip_hash IS NOT NULL AND p_ip_hash !~ '^[0-9a-f]{12}:[0-9a-f]{64}$')
     OR p_status NOT IN ('OPEN','RESPONDED','CLOSED') THEN
    RAISE EXCEPTION 'B03_SUPPORT_RESPONSE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM app_rls.require_recent_mfa_session(
    current_setting('app.auth_session_id',true),response_at,30
  );
  IF NOT FOUND THEN
    RAISE EXCEPTION 'B03_SUPPORT_RESPONSE_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.b03_operation','support-report-response',true),
          set_config('app.b03_support_report_id',p_report_id,true);
  SELECT r.id,r."reporterUserId",r."licenseeId",r."publicEmail",r."publicName",
    r."referenceCode",r.title,r.status,r."responseMessage",r."respondedByUserId",
    r."respondedAt",r."emailDeliveryStatus"
    INTO report FROM public."SupportIssueReport" r WHERE r.id=p_report_id FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT l."orgId" INTO tenant_org_id FROM public."Licensee" l WHERE l.id=report."licenseeId";
  PERFORM set_config('app.b03_licensee_id',coalesce(report."licenseeId",''),true),
          set_config('app.b03_target_user_id',coalesce(report."reporterUserId",''),true);
  IF report.status=p_status AND report."responseMessage"=btrim(p_message)
     AND report."respondedByUserId"=actor.user_id AND report."respondedAt" IS NOT NULL THEN
    response_key:=encode(sha256(convert_to(actor.user_id||':'||report.id||':'||p_status||':'||btrim(p_message)||':'||report."respondedAt"::text,'UTF8')),'hex');
    email_id:=substr(response_key,1,8)||'-'||substr(response_key,9,4)||'-4'||substr(response_key,14,3)||'-a'||substr(response_key,18,3)||'-'||substr(response_key,21,12);
    PERFORM set_config('app.b03_notification_id',email_id,true);
    SELECT n.body,n.data INTO replay FROM public."Notification" n WHERE n.id=email_id;
    IF FOUND AND (replay.data->>'respondedAt')::timestamp without time zone=report."respondedAt" THEN
      RETURN jsonb_build_object('id',report.id,'status',replay.data->>'status',
        'responseMessage',replay.body,'respondedAt',to_char(report."respondedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'emailDeliveryStatus',CASE WHEN replay.data->>'emailState'='QUEUED' THEN 'PENDING'
          ELSE replay.data->>'emailState' END,'replayed',true,
        'reporterUserId',report."reporterUserId",'licenseeId',report."licenseeId",'orgId',tenant_org_id);
    END IF;
  END IF;
  response_at:=greatest((clock_timestamp() AT TIME ZONE 'UTC')::timestamp(3),coalesce(report."respondedAt"+interval '1 millisecond',response_at));
  response_iso:=to_char(response_at,'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');
  response_key:=encode(sha256(convert_to(actor.user_id||':'||report.id||':'||p_status||':'||btrim(p_message)||':'||response_at::text,'UTF8')),'hex');
  email_id:=substr(response_key,1,8)||'-'||substr(response_key,9,4)||'-4'||substr(response_key,14,3)||'-a'||substr(response_key,18,3)||'-'||substr(response_key,21,12);
  web_id:=encode(sha256(convert_to('web:'||response_key,'UTF8')),'hex');
  web_id:=substr(web_id,1,8)||'-'||substr(web_id,9,4)||'-4'||substr(web_id,14,3)||'-a'||substr(web_id,18,3)||'-'||substr(web_id,21,12);
  WITH cancellable AS (
    SELECT n.id FROM public."Notification" n
    WHERE n.channel='EMAIL' AND n.type='support_issue_response'
      AND n.data->>'supportReportId'=p_report_id
      AND (n.data->>'emailState'='QUEUED' OR
        (n.data->>'emailState'='FAILED' AND coalesce((n.data->>'attempts')::integer,0)<5))
    ORDER BY n.id FOR UPDATE SKIP LOCKED
  )
  UPDATE public."Notification" n SET
    data=n.data||jsonb_build_object('emailState','CANCELLED','errorCode','SUPERSEDED',
      'supersededBy',email_id),"updatedAt"=response_at
  FROM cancellable c WHERE n.id=c.id;
  GET DIAGNOSTICS superseded_count = ROW_COUNT;
  SELECT count(*)::integer INTO in_flight_count FROM public."Notification" n
  WHERE n.channel='EMAIL' AND n.type='support_issue_response'
    AND n.data->>'supportReportId'=p_report_id AND n.data->>'emailState'='CLAIMED';
  SELECT coalesce(nullif(report."publicEmail",''),u.email) INTO recipient
    FROM (SELECT 1) anchor LEFT JOIN public."User" u ON u.id=report."reporterUserId";
  delivery_state:=CASE WHEN p_status='CLOSED' OR recipient IS NULL THEN 'SKIPPED' ELSE 'QUEUED' END;
  UPDATE public."SupportIssueReport" r SET status=p_status,
    "responseMessage"=btrim(p_message),"respondedAt"=response_at,
    "respondedByUserId"=actor.user_id,
    "emailDeliveryStatus"=CASE WHEN delivery_state='QUEUED' THEN 'PENDING' ELSE 'NOT_SENT' END,
    "emailErrorCode"=NULL,"updatedAt"=response_at
  WHERE r.id=p_report_id;
  INSERT INTO public."AuditLogOutbox"(id,payload,"updatedAt") VALUES (
    gen_random_uuid()::text,
    jsonb_build_object('userId',actor.user_id,'orgId',tenant_org_id,
      'licenseeId',report."licenseeId",'action','SUPPORT_ISSUE_RESPONDED',
      'entityType','SupportIssueReport','entityId',report.id,'ipHash',p_ip_hash,
      'details',jsonb_build_object('status',p_status,'responseLength',length(btrim(p_message)),
        'emailDeliveryStatus',CASE WHEN delivery_state='QUEUED' THEN 'PENDING' ELSE 'NOT_SENT' END,
        'supersededEmailCount',superseded_count,'priorEmailInFlight',in_flight_count>0)),response_at
  );
  PERFORM set_config('app.b03_notification_id',web_id,true);
  IF report."reporterUserId" IS NOT NULL THEN
    INSERT INTO public."Notification"(id,"userId","orgId","licenseeId",audience,channel,type,title,body,data,"updatedAt")
    VALUES (web_id,report."reporterUserId",tenant_org_id,report."licenseeId",
      'ALL','WEB','support_issue_response','Support response: '||report.title,
      btrim(p_message),jsonb_build_object('supportReportId',report.id,'status',p_status,
        'respondedAt',response_iso,'targetRoute','/support'),response_at);
  END IF;
  PERFORM set_config('app.b03_notification_id',email_id,true);
  INSERT INTO public."Notification"(id,"userId","orgId","licenseeId",audience,channel,type,title,body,data,"updatedAt")
  VALUES (email_id,report."reporterUserId",tenant_org_id,report."licenseeId",
    'ALL','EMAIL','support_issue_response','Support response: '||report.title,
    btrim(p_message),jsonb_build_object('supportReportId',report.id,'responseId',email_id,'status',p_status,
      'recipient',recipient,'reporterName',report."publicName",'referenceCode',report."referenceCode",
      'subject',report.title,
      'responderEmail',(SELECT u.email FROM public."User" u WHERE u.id=actor.user_id),
      'responderUserId',actor.user_id,
      'respondedAt',response_iso,'emailState',delivery_state,'attempts',0),response_at);
  RETURN jsonb_build_object('id',report.id,'status',p_status,
    'responseMessage',btrim(p_message),'respondedAt',response_iso,
    'emailDeliveryStatus',CASE WHEN delivery_state='QUEUED' THEN 'PENDING' ELSE 'NOT_SENT' END,
    'reporterUserId',report."reporterUserId",'licenseeId',report."licenseeId",'orgId',tenant_org_id,
    'priorEmailInFlight',in_flight_count>0,'replayed',false);
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_respond_support_issue_report(text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_claim_support_response_emails(
  p_attempted_at timestamp without time zone,p_batch_size integer
) RETURNS TABLE(id text,"organizationId" text,"licenseeId" text,"reporterUserId" text,title text,body text,data jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE stale record;
DECLARE candidate record;
DECLARE current_report record;
BEGIN
  IF (session_user<>{{WORKER_ROLE}}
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
  IF (session_user<>{{WORKER_ROLE}}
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

REVOKE ALL ON FUNCTION app_rls.b03_claim_support_response_emails(timestamp without time zone,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.b03_complete_support_response_email(text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_read_batch_sla(p_licensee_id text,p_limit integer,p_request_id text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_read_batch_sla(text,integer,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_list_scan_logs(
  p_licensee_id text,p_batch_id text,p_code text,p_status text,p_first_scan boolean,
  p_from timestamp without time zone,p_to timestamp without time zone,p_limit integer,p_offset integer,p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public
AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_list_scan_logs(text,text,text,text,boolean,timestamp without time zone,timestamp without time zone,integer,integer,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.b03_patch_security_policy(
  p_licensee_id text,p_patch jsonb,p_ip_hash text,p_request_id text,p_mfa_age_minutes integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_patch_security_policy(text,jsonb,text,text,integer) FROM PUBLIC;
