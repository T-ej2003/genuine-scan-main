-- Request-access review uses the existing capability-bound platform support authority.
CREATE OR REPLACE FUNCTION app_rls.b03_request_access_review(
  p_status text, p_limit integer, p_offset integer, p_id text, p_internal_note text,
  p_set_note boolean, p_assignee text, p_set_assignee boolean, p_request_id text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE actor record;
DECLARE result jsonb;
DECLARE reviewed_status text;
DECLARE reviewed_assignee text;
DECLARE purpose text := current_setting('app.purpose', true);
DECLARE changed_at timestamp without time zone := clock_timestamp();
BEGIN
  SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);
  IF actor.role IS NULL OR actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')
     OR (p_status IS NOT NULL AND p_status NOT IN ('NEW','REVIEWING','CONTACTED','QUALIFIED','CLOSED'))
     OR p_set_note IS NULL OR p_set_assignee IS NULL
     OR (p_id IS NULL AND (purpose IS DISTINCT FROM 'request-access-read'
          OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100
          OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 2000
          OR p_set_note OR p_set_assignee OR p_assignee IS NOT NULL OR p_internal_note IS NOT NULL))
     OR (p_id IS NOT NULL AND (purpose IS DISTINCT FROM 'request-access-update'
          OR p_id !~ '^[0-9a-fA-F-]{36}$'
          OR p_limit IS DISTINCT FROM 1 OR p_offset IS DISTINCT FROM 0
          OR (p_status IS NULL AND NOT p_set_note AND NOT p_set_assignee)
          OR length(coalesce(p_internal_note,'')) > 4000
          OR (p_assignee IS NOT NULL AND p_assignee !~ '^[0-9a-fA-F-]{36}$'))) THEN
    RAISE EXCEPTION 'B03_REQUEST_ACCESS_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM 1 FROM app_rls.require_recent_mfa_session(current_setting('app.auth_session_id',true),changed_at,30);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RECENT_MFA_DENIED' USING ERRCODE='42501';
  END IF;

  PERFORM set_config('app.b03_operation',purpose,true),
          set_config('app.b03_request_access_id',coalesce(p_id,''),true);

  IF p_id IS NOT NULL THEN
    UPDATE public."RequestAccess" r SET
      status = coalesce(p_status,r.status),
      "internalNote" = CASE WHEN p_set_note THEN p_internal_note ELSE r."internalNote" END,
      "assignedToUserId" = CASE WHEN p_set_assignee THEN p_assignee ELSE r."assignedToUserId" END,
      "reviewedByUserId" = CASE WHEN p_status IS NOT NULL AND p_status<>r.status THEN actor.user_id ELSE r."reviewedByUserId" END,
      "reviewedAt" = CASE WHEN p_status IS NOT NULL AND p_status<>r.status THEN changed_at ELSE r."reviewedAt" END,
      "updatedAt" = changed_at
    WHERE r.id=p_id
    RETURNING r.status,r."assignedToUserId" INTO reviewed_status,reviewed_assignee;
    IF NOT FOUND THEN RETURN NULL; END IF;

    INSERT INTO public."AuditLog"(id,"userId","orgId",action,"entityType","entityId",details,"createdAt")
    VALUES (gen_random_uuid()::text,actor.user_id,actor.organization_id,'REQUEST_ACCESS_UPDATED',
      'RequestAccess',p_id,jsonb_build_object('status',reviewed_status,'assignedToUserId',reviewed_assignee,
        'internalNoteChanged',p_set_note,'requestId',p_request_id),changed_at);
  END IF;

  WITH summary AS (
    SELECT count(*)::integer AS total
      FROM public."RequestAccess" r
      WHERE (p_id IS NULL OR r.id=p_id) AND (p_status IS NULL OR r.status=p_status)
  ), page AS (
    SELECT r.*,
      CASE WHEN assignee.id IS NOT NULL THEN jsonb_build_object('id',assignee.id,'name',assignee.name) END AS "assignedToUser",
      CASE WHEN reviewer.id IS NOT NULL THEN jsonb_build_object('id',reviewer.id,'name',reviewer.name) END AS "reviewedByUser"
    FROM (
      SELECT id,"referenceCode","fullName","workEmail","companyName","roleTitle",
        country,"monthlyGarmentVolume",message,"sourcePage",referrer,status,"internalNote",
        "assignedToUserId","reviewedByUserId","reviewedAt","createdAt","updatedAt",
        "adminEmailDeliveryStatus","acknowledgementEmailDeliveryStatus"
      FROM public."RequestAccess"
      WHERE (p_id IS NULL OR id=p_id) AND (p_status IS NULL OR status=p_status)
      ORDER BY "createdAt" DESC,id DESC LIMIT p_limit OFFSET p_offset
    ) r
    LEFT JOIN public."User" assignee ON assignee.id=r."assignedToUserId"
    LEFT JOIN public."User" reviewer ON reviewer.id=r."reviewedByUserId"
  )
  SELECT jsonb_build_object(
    'records',coalesce((SELECT jsonb_agg(to_jsonb(page) ORDER BY "createdAt" DESC,id DESC) FROM page),'[]'::jsonb),
    'total',summary.total
  ) INTO result FROM summary;
  IF p_id IS NOT NULL THEN RETURN result->'records'->0; END IF;
  RETURN result;
END
$fn$;

REVOKE ALL ON FUNCTION app_rls.b03_request_access_review(text,integer,integer,text,text,boolean,text,boolean,text) FROM PUBLIC;
