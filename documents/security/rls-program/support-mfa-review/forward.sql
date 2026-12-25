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
