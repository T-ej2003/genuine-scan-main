CREATE OR REPLACE FUNCTION app_rls.c03_assert_restricted_identity(expected_identity text)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  IF expected_identity NOT IN ('preauth','worker')
     OR session_user::text IS DISTINCT FROM (CASE expected_identity
       WHEN 'preauth' THEN '{{PREAUTH_ROLE}}'
       ELSE '{{WORKER_ROLE}}'
     END) THEN
    RAISE EXCEPTION 'C03_RESTRICTED_IDENTITY_DENIED' USING ERRCODE='42501';
  END IF;
  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_public_incident_qr(qr_proof text)
RETURNS TABLE(qr_id text, licensee_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE candidate record;
BEGIN
  IF session_user::text<>'{{PREAUTH_ROLE}}' OR current_setting('app.purpose',true)<>'public-incident-intake'
     OR qr_proof IS NULL OR length(qr_proof) NOT BETWEEN 2 AND 128 OR qr_proof<>btrim(qr_proof) THEN
    RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_DENIED' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.c03_public_operation','incident-qr-read',true);
  PERFORM set_config('app.c03_public_code',qr_proof,true);
  SELECT q.id,q."licenseeId" INTO candidate FROM public."QRCode" q WHERE q.code=qr_proof;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_NOT_FOUND' USING ERRCODE='02000'; END IF;
  PERFORM set_config('app.c03_public_licensee_id',candidate."licenseeId",true);
  RETURN QUERY
  SELECT candidate.id,candidate."licenseeId" FROM public."Licensee" l
   JOIN public."Organization" o ON o.id=l."orgId"
  WHERE l.id=candidate."licenseeId" AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive";
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_NOT_FOUND' USING ERRCODE='02000'; END IF;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_compute_incident_spam_signal(qr_proof text, contact_hashes jsonb)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE qr record; recent_count integer;
BEGIN
  IF jsonb_typeof(contact_hashes)<>'object'
     OR EXISTS (SELECT 1 FROM jsonb_object_keys(contact_hashes) k WHERE k NOT IN ('emailHash','phoneHash'))
     OR length(COALESCE(contact_hashes->>'emailHash',''))>64
     OR length(COALESCE(contact_hashes->>'phoneHash',''))>64 THEN
    RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO qr FROM app_rls.c03_public_incident_qr(qr_proof);
  PERFORM set_config('app.c03_public_operation','incident-history-read',true);
  PERFORM set_config('app.c03_public_qr_id',qr.qr_id,true);
  SELECT count(*) INTO recent_count FROM public."Incident" i
   WHERE i."qrCodeId"=qr.qr_id AND i."createdAt">transaction_timestamp()-interval '24 hours';
  RETURN recent_count>=5;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_compute_incident_severity(qr_proof text, input jsonb)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE qr record; kind text := input->>'incidentType';
BEGIN
  IF jsonb_typeof(input)<>'object' OR kind NOT IN ('COUNTERFEIT_SUSPECTED','DUPLICATE_SCAN','TAMPERED_LABEL','WRONG_PRODUCT','OTHER') THEN
    RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO qr FROM app_rls.c03_public_incident_qr(qr_proof);
  RETURN CASE kind
    WHEN 'COUNTERFEIT_SUSPECTED' THEN 'HIGH'
    WHEN 'TAMPERED_LABEL' THEN 'HIGH'
    WHEN 'DUPLICATE_SCAN' THEN 'MEDIUM'
    ELSE 'LOW'
  END;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_create_public_incident_report(
  qr_proof text, report jsonb, uploads jsonb, idempotency_key text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE qr record; prior record; incident record;
DECLARE request_hash text; response jsonb; upload jsonb; evidence_id text;
BEGIN
  IF jsonb_typeof(report)<>'object' OR jsonb_typeof(uploads)<>'array'
     OR jsonb_array_length(uploads)>8 OR length(idempotency_key) NOT BETWEEN 8 AND 200
     OR report->>'incidentType' NOT IN ('COUNTERFEIT_SUSPECTED','DUPLICATE_SCAN','TAMPERED_LABEL','WRONG_PRODUCT','OTHER')
     OR report->>'severity' NOT IN ('LOW','MEDIUM','HIGH','CRITICAL')
     OR length(COALESCE(report->>'description','')) NOT BETWEEN 5 AND 2000 THEN
    RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO qr FROM app_rls.c03_public_incident_qr(qr_proof);
  request_hash:=encode(sha256(convert_to(report::text||uploads::text,'UTF8')),'hex');
  PERFORM set_config('app.c03_public_operation','incident-create',true);
  PERFORM set_config('app.c03_public_qr_id',qr.qr_id,true);
  PERFORM set_config('app.c03_public_licensee_id',qr.licensee_id,true);
  INSERT INTO public."ActionIdempotencyKey"(id,"keyHash",action,scope,"requestHash","expiresAt")
  VALUES(gen_random_uuid()::text,encode(sha256(convert_to('public-incident|'||idempotency_key,'UTF8')),'hex'),
    'c03-public-incident',qr.licensee_id,request_hash,transaction_timestamp()+interval '24 hours')
  ON CONFLICT("keyHash") DO NOTHING;
  IF NOT FOUND THEN
    SELECT k."requestHash",k."responsePayload" INTO prior FROM public."ActionIdempotencyKey" k
     WHERE k."keyHash"=encode(sha256(convert_to('public-incident|'||idempotency_key,'UTF8')),'hex') FOR UPDATE;
    IF prior."requestHash" IS DISTINCT FROM request_hash THEN RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_REPLAY_CONFLICT' USING ERRCODE='40001'; END IF;
    IF prior."responsePayload" IS NULL THEN RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_REPLAY_IN_PROGRESS' USING ERRCODE='40001'; END IF;
    RETURN prior."responsePayload";
  END IF;
  INSERT INTO public."Incident"(
    id,"qrCodeId","qrCodeValue","licenseeId","reportedBy","customerName","customerEmail","customerPhone",
    "customerCountry","preferredContactMethod","consentToContact","incidentType",severity,description,photos,
    "purchasePlace","purchaseDate","productBatchNo","locationLat","locationLng","locationName","locationCountry",
    "locationRegion","locationCity","ipHash","userAgentHash","deviceFingerprintHash",status,priority,"slaDueAt",tags
  ) VALUES (
    gen_random_uuid()::text,qr.qr_id,qr_proof,qr.licensee_id,'CUSTOMER',
    NULLIF(report->>'customerName',''),NULLIF(report->>'customerEmail',''),NULLIF(report->>'customerPhone',''),
    NULLIF(report->>'customerCountry',''),COALESCE(NULLIF(report->>'preferredContactMethod',''),'NONE')::public."IncidentContactMethod",
    COALESCE((report->>'consentToContact')::boolean,false),(report->>'incidentType')::public."IncidentType",
    (report->>'severity')::public."IncidentSeverity",report->>'description',
    ARRAY(SELECT jsonb_array_elements_text(COALESCE(report->'photos','[]'::jsonb))),
    NULLIF(report->>'purchasePlace',''),NULLIF(report->>'purchaseDate','')::timestamptz,NULLIF(report->>'productBatchNo',''),
    NULLIF(report->>'locationLat','')::double precision,NULLIF(report->>'locationLng','')::double precision,
    NULLIF(report->>'locationName',''),NULLIF(report->>'locationCountry',''),NULLIF(report->>'locationRegion',''),
    NULLIF(report->>'locationCity',''),NULLIF(report->>'ipHash',''),NULLIF(report->>'userAgentHash',''),
    NULLIF(report->>'deviceFingerprintHash',''),'NEW','P3',
    transaction_timestamp()+CASE report->>'severity' WHEN 'CRITICAL' THEN interval '4 hours' WHEN 'HIGH' THEN interval '24 hours' WHEN 'MEDIUM' THEN interval '72 hours' ELSE interval '168 hours' END,
    ARRAY(SELECT jsonb_array_elements_text(COALESCE(report->'tags','[]'::jsonb)))
  ) RETURNING id,status,severity,"createdAt","qrCodeValue" INTO incident;
  PERFORM set_config('app.c03_public_incident_id',incident.id,true);
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","eventType","eventPayload")
  VALUES(gen_random_uuid()::text,incident.id,'CUSTOMER','CREATED',jsonb_build_object('source','public_report'));
  FOR upload IN SELECT * FROM jsonb_array_elements(uploads) LOOP
    IF length(COALESCE(upload->>'fileUrl',''))>1000 OR length(COALESCE(upload->>'storageKey',''))>1000
       OR length(COALESCE(upload->>'fileType',''))>160 THEN RAISE EXCEPTION 'C03_PUBLIC_INCIDENT_INVALID' USING ERRCODE='22023'; END IF;
    evidence_id:=gen_random_uuid()::text;
    INSERT INTO public."IncidentEvidence"(id,"incidentId","fileUrl","storageKey","fileType","uploadedBy")
    VALUES(evidence_id,incident.id,NULLIF(upload->>'fileUrl',''),NULLIF(upload->>'storageKey',''),NULLIF(upload->>'fileType',''),'CUSTOMER');
  END LOOP;
  response:=jsonb_build_object('id',incident.id,'status',incident.status,'severity',incident.severity,
    'createdAt',incident."createdAt",'qrCodeValue',incident."qrCodeValue");
  UPDATE public."ActionIdempotencyKey" SET "statusCode"=201,"responsePayload"=response,"completedAt"=transaction_timestamp()
   WHERE action='c03-public-incident' AND scope=qr.licensee_id AND "requestHash"=request_hash AND "responsePayload" IS NULL;
  RETURN response;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_require_incident_actor(p_incident_id text, p_purpose text, p_assurance text DEFAULT 'password-verified')
RETURNS TABLE(user_id text, licensee_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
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
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_get_incident_detail(incident_id text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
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
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_list_incidents(filters jsonb, row_limit integer, row_offset integer)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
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
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_sync_ir_incident_workflow(incident_id text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

CREATE OR REPLACE FUNCTION app_rls.c03_create_ir_incident(p_input jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.c03_sync_ir_incident_workflow(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_create_ir_incident(jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.c03_patch_incident(incident_id text, patch jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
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
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_record_incident_event(incident_id text, event_type text, event_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE actor record; created record; purpose text:=current_setting('app.purpose',true);
BEGIN
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,purpose,
    CASE WHEN purpose IN ('incident-note-add','incident-update','incident-pdf-export') THEN 'mfa-verified' ELSE 'password-verified' END);
  IF event_type NOT IN ('CREATED','NOTE_ADDED','STATUS_CHANGED','ASSIGNED','UPDATED_FIELDS','EXPORTED','EMAIL_SENT') OR octet_length(COALESCE(event_payload,'{}'::jsonb)::text)>16384 THEN
    RAISE EXCEPTION 'C03_INCIDENT_EVENT_INVALID' USING ERRCODE='22023';
  END IF;
  INSERT INTO public."IncidentEvent"(id,"incidentId","actorType","actorUserId","eventType","eventPayload")
  VALUES(gen_random_uuid()::text,incident_id,'ADMIN',actor.user_id,event_type::public."IncidentEventType",event_payload)
  RETURNING id,"incidentId","actorType","actorUserId","eventType","eventPayload","createdAt" INTO created;
  RETURN to_jsonb(created);
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_add_incident_evidence(incident_id text, evidence jsonb, idempotency_key text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE actor record; created record; key_hash text;
BEGIN
  IF jsonb_typeof(evidence)<>'object' OR length(idempotency_key) NOT BETWEEN 8 AND 200
     OR length(COALESCE(evidence->>'fileUrl',''))>1000 OR length(COALESCE(evidence->>'storageKey',''))>1000
     OR length(COALESCE(evidence->>'fileType',''))>160 THEN
    RAISE EXCEPTION 'C03_INCIDENT_EVIDENCE_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,'incident-evidence-add','mfa-verified');
  key_hash:=encode(sha256(convert_to('incident-evidence|'||incident_id||'|'||idempotency_key,'UTF8')),'hex');
  INSERT INTO public."ActionIdempotencyKey"(id,"keyHash",action,scope,"requestHash","expiresAt")
  VALUES(gen_random_uuid()::text,key_hash,'c03-incident-evidence',incident_id,
    encode(sha256(convert_to(evidence::text,'UTF8')),'hex'),transaction_timestamp()+interval '24 hours')
  ON CONFLICT("keyHash") DO NOTHING;
  IF NOT FOUND THEN
    RETURN (SELECT "responsePayload" FROM public."ActionIdempotencyKey" WHERE "keyHash"=key_hash AND "responsePayload" IS NOT NULL);
  END IF;
  INSERT INTO public."IncidentEvidence"(id,"incidentId","fileUrl","storageKey","fileType","uploadedByUserId","uploadedBy")
  VALUES(gen_random_uuid()::text,incident_id,NULLIF(evidence->>'fileUrl',''),NULLIF(evidence->>'storageKey',''),
    NULLIF(evidence->>'fileType',''),actor.user_id,'ADMIN')
  RETURNING id,"incidentId","fileUrl","storageKey","fileType","uploadedByUserId","uploadedBy","createdAt"
  INTO created;
  UPDATE public."ActionIdempotencyKey" SET "statusCode"=201,"responsePayload"=jsonb_build_object('evidence',to_jsonb(created)),
    "completedAt"=transaction_timestamp() WHERE "keyHash"=key_hash;
  RETURN jsonb_build_object('evidence',to_jsonb(created),'tamperChecks',NULL);
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_build_incident_evidence_audit_snapshot(incident_id text)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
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
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_list_ir_alerts(
  p_incident_authorization_id text, p_incident_id text, p_licensee_id text, p_filters jsonb, p_row_limit integer, p_row_offset integer
)
RETURNS TABLE(id text,licensee_id text,alert_type text,severity text,message text,score integer,policy_rule_id text,
  incident_id text,batch_id text,qr_code_id text,manufacturer_id text,acknowledged_at timestamptz,created_at timestamptz,total_count bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE actor record;
BEGIN
  IF p_incident_authorization_id !~* '^[0-9a-f-]{36}$' OR jsonb_typeof(p_filters)<>'object'
     OR p_row_limit NOT BETWEEN 1 AND 100 OR p_row_offset NOT BETWEEN 0 AND 20000 THEN
    RAISE EXCEPTION 'C03_IR_ALERT_INVALID' USING ERRCODE='22023';
  END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(p_incident_id,'incident-response-alert-triage','step-up-verified');
  IF actor.licensee_id<>p_licensee_id THEN RAISE EXCEPTION 'C03_IR_ALERT_DENIED' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT a.id,a."licenseeId",a."alertType"::text,a.severity::text,a.message,a.score,a."policyRuleId",
    a."incidentId",a."batchId",a."qrCodeId",a."manufacturerId",a."acknowledgedAt",a."createdAt",count(*) OVER()
    FROM public."PolicyAlert" a WHERE a."licenseeId"=actor.licensee_id AND a."incidentId"=p_incident_id
      AND (NOT p_filters?'alertType' OR a."alertType"::text=p_filters->>'alertType')
      AND (NOT p_filters?'severity' OR a.severity::text=p_filters->>'severity')
      AND (NOT p_filters?'acknowledged' OR (a."acknowledgedAt" IS NOT NULL)=(p_filters->>'acknowledged')::boolean)
      AND (NOT p_filters?'policyRuleId' OR a."policyRuleId"=p_filters->>'policyRuleId')
      AND (NOT p_filters?'qrCodeId' OR a."qrCodeId"=p_filters->>'qrCodeId')
      AND (NOT p_filters?'batchId' OR a."batchId"=p_filters->>'batchId')
      AND (NOT p_filters?'manufacturerId' OR a."manufacturerId"=p_filters->>'manufacturerId')
    ORDER BY a."createdAt" DESC,a.id DESC LIMIT p_row_limit OFFSET p_row_offset;
END;
$$;

CREATE OR REPLACE FUNCTION app_rls.c03_link_ir_alert_incident(
  incident_authorization_id text, alert_id text, incident_id text, reason text, idempotency_key text
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE actor record; alert record; key_hash text;
BEGIN
  IF incident_authorization_id !~* '^[0-9a-f-]{36}$' OR length(reason) NOT BETWEEN 3 AND 600
     OR length(idempotency_key) NOT BETWEEN 8 AND 200 THEN RAISE EXCEPTION 'C03_IR_ALERT_INVALID' USING ERRCODE='22023'; END IF;
  SELECT * INTO actor FROM app_rls.c03_require_incident_actor(incident_id,'alert-escalation','step-up-verified');
  key_hash:=encode(sha256(convert_to('alert-link|'||alert_id||'|'||idempotency_key,'UTF8')),'hex');
  INSERT INTO public."ActionIdempotencyKey"(id,"keyHash",action,scope,"requestHash","expiresAt")
  VALUES(gen_random_uuid()::text,key_hash,'c03-alert-link',actor.licensee_id,
    encode(sha256(convert_to(incident_id||'|'||reason,'UTF8')),'hex'),transaction_timestamp()+interval '24 hours')
  ON CONFLICT("keyHash") DO NOTHING;
  IF NOT FOUND THEN RETURN (SELECT "responsePayload" FROM public."ActionIdempotencyKey" WHERE "keyHash"=key_hash); END IF;
  UPDATE public."PolicyAlert" SET "incidentId"=incident_id WHERE id=alert_id AND "licenseeId"=actor.licensee_id
   RETURNING id,"licenseeId","alertType",severity,message,score,"policyRuleId","incidentId",
     "batchId","qrCodeId","manufacturerId","acknowledgedAt","acknowledgedByUserId",details,"createdAt"
   INTO alert;
  IF NOT FOUND THEN RAISE EXCEPTION 'C03_IR_ALERT_DENIED' USING ERRCODE='42501'; END IF;
  UPDATE public."ActionIdempotencyKey" SET "statusCode"=200,"responsePayload"=to_jsonb(alert),"completedAt"=transaction_timestamp()
   WHERE "keyHash"=key_hash;
  RETURN to_jsonb(alert);
END;
$$;

REVOKE ALL ON FUNCTION app_rls.c03_assert_restricted_identity(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_public_incident_qr(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_compute_incident_spam_signal(text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_compute_incident_severity(text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_create_public_incident_report(text,jsonb,jsonb,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_require_incident_actor(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_get_incident_detail(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_list_incidents(jsonb,integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_patch_incident(text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_record_incident_event(text,text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_add_incident_evidence(text,jsonb,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_build_incident_evidence_audit_snapshot(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_list_ir_alerts(text,text,text,jsonb,integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_rls.c03_link_ir_alert_incident(text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.c03_review_ir_customer_trust(
  p_incident_id text,p_credential_id text,p_state text,p_note text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.c03_review_ir_customer_trust(text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.c03_apply_ir_incident_action(p_incident_id text,p_input jsonb)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.c03_apply_ir_incident_action(text,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION app_rls.c03_plan_ir_auto_containment(
  p_incident_id text,p_hours integer,p_batch_threshold integer,p_org_threshold integer,p_allow_org boolean
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
$fn$;

REVOKE ALL ON FUNCTION app_rls.c03_plan_ir_auto_containment(text,integer,integer,integer,boolean) FROM PUBLIC;
