CREATE OR REPLACE FUNCTION app_rls.printing_worker_reconcile(
  p_operation text,p_request_id text,p_limit integer
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE affected integer:=0; now_at timestamp without time zone:=transaction_timestamp();
  job_row record; session_row record; item_row record; job_expired boolean; job_uncertain boolean;
BEGIN
  IF (session_user<>'mscqr_prd_rls_phase2_worker' OR p_operation NOT IN ('EXPIRE_CONFIRMATIONS','RECONCILE_BATCHES','RECOVER_UNSUBMITTED')
     OR p_request_id !~* '^[0-9a-f-]{36}$' OR p_limit NOT BETWEEN 1 AND 1000) IS NOT FALSE THEN RAISE EXCEPTION 'PRINTING_WORKER_DENIED' USING ERRCODE='42501'; END IF;
  PERFORM set_config('app.printing_operation','printing-worker-'||lower(p_operation),true),
          set_config('app.printing_request_id',p_request_id,true);
  IF p_operation='RECOVER_UNSUBMITTED' THEN
    FOR job_row IN SELECT DISTINCT j.id,j."printerId" FROM public."PrintJob" j
      JOIN public."PrintSession" ps ON ps."printJobId"=j.id
      JOIN public."PrintItem" pi ON pi."printSessionId"=ps.id
      WHERE j."printMode"='LOCAL_AGENT' AND j.status IN ('PENDING','SENT')
        AND pi.state='ISSUED' AND pi."dispatchedAt" IS NULL AND pi."agentAckedAt" IS NULL
        AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
        AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at
      ORDER BY j.id LIMIT p_limit
    LOOP
      IF job_row."printerId" IS NOT NULL AND NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||job_row."printerId",0))
      THEN CONTINUE; END IF;
      PERFORM set_config('app.printing_job_id',job_row.id,true);
      PERFORM 1 FROM public."PrintJob" j WHERE j.id=job_row.id AND j.status IN ('PENDING','SENT') FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN CONTINUE; END IF;
      FOR item_row IN SELECT pi.id,pi."qrCodeId",pi."dispatchMetadata",pi."printSessionId" FROM public."PrintItem" pi
        JOIN public."PrintSession" ps ON ps.id=pi."printSessionId"
        WHERE ps."printJobId"=job_row.id AND pi.state='ISSUED' AND pi."dispatchedAt" IS NULL
          AND pi."agentAckedAt" IS NULL AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
          AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at
        ORDER BY pi.id FOR UPDATE OF pi SKIP LOCKED LIMIT (p_limit-affected)
      LOOP
        PERFORM set_config('app.printing_item_id',item_row.id,true);
        UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
          "dispatchMetadata"=jsonb_build_object('lastUnsubmittedAttemptId',item_row."dispatchMetadata"->>'attemptId',
            'journalState','UNKNOWN','recoveredAt',now_at),"updatedAt"=now_at WHERE id=item_row.id;
        INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState",details,"actorUserId","createdAt")
        VALUES(gen_random_uuid()::text,item_row.id,'RESUMED','ISSUED','RESERVED',
          jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId','reason','no_backend_dispatch_intent'),
          (SELECT j."manufacturerId" FROM public."PrintJob" j WHERE j.id=job_row.id),now_at);
        INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
        SELECT gen_random_uuid()::text,j."batchId",j.id,item_row."qrCodeId",'WORKER_RECOVER_UNSUBMITTED',
          j."manufacturerId",jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at
        FROM public."PrintJob" j WHERE j.id=job_row.id;
        affected:=affected+1;
      END LOOP;
      EXIT WHEN affected>=p_limit;
    END LOOP;
  ELSIF p_operation='EXPIRE_CONFIRMATIONS' THEN
    -- Keep the acknowledged item confirmable; timeout alone cannot prove physical failure.
    FOR job_row IN SELECT j.id,j."printerId",j."batchId",j."manufacturerId" FROM public."PrintJob" j
      WHERE j.status IN ('PENDING','SENT','PAUSED') AND EXISTS (
        SELECT 1 FROM public."PrintSession" ps JOIN public."PrintItem" pi ON pi."printSessionId"=ps.id
        WHERE ps."printJobId"=j.id AND (
          (pi.state='AGENT_ACKED' AND (pi."confirmationDeadlineAt"<now_at OR
            (pi."confirmationDeadlineAt" IS NULL AND pi."agentAckedAt"<now_at-interval '10 minutes')))
          OR (pi.state='ISSUED' AND pi."dispatchedAt" IS NOT NULL AND pi."agentAckedAt" IS NULL
            AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
            AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at))
          AND pi."pipelineState"<>'NEEDS_OPERATOR_ACTION'
      ) ORDER BY j.id LIMIT p_limit
    LOOP
      IF job_row."printerId" IS NOT NULL AND NOT pg_try_advisory_xact_lock(hashtextextended('printing_printer_'||job_row."printerId",0))
      THEN CONTINUE; END IF;
      PERFORM 1 FROM public."PrintJob" j WHERE j.id=job_row.id AND j."printerId" IS NOT DISTINCT FROM job_row."printerId"
        AND j.status IN ('PENDING','SENT','PAUSED') FOR UPDATE SKIP LOCKED;
      IF NOT FOUND THEN CONTINUE; END IF;
      PERFORM set_config('app.printing_job_id',job_row.id,true);
      SELECT ps.id INTO STRICT session_row FROM public."PrintSession" ps
        WHERE ps."printJobId"=job_row.id FOR UPDATE;
      job_expired:=false;
      job_uncertain:=false;
      FOR item_row IN SELECT pi.id,pi.state,pi."qrCodeId",pi."dispatchMetadata" FROM public."PrintItem" pi
        WHERE pi."printSessionId"=session_row.id AND (
          (pi.state='AGENT_ACKED' AND (pi."confirmationDeadlineAt"<now_at OR
            (pi."confirmationDeadlineAt" IS NULL AND pi."agentAckedAt"<now_at-interval '10 minutes')))
          OR (pi.state='ISSUED' AND pi."dispatchedAt" IS NOT NULL AND pi."agentAckedAt" IS NULL
            AND pi."dispatchMetadata"->>'dispatchEvidenceVersion'='1'
            AND (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp<now_at))
          AND pi."pipelineState"<>'NEEDS_OPERATOR_ACTION'
        ORDER BY coalesce(pi."confirmationDeadlineAt",pi."agentAckedAt"+interval '10 minutes',
          (pi."dispatchMetadata"->>'claimExpiresAt')::timestamp),pi.id
        FOR UPDATE SKIP LOCKED LIMIT (p_limit-affected)
      LOOP
        UPDATE public."PrintItem" SET "pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=CASE WHEN item_row.state='ISSUED' THEN 'physical_outcome_unconfirmed'
            ELSE 'confirmation_deadline_expired' END,"updatedAt"=now_at
          WHERE id=item_row.id;
        IF item_row.state='ISSUED' THEN
          job_uncertain:=true;
          INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
          VALUES(gen_random_uuid()::text,job_row."batchId",job_row.id,item_row."qrCodeId",
            'WORKER_DISPATCH_OUTCOME_UNCERTAIN',job_row."manufacturerId",
            jsonb_build_object('attemptId',item_row."dispatchMetadata"->>'attemptId'),now_at);
        END IF;
        affected:=affected+1;
        job_expired:=true;
      END LOOP;
      IF job_expired THEN
        UPDATE public."PrintSession" SET status='PAUSED',"failedReason"=coalesce("failedReason",
            CASE WHEN job_uncertain THEN 'physical_outcome_unconfirmed' ELSE 'confirmation_deadline_expired' END),
          "updatedAt"=now_at WHERE id=session_row.id;
        UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='NEEDS_OPERATOR_ACTION',
          "failureReason"=coalesce("failureReason",
            CASE WHEN job_uncertain THEN 'physical_outcome_unconfirmed' ELSE 'confirmation_deadline_expired' END),
          "updatedAt"=now_at WHERE id=job_row.id;
      END IF;
      EXIT WHEN affected>=p_limit;
    END LOOP;
  ELSE
    WITH target AS (
      SELECT b.id FROM public."Batch" b
       WHERE b."lifecycleState" IN ('CODES_GENERATED','PRINT_ACKNOWLEDGED','PRINT_CONFIRMED')
       ORDER BY b."updatedAt",b.id FOR UPDATE SKIP LOCKED LIMIT p_limit
    ), state AS (
      SELECT t.id,
        bool_or(j.status='CONFIRMED') AS confirmed_job,
        bool_or(j.status IN ('PENDING','SENT','PAUSED')) AS active_job
      FROM target t LEFT JOIN public."PrintJob" j ON j."batchId"=t.id GROUP BY t.id
    )
    UPDATE public."Batch" b SET "lifecycleState"=CASE
      WHEN s.confirmed_job THEN 'PRINT_CONFIRMED'::public."BatchLifecycleState"
      WHEN s.active_job THEN 'PRINT_ACKNOWLEDGED'::public."BatchLifecycleState"
      ELSE b."lifecycleState" END,"updatedAt"=now_at
      FROM state s WHERE b.id=s.id AND b."lifecycleState" IS DISTINCT FROM CASE
      WHEN s.confirmed_job THEN 'PRINT_CONFIRMED'::public."BatchLifecycleState"
      WHEN s.active_job THEN 'PRINT_ACKNOWLEDGED'::public."BatchLifecycleState"
      ELSE b."lifecycleState" END;
    GET DIAGNOSTICS affected=ROW_COUNT;
  END IF;
  RETURN affected;
END
$fn$;

CREATE OR REPLACE FUNCTION app_rls.b03_claim_support_response_emails(
  p_attempted_at timestamp without time zone,p_batch_size integer
) RETURNS TABLE(id text,"organizationId" text,"licenseeId" text,"reporterUserId" text,title text,body text,data jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
DECLARE stale record;
DECLARE candidate record;
DECLARE current_report record;
BEGIN
  IF (session_user<>'mscqr_prd_rls_phase2_worker'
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
  IF (session_user<>'mscqr_prd_rls_phase2_worker'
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
