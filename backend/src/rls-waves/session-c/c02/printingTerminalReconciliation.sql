CREATE OR REPLACE FUNCTION app_rls.printing_prior_job_recovery_required(p_printer_id text, p_excluded_job_id text, p_execution_state jsonb)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $function$
  SELECT EXISTS (SELECT 1 FROM public."PrintJob" prior_job
    WHERE prior_job."printerId"=p_printer_id AND prior_job.id IS DISTINCT FROM p_excluded_job_id
      AND prior_job.status IN ('PAUSED','STOPPED') AND prior_job."pipelineState"='NEEDS_OPERATOR_ACTION'
      AND NOT (prior_job.status='STOPPED' AND EXISTS (
        SELECT 1 FROM public."PrintAuditEvent" e JOIN public."Printer" p ON p.id=p_printer_id
        WHERE e."printJobId"=prior_job.id AND e."batchId"=prior_job."batchId"
          AND e."eventType"='PRINT_TERMINAL_RECONCILED' AND e.metadata->>'printerId'=p.id
          AND e.metadata->>'registrationId'=p."printerRegistrationId"))
      AND NOT coalesce((prior_job.status='STOPPED' AND p_execution_state->>'coverageVersion'='1'
        AND p_execution_state->>'activatedAt' IS NOT NULL AND coalesce((p_execution_state->'clearedJobs') ? prior_job.id,false)),false));
$function$;
