-- Execute in a single governed transaction. Mirror the existing B01 owner transition.
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
DO $$ BEGIN
  IF has_schema_privilege('mscqr_prd_rls_phase2_auth_owner','app_rls','CREATE') THEN
    RAISE EXCEPTION 'Unexpected auth owner schema privilege';
  END IF;
END $$;
GRANT CREATE ON SCHEMA "app_rls" TO "mscqr_prd_rls_phase2_auth_owner";
SET LOCAL ROLE "mscqr_prd_rls_phase2_auth_owner";
CREATE OR REPLACE FUNCTION app_rls.require_recent_sensitive_session(
  p_session_id text,p_checked_at timestamp without time zone,
  p_max_password_age_minutes integer,p_max_mfa_age_minutes integer
) RETURNS TABLE("authorized" boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $fn$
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
  SELECT rt."authenticatedAt",rt."mfaVerifiedAt",rt."sessionCapabilityAssurance" INTO session_row
    FROM public."RefreshToken" rt
   WHERE rt.id=p_session_id AND rt."userId"=actor."userId"
     AND rt."revokedAt" IS NULL AND rt."expiresAt">p_checked_at;
  -- Only the self-profile boundary can use password freshness in place of
  -- the historical Licensee MFA predicate. Never use a caller-supplied role.
  IF current_setting('app.purpose',true) = 'account-profile-update' THEN
    RETURN QUERY SELECT coalesce(FOUND
      AND session_row."authenticatedAt" BETWEEN p_checked_at-(p_max_password_age_minutes*interval '1 minute') AND p_checked_at
      AND CASE
        WHEN actor.role IN ('LICENSEE_ADMIN','MANUFACTURER','MANUFACTURER_ADMIN','MANUFACTURER_USER')
          THEN actor."authAssurance"='password-verified' AND session_row."sessionCapabilityAssurance"='PASSWORD'
        WHEN actor.role IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN')
          THEN actor."authAssurance"='mfa-verified'
            AND session_row."mfaVerifiedAt" BETWEEN p_checked_at-(p_max_mfa_age_minutes*interval '1 minute') AND p_checked_at
        ELSE false
      END, false);
    RETURN;
  END IF;
  RETURN QUERY SELECT FOUND
    AND session_row."authenticatedAt">=p_checked_at-(p_max_password_age_minutes*interval '1 minute')
    AND (
      actor.role NOT IN ('SUPER_ADMIN','PLATFORM_SUPER_ADMIN','LICENSEE_ADMIN')
      OR session_row."mfaVerifiedAt">=p_checked_at-(p_max_mfa_age_minutes*interval '1 minute')
    );
END
$fn$;
SET LOCAL ROLE "mscqr_prd_rls_phase2_owner";
REVOKE CREATE ON SCHEMA "app_rls" FROM "mscqr_prd_rls_phase2_auth_owner";
RESET ROLE;
