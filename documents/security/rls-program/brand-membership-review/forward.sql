CREATE OR REPLACE FUNCTION app_rls.operational_manufacturer_memberships()
RETURNS TABLE ("licenseeId" text, "orgId" text, "isPrimary" boolean, "updatedAt" timestamp without time zone)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls ROWS 100 AS $fn$
DECLARE prior_loading text := current_setting('app.operational_scope_loading',true);
BEGIN
  -- Check home and selected memberships together, then restore the selector
  -- before returning to the caller. Only the bound actor's live links qualify.
  PERFORM set_config('app.operational_scope_loading','1',true);
  RETURN QUERY
  SELECT ml."licenseeId",l."orgId",ml."isPrimary",ml."updatedAt"
  FROM public."ManufacturerLicenseeLink" ml
  JOIN public."Licensee" l ON l."id"=ml."licenseeId"
  JOIN public."Organization" o ON o."id"=l."orgId"
  WHERE ml."manufacturerId"=app_rls.current_user_id()
    AND ml."manufacturerId"=app_rls.current_manufacturer_id()
    AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
  PERFORM set_config('app.operational_scope_loading',coalesce(prior_loading,''),true);
END
$fn$;
