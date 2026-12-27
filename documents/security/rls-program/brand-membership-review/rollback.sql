CREATE OR REPLACE FUNCTION app_rls.operational_manufacturer_memberships()
RETURNS TABLE ("licenseeId" text, "orgId" text, "isPrimary" boolean, "updatedAt" timestamp without time zone)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,app_rls ROWS 100 AS $fn$
BEGIN
  RETURN QUERY
  SELECT ml."licenseeId",l."orgId",ml."isPrimary",ml."updatedAt"
  FROM public."ManufacturerLicenseeLink" ml
  JOIN public."Licensee" l ON l."id"=ml."licenseeId"
  JOIN public."Organization" o ON o."id"=l."orgId"
  WHERE ml."manufacturerId"=app_rls.current_user_id()
    AND l."isActive"=TRUE AND l."suspendedAt" IS NULL AND o."isActive"=TRUE;
END
$fn$;
