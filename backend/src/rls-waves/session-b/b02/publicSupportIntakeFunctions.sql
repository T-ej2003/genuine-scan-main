-- Support intake successor. The historical public verification installer retains its original source.
CREATE OR REPLACE FUNCTION app_public.submit_public_support(
  p_public_name text,p_public_email text,p_issue_type text,p_title text,p_description text,
  p_verified_code text,p_product_reference text,p_source_path text,p_page_url text,
  p_submitted_at timestamp without time zone,p_request_id text,p_idempotency_digest text
) RETURNS TABLE("accepted" boolean,"publicReference" text,"message" text,"deliveryRequired" boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
DECLARE
  existing record;
  qr_id text;
  qr_code text;
  qr_licensee_id text;
  row_id text:=gen_random_uuid()::text;
  reference text:='SUP-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,12));
BEGIN
  IF length(btrim(p_public_name)) NOT BETWEEN 2 AND 120
     OR length(btrim(p_public_email)) NOT BETWEEN 3 AND 160
     OR p_public_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
     OR p_issue_type NOT IN ('verification_result','scan_problem','product_concern','platform_access','privacy','other')
     OR length(btrim(p_title)) NOT BETWEEN 5 AND 160
     OR length(btrim(p_description)) NOT BETWEEN 10 AND 4000
     OR (p_source_path IS NOT NULL AND (left(p_source_path,1)<>'/' OR position('..' in p_source_path)>0)) THEN
    RAISE EXCEPTION 'PUBLIC_SUPPORT_INVALID' USING ERRCODE='22023';
  END IF;
  PERFORM app_public.public_verify_bind(
    'public-verification-support',p_request_id,NULL,p_verified_code,NULL,NULL,p_idempotency_digest
  );
  IF p_verified_code IS NOT NULL THEN
    SELECT q.id,q.code,q."licenseeId" INTO qr_id,qr_code,qr_licensee_id
    FROM public."QRCode" q WHERE q.code=p_verified_code;
    IF qr_id IS NULL THEN RAISE EXCEPTION 'PUBLIC_SUPPORT_TARGET_INVALID' USING ERRCODE='42501'; END IF;
    PERFORM set_config('app.public_verification_qr_id',qr_id,true);
  END IF;
  SELECT k.id,k."responsePayload" INTO existing
  FROM public."ActionIdempotencyKey" k WHERE k."keyHash"=p_idempotency_digest;
  IF existing.id IS NOT NULL THEN
    RETURN QUERY SELECT true,existing."responsePayload"->>'reference',
      'Support request received.',false;
    RETURN;
  END IF;
  PERFORM set_config('app.public_verification_target_id',row_id,true);
  INSERT INTO public."SupportIssueReport"(
    id,"reporterUserId","reporterRole","licenseeId","referenceCode","publicName","publicEmail",
    "issueType","verificationCode","productReference",priority,title,description,status,
    "internalNote","responseMessage","respondedAt","respondedByUserId","emailDeliveryStatus",
    "emailErrorCode","acknowledgementEmailDeliveryStatus","acknowledgementEmailErrorCode",
    "sourcePath","pageUrl","autoDetected","screenshotPath","screenshotMime","screenshotSize",
    diagnostics,"createdAt","updatedAt"
  ) VALUES (
    row_id,NULL,NULL,qr_licensee_id,reference,btrim(p_public_name),lower(btrim(p_public_email)),
    p_issue_type,qr_code,nullif(btrim(p_product_reference),''),
    CASE WHEN p_issue_type IN ('verification_result','product_concern') THEN 'P2' ELSE 'P3' END,
    btrim(p_title),btrim(p_description),
    'OPEN',NULL,NULL,NULL,NULL,'QUEUED',NULL,'QUEUED',NULL,nullif(btrim(p_source_path),''),
    nullif(btrim(p_page_url),''),false,NULL,NULL,NULL,
    jsonb_build_object('verifiedQrBound',qr_id IS NOT NULL,'requestId',p_request_id),
    p_submitted_at,p_submitted_at
  );
  INSERT INTO public."ActionIdempotencyKey"(
    id,"keyHash",action,scope,"requestHash","statusCode","responsePayload",
    "createdAt","completedAt","expiresAt"
  ) VALUES (
    gen_random_uuid()::text,p_idempotency_digest,'PUBLIC_SUPPORT',row_id,
    p_idempotency_digest,201,jsonb_build_object('reference',reference),
    p_submitted_at,p_submitted_at,p_submitted_at+interval '24 hours'
  );
  RETURN QUERY SELECT true,reference,'Support request received.',true;
END
$$;
