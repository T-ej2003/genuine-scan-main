import {createHash} from "node:crypto";
import assert from "node:assert/strict";

// Bootstrap only disposable data. Every operation runs as the application session user.
export function verifySupportTickets(execute, retired = false) {
  const id = "b0000000-0000-4000-a000-000000000001";
  const ticket = "b0000000-0000-4000-a000-000000000002";
  const now = "clock_timestamp()::timestamp";
  const cap = "T".repeat(43);
  const digest = createHash("sha256").update(cap).digest("hex");
  for (const [role, freshness, assurance, allow, invalid] of [
    ["SUPER_ADMIN", "now()", "ADMIN_MFA", true],
    ["PLATFORM_SUPER_ADMIN", "now()", "ADMIN_MFA", true],
    ["SUPER_ADMIN", "NULL", "ADMIN_MFA", false],
    ["SUPER_ADMIN", "now()-interval '31 minutes'", "ADMIN_MFA", false],
    ["SUPER_ADMIN", "now()", "PASSWORD", false],
    ...["missing", "revoked", "expired", "false"].map(reason => ["SUPER_ADMIN", "now()", "ADMIN_MFA", false, reason]),
    ...["ORG_ADMIN", "LICENSEE_ADMIN", "MANUFACTURER", "MANUFACTURER_ADMIN", "MANUFACTURER_USER"]
      .map(role => [role, "now()", "ADMIN_MFA", false]),
  ]) {
    const setup = `BEGIN;
      INSERT INTO public."User"(id,email,name,role,status,"isActive","updatedAt")
        VALUES ('${id}','tickets@example.invalid','Tickets','${role}','ACTIVE',true,now());
      INSERT INTO public."RefreshToken"(id,"userId","tokenHash","expiresAt","sessionCapabilityHash",
        "sessionCapabilityHashVersion","sessionCapabilityAssurance","sessionCapabilityExpiresAt","mfaVerifiedAt")
        VALUES (gen_random_uuid()::text,'${id}','${digest}',now()+interval '1 day','${digest}','sha256-v1','${assurance}',now()+interval '1 hour',${freshness});
      INSERT INTO public."Incident"(id,"qrCodeValue","incidentType",description,photos,tags,"updatedAt")
        VALUES ('${ticket}','fixture','DUPLICATE_SCAN','Support','{}','{}',now());
      INSERT INTO public."SupportTicket"(id,"incidentId","referenceCode",subject,"updatedAt")
        VALUES ('${ticket}','${ticket}','TICKET-PROBE','Support',now());
      ${invalid === "revoked" ? 'UPDATE public."RefreshToken" SET "sessionCapabilityRevokedAt"=now()' :
        invalid === "expired" ? 'UPDATE public."RefreshToken" SET "sessionCapabilityExpiresAt"=now()' :
        invalid === "false" ? 'UPDATE public."RefreshToken" SET "sessionCapabilityAssurance"=$$false$$' : "SELECT 1"};
      SET LOCAL SESSION AUTHORIZATION mscqr_prd_rls_phase2_app;`;
    for (const [purpose, call, expected] of [
      ["read", "list_support_tickets('__platform_all__',NULL,NULL,NULL,20,0,'probe')->'tickets'->0->>'id'", ticket],
      ["read", `get_support_ticket('${ticket}','probe')->>'id'`, ticket],
      ["update", `update_support_ticket('${ticket}','IN_PROGRESS',NULL,false,${now},'probe')->>'status'`, "IN_PROGRESS"],
      ["message", `add_support_ticket_message('${ticket}','response',true,${now},'probe')->>'ticketId'`, ticket],
    ]) {
      const run = () => execute(setup + `
        SELECT count(*) FROM app_auth.require_authenticated_session('${invalid === "missing" ? "" : cap}','support-ticket-${purpose}','probe');
        SELECT app_rls.b03_${call}; ROLLBACK;`);
      if (allow) assert.equal(run(), expected, role + " " + purpose);
      else if (invalid || (retired && ["MANUFACTURER", "MANUFACTURER_USER"].includes(role))) assert.throws(run, /AUTH_SESSION_CAPABILITY_DENIED/);
      else assert.throws(run, /B03_(?:SUPPORT_TICKET|AUTHENTICATED_BOUNDARY)_DENIED/);
    }
  }
}
