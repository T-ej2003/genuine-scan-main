import fs from "node:fs";
import path from "node:path";

export const addPrintingLegacyClearance = (centreSql, root) => {
  const start = centreSql.indexOf("CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(");
  const end = centreSql.indexOf("\n$function$;", start);
  if (start < 0 || end < 0) throw new Error("Missing PR909 connector event definition");
  const block = fs.readFileSync(path.join(root, "backend/src/rls-waves/session-c/c02/printingLegacyClearanceBlock.sql"), "utf8")
    .replaceAll("WIRE_SHA_BEGIN", "encode(sha256(convert_to(regexp_replace((")
    .replaceAll("WIRE_SHA_END", () => ")::text,$wire$(\"([^\"\\\\]|\\\\.)*\")|[[:space:]]+$wire$, '\\1','g'),'UTF8')),'hex')");
  let event = centreSql.slice(start, end);
  const replace = (from, to) => {
    if (!event.includes(from)) throw new Error("PR909 connector event anchor changed: " + from);
    event = event.replace(from, () => to);
  };
  replace("  release_replay boolean;", "  release_replay boolean;\n  legacy_scope jsonb; legacy_attempts jsonb; legacy_obligations jsonb; legacy_obligation_sha text;\n  legacy_challenge jsonb; legacy_release jsonb; legacy_now timestamp; bounded_recovery boolean;");
  replace("'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')\n     OR", "'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT',\n      'LEGACY_CAPABILITY','LEGACY_PREPARE','LEGACY_OPERATOR_ACK','LEGACY_CHALLENGE','LEGACY_CONTEXT','LEGACY_COMMIT','LEGACY_ACTIVATE')\n     OR");
  replace("CASE WHEN p_operation LIKE 'QUIESCENCE_%'", "CASE WHEN left(p_operation,7)='LEGACY_' OR p_operation LIKE 'QUIESCENCE_%'");
  replace("'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN\n  INSERT", "'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') AND left(p_operation,7)<>'LEGACY_' THEN\n  INSERT");
  replace("'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT')\n  THEN", "'QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') OR left(p_operation,7)='LEGACY_'\n  THEN");
  replace("OR p_operation LIKE 'QUIESCENCE_%' THEN\n    PERFORM app_rls.printing_maintenance_gate", "OR p_operation LIKE 'QUIESCENCE_%' OR left(p_operation,7)='LEGACY_' THEN\n    PERFORM app_rls.printing_maintenance_gate");
  replace("IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') THEN", "IF p_operation IN ('CLAIM','INTENT','QUIESCENCE_DISCOVER','QUIESCENCE_CHALLENGE','QUIESCENCE_CONTEXT','QUIESCENCE_COMMIT') OR left(p_operation,7)='LEGACY_' THEN");
  replace("  IF p_operation LIKE 'QUIESCENCE_%' THEN\n    IF execution_state", block + "\n  IF p_operation LIKE 'QUIESCENCE_%' THEN\n    IF execution_state");
  replace("    IF p_operation='INTENT' THEN\n      IF item_row.", `    IF p_operation='INTENT' THEN
      IF execution_state ? 'legacyProfileHash' THEN
        -- Signed HTTP intent is bound to the immutable session on the issued item.
        PERFORM set_config('app.printing_agent_session_id',coalesce(item_row."dispatchMetadata"->>'sessionId',''),true);
        IF execution_state->>'state' IS DISTINCT FROM 'RELEASED'
           OR execution_state->>'legacyActivatedSession' IS DISTINCT FROM item_row."dispatchMetadata"->>'sessionId'
           OR NOT EXISTS (SELECT 1 FROM public."PrinterAgentSession" s
                WHERE s.id=execution_state->>'legacyActivatedSession' AND s."registrationId"=p_registration_id
                  AND s."connectionState"='CONNECTED' AND s."revokedAt" IS NULL
                  AND s."expiresAt">clock_timestamp() AND s."lastSignedHeartbeatAt">clock_timestamp()-interval '35 seconds'
                  AND s."selectedPrinterId" IN (printer_row.id,printer_row."nativePrinterId")
                  AND s.metadata->>'printerId'=printer_row.id)
        THEN RAISE EXCEPTION 'PHYSICAL_OUTCOME_UNCONFIRMED'; END IF;
      END IF;
      IF item_row.`);
  const projection = centreSql.slice(end).replace(
    "AND (sc.value->'clearedJobs') ? j.id THEN 'VERIFIED'",
    "AND (sc.value->'clearedJobs') ? j.id THEN CASE WHEN (sc.value->'boundedRecoveredJobs') ? j.id THEN 'BOUNDED_ACTIVATED' ELSE 'VERIFIED' END"
  ).replace(
    "WHEN sc.value->>'jobId'=j.id THEN 'VERIFICATION_PENDING' END",
    "WHEN sc.value->>'jobId'=j.id AND sc.value->>'state'='LEGACY_RELEASED' THEN 'ACTIVATION_PENDING'\n" +
      "            WHEN sc.value->>'jobId'=j.id THEN 'VERIFICATION_PENDING' END");
  return centreSql.slice(0, start) + event + projection;
};

export const addPrintingLegacyDiagnosticFence = (sql) => {
  const anchor = "      OR p_connector->>'executionGeneration' IS DISTINCT FROM execution_state->>'generation')";
  if (!sql.includes(anchor)) throw new Error("Diagnostic execution fence anchor changed");
  return sql.replace(anchor, () => `      OR (execution_state ? 'legacyProfileHash'
        AND execution_state->>'legacyActivatedSession' IS DISTINCT FROM p_connector->>'sessionId')
${anchor}`);
};
