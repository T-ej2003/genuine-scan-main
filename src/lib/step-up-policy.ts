import type { StepUpMethod, User } from "@/types";

// Display roles collapse ORG_ADMIN and LICENSEE_ADMIN. Only the raw role
// together with the active server session identifies an allowed challenge.
export function resolveStepUpMethod(
  user: Pick<User, "role" | "rawRole" | "auth" | "isActive"> | null,
  requested?: unknown,
): StepUpMethod | null {
  const auth = user?.auth;
  if (user?.isActive !== true || auth?.sessionStage !== "ACTIVE") return null;
  let role: User["role"];
  let method: StepUpMethod;
  switch (user.rawRole) {
    case "SUPER_ADMIN":
    case "PLATFORM_SUPER_ADMIN":
    case "ORG_ADMIN":
      role = user.rawRole === "ORG_ADMIN" ? "licensee_admin" : "super_admin";
      method = "ADMIN_MFA";
      break;
    case "LICENSEE_ADMIN":
    case "MANUFACTURER":
    case "MANUFACTURER_ADMIN":
    case "MANUFACTURER_USER":
      role = user.rawRole === "LICENSEE_ADMIN" ? "licensee_admin" : "manufacturer";
      method = "PASSWORD_REAUTH";
      break;
    default:
      return null;
  }
  const mfa = method === "ADMIN_MFA";
  if (user.role !== role || auth.mfaRequired !== mfa ||
      auth.authAssurance !== (mfa ? "ADMIN_MFA" : "PASSWORD") ||
      (auth.stepUpMethod != null && auth.stepUpMethod !== method)) return null;
  if (requested === undefined) return method;
  return requested === method ? method : null;
}
