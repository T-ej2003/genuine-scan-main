import { expect, it } from "vitest";
import { resolveStepUpMethod } from "@/lib/step-up-policy";
import type { User } from "@/types";

const roles = [
  ["LICENSEE_ADMIN", "licensee_admin", false],
  ["MANUFACTURER", "manufacturer", false],
  ["MANUFACTURER_ADMIN", "manufacturer", false],
  ["MANUFACTURER_USER", "manufacturer", false],
  ["ORG_ADMIN", "licensee_admin", true],
  ["SUPER_ADMIN", "super_admin", true],
  ["PLATFORM_SUPER_ADMIN", "super_admin", true],
] as const;

for (const [rawRole, role, mfa] of roles) {
  it(`requires consistent active assurance for ${rawRole}`, () => {
    const auth: NonNullable<User["auth"]> = {
      sessionStage: "ACTIVE", mfaRequired: mfa, mfaEnrolled: mfa,
      authAssurance: mfa ? "ADMIN_MFA" : "PASSWORD",
    };
    const user = { rawRole, role, auth, isActive: true };
    const method = mfa ? "ADMIN_MFA" : "PASSWORD_REAUTH";
    const conflict: "PASSWORD_REAUTH" | "ADMIN_MFA" = mfa ? "PASSWORD_REAUTH" : "ADMIN_MFA";
    expect(resolveStepUpMethod(user)).toBe(method);
    expect(resolveStepUpMethod(user, method)).toBe(method);
    for (const bad of [conflict, null, false, {}, "", "password"]) expect(resolveStepUpMethod(user, bad)).toBeNull();
    for (const bad of [{ rawRole: null }, { rawRole: "UNKNOWN" }, { isActive: false }, { auth: null },
      { auth: { ...auth, mfaRequired: !mfa } }, { auth: { ...auth, stepUpMethod: conflict } as typeof auth },
      { auth: { ...auth, sessionStage: "MFA_BOOTSTRAP" as const } }]) {
      expect(resolveStepUpMethod({ ...user, ...bad }, method)).toBeNull();
    }
  });
}
