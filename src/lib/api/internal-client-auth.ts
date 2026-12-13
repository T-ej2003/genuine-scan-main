import { type ApiClientCore, type ApiResponse } from "@/lib/api/internal-client-core";
import type { AuthState } from "@/types";

const SESSION_EXPIRED_MESSAGE = "Your session has expired. Please sign in again.";

export const friendlyUnauthenticatedMessage = (message?: string | null) => {
  const normalized = String(message || "").trim();
  if (!normalized) return SESSION_EXPIRED_MESSAGE;
  if (/no token provided|no refresh token|not authenticated|unauthorized/i.test(normalized)) {
    return SESSION_EXPIRED_MESSAGE;
  }
  return normalized;
};

export const emitStepUpRequired = (detail: {
  endpoint: string;
  method: string;
  stepUpMethod?: "ADMIN_MFA" | "PASSWORD_REAUTH" | null;
  message?: string;
}) => {
  window.dispatchEvent(new CustomEvent("auth:step-up-required", { detail }));
};

const readCookie = (name: string) => {
  try {
    const match = document.cookie
      .split(";")
      .map((c) => c.trim())
      .find((c) => c.startsWith(`${name}=`));
    if (!match) return "";
    return decodeURIComponent(match.split("=").slice(1).join("="));
  } catch {
    return "";
  }
};

export const readCsrfCookieForEndpoint = (endpoint: string) => {
  const preferVerifyCookie = endpoint.startsWith("/verify/");
  const candidates = preferVerifyCookie
    ? ["mscqr_verify_csrf", "aq_csrf"]
    : ["aq_csrf", "mscqr_verify_csrf"];

  for (const candidate of candidates) {
    const value = readCookie(candidate);
    if (value) return value;
  }
  return "";
};

export const revokeLegacyBrowserSession = async (request: ApiClientCore["request"], actorId: string, isCurrent: () => boolean) => {
  const options = { skipAuthRefresh: true, skipAuthProjection: true };
  const changed = { success: false, status: 409, code: "REQUEST_SCOPE_CHANGED" };
  type Actor = { id?: string; user?: { id: string } };
  let current = await request<Actor>("/auth/me", options);
  if (current.status === 401 && isCurrent()) {
    current = await request<Actor>("/auth/refresh", { ...options, method: "POST", skipAuthCookieLock: true });
  }
  if (!isCurrent()) return changed;
  if (!current.success) return current;
  if ((current.data?.user?.id ?? current.data?.id) !== actorId) return changed;
  return request("/auth/logout", { ...options, method: "POST", keepalive: true });
};

export const createAuthApi = (core: ApiClientCore) => ({
  async login(email: string, password: string) {
    const response = await core.request<{
      user?: any;
      auth?: {
        sessionStage: "ACTIVE" | "MFA_BOOTSTRAP";
        authAssurance: "PASSWORD" | "ADMIN_MFA";
        mfaRequired: boolean;
        mfaEnrolled: boolean;
        availableMfaMethods?: Array<"TOTP" | "WEBAUTHN" | "BACKUP_CODE">;
        preferredMfaMethod?: "TOTP" | "WEBAUTHN" | null;
        authenticatedAt?: string | null;
        mfaVerifiedAt?: string | null;
        stepUpRequired?: boolean;
        stepUpMethod?: "ADMIN_MFA" | "PASSWORD_REAUTH" | null;
        sessionId?: string | null;
        sessionExpiresAt?: string | null;
        mfaChallenge?: { ticket: string; expiresAt: string } | null;
      };
    }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    return response;
  },

  async getCurrentUser(options: { skipAuthRefresh?: boolean } = {}) {
    // This authoritative projection establishes the cache scope; it cannot use
    // that scope's cached identity. AuthProvider retains its in-flight/throttle guard.
    return core.request("/auth/me", options);
  },

  async refreshSession() {
    return core.request<{ user: any; auth?: any }>("/auth/refresh", { method: "POST" });
  },

  async listSessions() {
    return core.request<{
      items: Array<{
        id: string;
        current: boolean;
        createdAt: string;
        lastUsedAt?: string | null;
        expiresAt: string;
        authenticatedAt?: string | null;
        mfaVerifiedAt?: string | null;
        userAgent?: string | null;
        ipHash?: string | null;
        security: {
          riskScore: number;
          riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
          riskReasons: string[];
          internalIpReputation: "trusted" | "new" | "elevated" | "high_risk" | "unknown";
          possibleImpossibleTravel: boolean;
          possibleImpossibleTravelReason?: string | null;
        };
      }>;
      summary: {
        highestRiskScore: number;
        highestRiskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
        highRiskSessionCount: number;
        elevatedRiskSessionCount: number;
        distinctIpHashes24h: number;
        possibleImpossibleTravel: boolean;
        internalIpReputation: "trusted" | "new" | "elevated" | "high_risk" | "unknown";
      } | null;
    }>("/auth/sessions");
  },

  async revokeSession(sessionId: string) {
    return core.request<{ revoked: boolean; currentSessionRevoked?: boolean }>(
      `/auth/sessions/${encodeURIComponent(sessionId)}/revoke`,
      {
        method: "POST",
      }
    );
  },

  async revokeAllSessions() {
    return core.request<{ revoked: boolean; currentSessionRevoked?: boolean; revokedCount?: number }>(
      "/auth/sessions/revoke-all",
      {
        method: "POST",
      }
    );
  },

  async stepUpWithPassword(currentPassword: string) {
    return core.request<{ user?: any; auth?: any }>("/auth/step-up/password", {
      method: "POST",
      body: JSON.stringify({ currentPassword }),
    });
  },

  async stepUpWithAdminMfa(code: string) {
    return core.request<{ user?: any; auth?: any }>("/auth/mfa/step-up", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },

  async logoutSession(actorId: string) {
    return core.revokeBrowserSession(actorId);
  },

  async forgotPassword(email: string) {
    return core.request("/auth/forgot-password", { method: "POST", body: JSON.stringify({ email }) });
  },

  async resetPassword(token: string, password: string) {
    return core.request("/auth/reset-password", { method: "POST", body: JSON.stringify({ token, password }) });
  },

  async acceptInvite(payload: { token: string; password: string; confirmPassword: string; name?: string }) {
    const response = await core.request<{ challengeId: string; expiresAt: string; delivered: boolean }>("/auth/accept-invite", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    return response;
  },

  async verifyInviteActivation(challengeId: string, code: string) {
    return core.request<{ user?: Record<string, unknown>; auth?: AuthState; activated?: boolean; loginRequired?: boolean }>("/auth/invite-activation/verify", {
      method: "POST",
      body: JSON.stringify({ challengeId, code }),
    });
  },

  async resendInviteActivation(challengeId: string) {
    return core.request<{ challengeId: string; expiresAt: string; delivered: boolean }>("/auth/invite-activation/resend", {
      method: "POST",
      body: JSON.stringify({ challengeId }),
    });
  },

  async verifyEmail(token: string) {
    return core.request<{ verified: boolean; purpose: string; email: string }>("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
  },

  async getInvitePreview(token: string) {
    const query = `?token=${encodeURIComponent(token)}`;
    return core.request<{
      email: string;
      role: string;
      expiresAt: string;
      licenseeName: string | null;
      requiresConnector: boolean;
      challengeId: string | null;
      challengeCreatedAt: string | null;
    }>(`/auth/invite-preview${query}`);
  },

  async getConnectorReleaseManifest() {
    return core.request<{
      productName: string;
      latestVersion: string;
      supportPath: string;
      helpPath: string;
      setupGuidePath: string;
      releases: Array<{
        version: string;
        publishedAt: string;
        summary: string;
        notes: string[];
        platforms: {
          macos: null | {
            platform: "macos";
            label: string;
            installerKind: "pkg" | "zip" | "exe" | "msi";
            artifactType?: string | null;
            trustLevel: "production" | "internal-test" | "trusted" | "unsigned";
            signatureStatus?: "signed" | "unsigned" | "unknown";
            smartAppControlSafe?: boolean;
            publisherName?: string | null;
            signedAt?: string | null;
            signatureSubject?: string | null;
            signatureIssuer?: string | null;
            certificateThumbprint?: string | null;
            timestamped?: boolean;
            timestampAuthority?: string | null;
            windowsTrustMode?: "trusted" | "unsigned-test";
            internalOnly?: boolean;
            filename: string;
            architecture: string;
            bytes: number;
            sha256: string;
            legalDocumentsIncluded?: string[];
            releaseNotesIncluded?: boolean;
            notes: string[];
            contentType: string;
            downloadPath: string;
            downloadUrl: string;
          };
          windows: null | {
            platform: "windows";
            installationScope?: "fresh-install-only" | "certified-upgrade" | null;
            certifiedUpgradeSources?: { version: string; runtimeSha256: string }[];
            label: string;
            installerKind: "pkg" | "zip" | "exe" | "msi";
            artifactType?: string | null;
            trustLevel: "production" | "internal-test" | "trusted" | "unsigned";
            signatureStatus?: "signed" | "unsigned" | "unknown";
            smartAppControlSafe?: boolean;
            publisherName?: string | null;
            signedAt?: string | null;
            signatureSubject?: string | null;
            signatureIssuer?: string | null;
            certificateThumbprint?: string | null;
            timestamped?: boolean;
            timestampAuthority?: string | null;
            windowsTrustMode?: "trusted" | "unsigned-test";
            internalOnly?: boolean;
            filename: string;
            architecture: string;
            bytes: number;
            sha256: string;
            legalDocumentsIncluded?: string[];
            releaseNotesIncluded?: boolean;
            notes: string[];
            contentType: string;
            downloadPath: string;
            downloadUrl: string;
          };
        };
      }>;
    }>("/public/connector/releases");
  },

  async getLatestConnectorRelease(options?: { includeInternal?: boolean }) {
    const path = options?.includeInternal
      ? "/public/connector/releases/latest?internal=1"
      : "/public/connector/releases/latest";
    return core.request<{
      productName: string;
      latestVersion: string;
      supportPath: string;
      helpPath: string;
      setupGuidePath: string;
      release: {
        version: string;
        publishedAt: string;
        summary: string;
        notes: string[];
        platforms: {
          macos: null | {
            platform: "macos";
            label: string;
            installerKind: "pkg" | "zip" | "exe" | "msi";
            artifactType?: string | null;
            trustLevel: "production" | "internal-test" | "trusted" | "unsigned";
            signatureStatus?: "signed" | "unsigned" | "unknown";
            smartAppControlSafe?: boolean;
            publisherName?: string | null;
            signedAt?: string | null;
            signatureSubject?: string | null;
            signatureIssuer?: string | null;
            certificateThumbprint?: string | null;
            timestamped?: boolean;
            timestampAuthority?: string | null;
            windowsTrustMode?: "trusted" | "unsigned-test";
            filename: string;
            architecture: string;
            bytes: number;
            sha256: string;
            notes: string[];
            contentType: string;
            downloadPath: string;
            downloadUrl: string;
          };
          windows: null | {
            platform: "windows";
            installationScope?: "fresh-install-only" | "certified-upgrade" | null;
            certifiedUpgradeSources?: { version: string; runtimeSha256: string }[];
            label: string;
            installerKind: "pkg" | "zip" | "exe" | "msi";
            artifactType?: string | null;
            trustLevel: "production" | "internal-test" | "trusted" | "unsigned";
            signatureStatus?: "signed" | "unsigned" | "unknown";
            smartAppControlSafe?: boolean;
            publisherName?: string | null;
            signedAt?: string | null;
            signatureSubject?: string | null;
            signatureIssuer?: string | null;
            certificateThumbprint?: string | null;
            timestamped?: boolean;
            timestampAuthority?: string | null;
            windowsTrustMode?: "trusted" | "unsigned-test";
            internalOnly?: boolean;
            filename: string;
            architecture: string;
            bytes: number;
            sha256: string;
            legalDocumentsIncluded?: string[];
            releaseNotesIncluded?: boolean;
            notes: string[];
            contentType: string;
            downloadPath: string;
            downloadUrl: string;
          };
          windowsUnsignedTest?: null | {
            platform: "windowsUnsignedTest";
            label: string;
            installerKind: "pkg" | "zip" | "exe" | "msi";
            artifactType?: string | null;
            trustLevel: "production" | "internal-test" | "trusted" | "unsigned";
            signatureStatus?: "signed" | "unsigned" | "unknown";
            smartAppControlSafe?: boolean;
            publisherName?: string | null;
            signedAt?: string | null;
            signatureSubject?: string | null;
            signatureIssuer?: string | null;
            certificateThumbprint?: string | null;
            timestamped?: boolean;
            timestampAuthority?: string | null;
            windowsTrustMode?: "trusted" | "unsigned-test";
            internalOnly?: boolean;
            filename: string;
            architecture: string;
            bytes: number;
            sha256: string;
            legalDocumentsIncluded?: string[];
            releaseNotesIncluded?: boolean;
            notes: string[];
            contentType: string;
            downloadPath: string;
            downloadUrl: string;
          };
        };
      };
    }>(path);
  },

  async inviteUser(payload: {
    email: string;
    role: string;
    name?: string;
    licenseeId?: string;
    manufacturerId?: string;
    allowExistingInvitedUser?: boolean;
  }) {
    return core.request("/auth/invite", { method: "POST", body: JSON.stringify(payload) });
  },

  async getAdminMfaStatus() {
    return core.request<{
      required: boolean;
      sessionStage: "ACTIVE" | "MFA_BOOTSTRAP";
      enrolled: boolean;
      enabled: boolean;
      totpEnabled?: boolean;
      hasWebAuthn?: boolean;
      methods?: Array<"TOTP" | "WEBAUTHN" | "BACKUP_CODE">;
      preferredMethod?: "TOTP" | "WEBAUTHN" | "BACKUP_CODE" | null;
      backupCodesRemaining?: number;
      verifiedAt?: string | null;
      lastUsedAt?: string | null;
      createdAt?: string | null;
      updatedAt?: string | null;
      webauthnCredentials?: Array<{
        id: string;
        label: string;
        transports?: string[];
        lastUsedAt?: string | null;
        createdAt?: string | null;
        updatedAt?: string | null;
      }>;
    }>("/auth/mfa/status");
  },

  async beginAdminMfaSetup() {
    return core.request<{
      secret: string;
      otpauthUri: string;
      backupCodes: string[];
    }>("/auth/mfa/setup/begin", {
      method: "POST",
    });
  },

  async confirmAdminMfaSetup(code: string) {
    return core.request<{ user?: any; auth?: any; enabled?: boolean }>("/auth/mfa/setup/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },

  async beginAdminMfaChallenge() {
    return core.request<{ ticket: string; expiresAt: string }>("/auth/mfa/challenge/begin", {
      method: "POST",
    });
  },

  async completeAdminMfaChallenge(ticket: string, code: string, method?: "totp" | "backup_code") {
    return core.request<{ user?: any; auth?: any }>("/auth/mfa/challenge/complete", {
      method: "POST",
      body: JSON.stringify({ ticket, code, ...(method ? { method } : {}) }),
    });
  },

  async beginAdminWebAuthnSetup() {
    return core.request<{
      ticket: string;
      expiresAt: string;
      options: {
        rp: { name: string; id: string };
        user: { id: string; name: string; displayName: string };
        challenge: string;
        timeout?: number;
        attestation?: "none";
        pubKeyCredParams: Array<{ alg: number; type: "public-key" }>;
        excludeCredentials?: Array<{ id: string; type: "public-key" }>;
      };
    }>("/auth/mfa/webauthn/setup/begin", {
      method: "POST",
    });
  },

  async completeAdminWebAuthnSetup(payload: {
    ticket: string;
    label?: string;
    credential: {
      id: string;
      rawId: string;
      type: "public-key";
      response: {
        clientDataJSON: string;
        attestationObject: string;
            authenticatorData?: string;
            publicKey?: string;
            publicKeyAlgorithm?: number;
        transports?: string[];
      };
    };
  }) {
    return core.request<{ enrolled?: boolean; status?: any }>("/auth/mfa/webauthn/setup/finish", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  async beginAdminWebAuthnChallenge() {
    return core.request<{
      ticket: string;
      expiresAt: string;
      options: {
        challenge: string;
        timeout?: number;
        rpId: string;
        userVerification?: "preferred";
        allowCredentials?: Array<{ id: string; type: "public-key"; transports?: string[] }>;
      };
    }>("/auth/mfa/webauthn/challenge/begin", {
      method: "POST",
    });
  },

  async completeAdminWebAuthnChallenge(payload: {
    ticket: string;
    credential: {
      id: string;
      rawId: string;
      type: "public-key";
      response: {
        clientDataJSON: string;
        authenticatorData: string;
        signature: string;
        userHandle?: string | null;
      };
    };
  }) {
    return core.request<{ user?: any; auth?: any }>("/auth/mfa/webauthn/challenge/finish", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  async deleteAdminWebAuthnCredential(credentialId: string) {
    return core.request<{ deleted: boolean; status?: any }>(
      `/auth/mfa/webauthn/credentials/${encodeURIComponent(credentialId)}`,
      {
        method: "DELETE",
      }
    );
  },

  async rotateAdminMfaBackupCodes(code: string) {
    return core.request<{ backupCodes: string[] }>("/auth/mfa/backup-codes/rotate", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },

  async disableAdminMfa(payload: { code: string; currentPassword: string }) {
    return core.request<{ enabled: boolean }>("/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
});

export type AuthApi = ReturnType<typeof createAuthApi>;
export type { ApiResponse };
