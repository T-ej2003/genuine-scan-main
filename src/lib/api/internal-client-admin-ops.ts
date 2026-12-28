import { BASE_URL, type ApiClientCore, type ApiResponse } from "@/lib/api/internal-client-core";
import { controlledDashboardGet } from "@/lib/api/internal-client-dashboard-request-control";
import { subscribeManagedEventSource } from "@/lib/api/managed-event-source";

type JsonRecord = Record<string, unknown>;

type UserDirectoryRow = {
  id: string;
  email: string;
  name?: string | null;
  role?: string | null;
  licenseeId?: string | null;
  isActive?: boolean;
  status?: string | null;
};

type AuditStreamLog = {
  id?: string;
  action?: string;
  entityType?: string;
  entityId?: string | null;
  userId?: string | null;
  licenseeId?: string | null;
  orgId?: string | null;
  ipAddress?: string | null;
  ipHash?: string | null;
  userAgent?: string | null;
  createdAt?: string | Date;
  details?: unknown;
};

type NotificationStreamRow = {
  id: string;
  title: string;
  body: string;
  type?: string;
  data?: JsonRecord | null;
  readAt?: string | null;
  createdAt?: string | Date;
};

export type OperationalAttentionQueueItem = {
  id: string;
  type: "notification" | "incident" | "policy_alert" | "print_job" | "support_ticket" | "audit_event";
  title: string;
  body: string;
  tone: "neutral" | "verified" | "review" | "blocked" | "audit" | "support" | "print";
  route: string;
  createdAt?: string | null;
  count?: number;
};

export type OperationalAttentionQueueSnapshot = {
  generatedAt: string;
  summary: {
    unreadNotifications: number;
    reviewSignals: number;
    printOperations: number;
    supportEscalations: number;
    auditEvents24h: number;
  };
  items: OperationalAttentionQueueItem[];
};

export const createAdminOpsApi = (core: ApiClientCore) => ({
  async createUser(payload: {
    email: string;
    password: string;
    name: string;
    role: "LICENSEE_ADMIN" | "MANUFACTURER_ADMIN";
    licenseeId: string;
    location?: string;
    website?: string;
  }) {
    return core.request("/users", { method: "POST", body: JSON.stringify(payload) });
  },

  async getUsers(options?: { licenseeId?: string; role?: string; limit?: number; offset?: number }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.role) params.append("role", options.role);
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.offset != null) params.append("offset", String(options.offset));

    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request<UserDirectoryRow[]>(`/users${query}`);
  },

  async updateUser(
    id: string,
    payload: Partial<{
      email: string;
      name: string;
      password: string;
      isActive: boolean;
      licenseeId: string;
      location: string;
      website: string;
    }>
  ) {
    return core.request(`/users/${id}`, { method: "PATCH", body: JSON.stringify(payload) });
  },

  async deleteUser(id: string, hard?: boolean) {
    const query = hard ? `?hard=true` : "";
    return core.request(`/users/${id}${query}`, { method: "DELETE" });
  },

  async getAuditLogs(opts?: { view?: "recent"; entityType?: string; entityId?: string; entityIds?: string[]; licenseeId?: string; purpose?: string; limit?: number; offset?: number; cursor?: string }) {
    const params = new URLSearchParams();
    if (opts?.view) params.append("view", opts.view);
    if (opts?.entityType) params.append("entityType", opts.entityType);
    if (opts?.entityId) params.append("entityId", opts.entityId);
    if (opts?.entityIds?.length) params.append("entityIds", opts.entityIds.join(","));
    if (opts?.purpose) params.append("purpose", opts.purpose);
    if (opts?.licenseeId) params.append("licenseeId", opts.licenseeId);
    if (opts?.limit) params.append("limit", String(opts.limit));
    if (opts?.offset) params.append("offset", String(opts.offset));
    if (opts?.cursor) params.append("cursor", opts.cursor);
    const query = params.toString() ? `?${params.toString()}` : "";
    return controlledDashboardGet(`audit:logs:${query}`, () => core.request(`/audit/logs${query}`));
  },

  async getFraudReports(opts?: {
    status?: "ALL" | "OPEN" | "REVIEWED" | "RESOLVED" | "DISMISSED";
    purpose?: string;
    licenseeId?: string;
    limit?: number;
    offset?: number;
  }) {
    const params = new URLSearchParams();
    if (opts?.status) params.append("status", opts.status);
    if (opts?.purpose) params.append("purpose", opts.purpose);
    if (opts?.licenseeId) params.append("licenseeId", opts.licenseeId);
    if (opts?.limit != null) params.append("limit", String(opts.limit));
    if (opts?.offset != null) params.append("offset", String(opts.offset));
    return core.request(`/audit/fraud-reports${params.toString() ? `?${params.toString()}` : ""}`);
  },

  async respondToFraudReport(
    reportId: string,
    payload: {
      status: "REVIEWED" | "RESOLVED" | "DISMISSED";
      message?: string;
      notifyCustomer?: boolean;
    }
  ) {
    return core.request(`/audit/fraud-reports/${encodeURIComponent(reportId)}/respond`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  streamAuditLogs(onMessage: (log: AuditStreamLog) => void, onError?: () => void, licenseeId?: string) {
    const url = `${BASE_URL}/audit/stream${licenseeId ? `?licenseeId=${encodeURIComponent(licenseeId)}` : ""}`;

    return subscribeManagedEventSource(`audit:stream:${licenseeId || "actor"}`, url, (event: MessageEvent) => {
      try {
        onMessage(JSON.parse(event.data));
      } catch {
        // Ignore malformed events.
      }
    }, { eventName: "audit", onError });
  },

  streamDashboardEvents(
    onEvent: (payload: { channel?: string; type?: string; payload?: JsonRecord }) => void,
    onError?: () => void,
    onOpen?: () => void,
    changesOnly = false
  ) {
    const url = `${BASE_URL}/events/dashboard${changesOnly ? "?view=changes" : ""}`;

    return subscribeManagedEventSource(
      changesOnly ? "dashboard:changes" : "dashboard:events",
      url,
      (event: MessageEvent) => {
        try {
          const envelope = JSON.parse(event.data || "{}");
          if (envelope?.channel !== "dashboard") return;
          onEvent(envelope);
        } catch {
          // ignore malformed events
        }
      },
      { eventName: "realtime", onError, onOpen }
    );
  },

  streamNotifications(
    onEvent: (payload: { kind: "snapshot"; notifications: NotificationStreamRow[]; unread: number; total: number; reason?: string; serverTime?: string } | { kind: "version"; reason?: string } | { kind: "auth_expired" }) => void,
    onError?: () => void,
    onOpen?: () => void,
    options?: { limit?: number }
  ) {
    const params = new URLSearchParams();
    params.set("limit", String(options?.limit ?? 8));
    const query = params.toString() ? `?${params.toString()}` : "";
    const url = `${BASE_URL}/events/notifications${query}`;

    return subscribeManagedEventSource(`${url}`, url, (event: MessageEvent) => {
      try {
        const envelope = JSON.parse(event.data || "{}");
        if (envelope?.channel !== "notifications") return;
        if (envelope?.type === "session.expired") {
          onEvent({ kind: "auth_expired" });
          return;
        }
        const payload = envelope?.payload || {};
        if (envelope?.type === "snapshot") {
          const { notifications, unread } = payload;
          if (!Array.isArray(notifications) || !Number.isSafeInteger(unread) || unread < 0) return;
          const total = payload.total ?? notifications.length;
          if (!Number.isSafeInteger(total) || total < 0) return;
          onEvent({
            kind: "snapshot",
            notifications,
            unread,
            total,
            reason: typeof payload.reason === "string" ? payload.reason : undefined,
            serverTime: typeof payload.serverTime === "string" ? payload.serverTime : undefined,
          });
          return;
        }
        if (envelope?.type === "version.bump") {
          onEvent({
            kind: "version",
            reason: typeof payload.reason === "string" ? payload.reason : undefined,
          });
        }
      } catch {
        // ignore malformed events
      }
    }, { eventName: "realtime", onError, onOpen });
  },

  streamPrinterConnectionStatus(
    onSnapshot: (payload: {
      reason?: string;
      serverTime?: string;
      status: {
        connected: boolean;
        trusted: boolean;
        compatibilityMode: boolean;
        compatibilityReason?: string | null;
        eligibleForPrinting: boolean;
        connectionClass: "TRUSTED" | "COMPATIBILITY" | "BLOCKED";
        trustMode?: "SIGNED_ATTESTATION" | "STRICT_MTLS";
        securePrinterSession?: boolean;
        freshHelperHeartbeat?: boolean;
        helperConnection?: boolean;
        eligiblePrinter?: boolean;
        signedAttestation?: {
          required: boolean;
          present: boolean;
          signatureValid: boolean;
          fresh: boolean;
          issuedAt?: string | null;
        };
        missingFields?: string[];
        recoveryAction?: string | null;
        stale: boolean;
        requiredForPrinting: boolean;
        trustStatus: string;
        trustReason?: string | null;
        lastHeartbeatAt: string | null;
        ageSeconds: number | null;
        registrationId?: string | null;
        agentId?: string | null;
        deviceFingerprint?: string | null;
        mtlsFingerprint?: string | null;
        printerName?: string | null;
        printerId?: string | null;
        selectedPrinterId?: string | null;
        selectedPrinterName?: string | null;
        deviceName?: string | null;
        agentVersion?: string | null;
        capabilitySummary?: {
          transports: string[];
          protocols: string[];
          languages: string[];
          supportsRaster: boolean;
          supportsPdf: boolean;
          dpiOptions: number[];
          mediaSizes: string[];
        } | null;
        printers?: Array<{
          printerId: string;
          printerName: string;
          model?: string | null;
          connection?: string | null;
          online?: boolean;
          isDefault?: boolean;
          protocols?: string[];
          languages?: string[];
          mediaSizes?: string[];
          dpi?: number | null;
        }>;
        calibrationProfile?: Record<string, unknown> | null;
        error?: string | null;
      };
    }) => void,
    onError?: () => void,
    onOpen?: () => void
  ) {
    const url = `${BASE_URL}/manufacturer/printer-agent/events`;

    return subscribeManagedEventSource("printer:connection-events", url, (event: MessageEvent) => {
      try {
        const envelope = JSON.parse(event.data || "{}");
        if (envelope?.channel !== "printer" || envelope?.type !== "snapshot") return;
        const payload = envelope?.payload || {};
        if (!payload || typeof payload !== "object" || !payload.status || typeof payload.status !== "object") return;
        onSnapshot({
          reason: typeof payload.reason === "string" ? payload.reason : undefined,
          serverTime: typeof payload.serverTime === "string" ? payload.serverTime : undefined,
          status: payload.status,
        });
      } catch {
        // ignore malformed snapshots
      }
    }, { eventName: "realtime", onError, onOpen });
  },

  async updateMyProfile(payload: { name?: string; email?: string }) {
    return core.request("/account/profile", { method: "PATCH", body: JSON.stringify(payload) });
  },

  async changeMyPassword(payload: { currentPassword: string; newPassword: string }) {
    return core.request("/account/password", { method: "PATCH", body: JSON.stringify(payload) });
  },

  async exportAuditLogsCsv(options: { licenseeId: string; purpose: string }) {
    const headers: Record<string, string> = {};
    if (core.getToken()) headers["Authorization"] = `Bearer ${core.getToken()}`;

    const params = new URLSearchParams({ licenseeId: options.licenseeId, purpose: options.purpose });
    const response = await fetch(`${BASE_URL}/audit/logs/export?${params}`, { headers, credentials: "include" });
    if (!response.ok) throw new Error("Export failed");
    return response.blob();
  },

  async getTraceTimeline(options?: {
    licenseeId?: string;
    purpose?: string;
    eventType?: string;
    batchId?: string;
    batchIds?: string[];
    manufacturerId?: string;
    qrCodeId?: string;
    limit?: number;
    offset?: number;
    cursor?: string;
  }) {
    const params = new URLSearchParams();
    if (options?.purpose) params.append("purpose", options.purpose);
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.eventType) params.append("eventType", options.eventType);
    if (options?.batchId) params.append("batchId", options.batchId);
    if (options?.batchIds?.length) params.append("batchIds", options.batchIds.join(","));
    if (options?.manufacturerId) params.append("manufacturerId", options.manufacturerId);
    if (options?.qrCodeId) params.append("qrCodeId", options.qrCodeId);
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.offset != null) params.append("offset", String(options.offset));
    if (options?.cursor) params.append("cursor", options.cursor);
    const query = params.toString() ? `?${params.toString()}` : "";
    return controlledDashboardGet(`trace:timeline:${query}`, () => core.request(`/trace/timeline${query}`));
  },

  async getBatchSlaAnalytics(options?: { licenseeId?: string; limit?: number; stuckBatchHours?: number }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.stuckBatchHours != null) params.append("stuckBatchHours", String(options.stuckBatchHours));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/analytics/batch-sla${query}`);
  },

  async getRiskScores(options?: { licenseeId?: string; lookbackHours?: number; limit?: number }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.lookbackHours != null) params.append("lookbackHours", String(options.lookbackHours));
    if (options?.limit != null) params.append("limit", String(options.limit));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/analytics/risk-scores${query}`);
  },

  async getInternalReleaseMetadata() {
    type ReleaseMetadata = {
      name: string;
      version: string;
      gitSha: string;
      imageGitSha?: string;
      deploymentGitSha?: string;
      environment: string;
      release: string;
      signing?: {
        mode: string;
        provider: string;
        keyVersion: string;
        keyRef?: string | null;
      } | null;
    };
    // This endpoint deliberately returns release metadata at the top level.
    const response = await core.request<ReleaseMetadata>(`/internal/release`);
    if (!response.success) return response;
    const wire = response as typeof response & ReleaseMetadata;
    return {
      ...response,
      data: {
        name: wire.name,
        version: wire.version,
        gitSha: wire.gitSha,
        imageGitSha: wire.imageGitSha,
        deploymentGitSha: wire.deploymentGitSha,
        environment: wire.environment,
        release: wire.release,
        signing: wire.signing,
      },
    };
  },

  async getPolicyConfig(licenseeId?: string) {
    const query = licenseeId ? `?licenseeId=${encodeURIComponent(licenseeId)}` : "";
    return core.request(`/policy/config${query}`);
  },

  async updatePolicyConfig(
    payload: Partial<{
      licenseeId: string;
      autoBlockEnabled: boolean;
      autoBlockBatchOnVelocity: boolean;
      multiScanThreshold: number;
      geoDriftThresholdKm: number;
      velocitySpikeThresholdPerMin: number;
      stuckBatchHours: number;
    }>
  ) {
    return core.request(`/policy/config`, { method: "PATCH", body: JSON.stringify(payload) });
  },

  async getPolicyAlerts(options?: {
    licenseeId?: string;
    alertType?: string;
    severity?: string;
    acknowledged?: boolean;
    limit?: number;
    offset?: number;
  }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.alertType) params.append("alertType", options.alertType);
    if (options?.severity) params.append("severity", options.severity);
    if (options?.acknowledged != null) params.append("acknowledged", String(options.acknowledged));
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.offset != null) params.append("offset", String(options.offset));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/policy/alerts${query}`);
  },

  async acknowledgePolicyAlert(id: string) {
    return core.request(`/policy/alerts/${encodeURIComponent(id)}/ack`, { method: "POST" });
  },

  async exportBatchAuditPackage(batchId: string) {
    const headers: Record<string, string> = {};
    if (core.getToken()) headers["Authorization"] = `Bearer ${core.getToken()}`;
    const response = await fetch(`${BASE_URL}/audit/export/batches/${encodeURIComponent(batchId)}/package`, {
      headers,
      credentials: "include",
    });
    if (!response.ok) throw new Error(`Export failed: HTTP ${response.status}`);
    return response.blob();
  },

  async getNotifications(options?: { unreadOnly?: boolean; limit?: number; offset?: number }) {
    const params = new URLSearchParams();
    if (options?.unreadOnly != null) params.append("unreadOnly", String(options.unreadOnly));
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.offset != null) params.append("offset", String(options.offset));
    const query = params.toString() ? `?${params.toString()}` : "";
    return controlledDashboardGet(`notifications:list:${query}`, () => core.request(`/notifications${query}`), {
      ttlMs: 45_000,
      minRefreshMs: 15_000,
    });
  },

  async getOperationalAttentionQueue() {
    return controlledDashboardGet("dashboard:attention-queue", () =>
      core.request<OperationalAttentionQueueSnapshot>("/dashboard/attention-queue")
    );
  },

  async markNotificationRead(id: string) {
    return core.request(`/notifications/${encodeURIComponent(id)}/read`, { method: "POST" });
  },

  async markAllNotificationsRead() {
    return core.request(`/notifications/read-all`, { method: "POST" });
  },

  async getGovernanceFeatureFlags(licenseeId?: string) {
    const query = licenseeId ? `?licenseeId=${encodeURIComponent(licenseeId)}` : "";
    return core.request(`/governance/feature-flags${query}`);
  },

  async upsertGovernanceFeatureFlag(payload: {
    licenseeId?: string;
    key: string;
    enabled: boolean;
    config?: JsonRecord;
  }) {
    return core.request(`/governance/feature-flags`, { method: "POST", body: JSON.stringify(payload) });
  },

  async getEvidenceRetentionPolicy(licenseeId?: string) {
    const query = licenseeId ? `?licenseeId=${encodeURIComponent(licenseeId)}` : "";
    return core.request(`/governance/evidence-retention${query}`);
  },

  async patchEvidenceRetentionPolicy(payload: {
    licenseeId?: string;
    retentionDays?: number;
    purgeEnabled?: boolean;
    exportBeforePurge?: boolean;
    legalHoldTags?: string[];
  }) {
    return core.request(`/governance/evidence-retention`, { method: "PATCH", body: JSON.stringify(payload) });
  },

  async runEvidenceRetentionJob(payload: { licenseeId?: string; mode: "PREVIEW" | "APPLY" }) {
    return core.request(`/governance/evidence-retention/run`, { method: "POST", body: JSON.stringify(payload) });
  },

  async getComplianceReport(options?: { licenseeId?: string; from?: string; to?: string }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.from) params.append("from", options.from);
    if (options?.to) params.append("to", options.to);
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/governance/compliance/report${query}`);
  },

  async runCompliancePack(payload?: { licenseeId?: string; from?: string; to?: string }) {
    return core.request(`/governance/compliance/pack/run`, {
      method: "POST",
      body: JSON.stringify(payload || {}),
    });
  },

  async getCompliancePackJobs(options?: { licenseeId?: string; limit?: number; offset?: number }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.limit != null) params.append("limit", String(options.limit));
    if (options?.offset != null) params.append("offset", String(options.offset));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/governance/compliance/pack/jobs${query}`);
  },

  async downloadCompliancePackJob(id: string) {
    const headers: Record<string, string> = {};
    if (core.getToken()) headers["Authorization"] = `Bearer ${core.getToken()}`;
    const response = await fetch(`${BASE_URL}/governance/compliance/pack/jobs/${encodeURIComponent(id)}/download`, {
      headers,
      credentials: "include",
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => null);
      const message = String(payload?.error || payload?.message || "").trim();
      throw new Error(message || `Download failed: HTTP ${response.status}`);
    }
    return response.blob();
  },

  async exportIncidentEvidenceBundle(id: string) {
    const headers: Record<string, string> = {};
    if (core.getToken()) headers["Authorization"] = `Bearer ${core.getToken()}`;
    const response = await fetch(`${BASE_URL}/audit/export/incidents/${encodeURIComponent(id)}/bundle`, {
      headers,
      credentials: "include",
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => null);
      const message = String(payload?.error || payload?.message || "").trim();
      throw new Error(message || `Export failed: HTTP ${response.status}`);
    }
    return response.blob();
  },

  async captureRouteTransition(payload: {
    routeFrom?: string | null;
    routeTo: string;
    source?: string;
    transitionMs: number;
    verifyCodePresent?: boolean;
    verifyResult?: string | null;
    dropped?: boolean;
    deviceType?: string;
    networkType?: string;
    online?: boolean;
  }) {
    return core.request(`/telemetry/route-transition`, {
      method: "POST",
      body: JSON.stringify(payload),
      timeoutMs: 8000,
      suppressMutationEvent: true,
    });
  },

  async getRouteTransitionSummary(options?: { licenseeId?: string; from?: string; to?: string }) {
    const params = new URLSearchParams();
    if (options?.licenseeId) params.append("licenseeId", options.licenseeId);
    if (options?.from) params.append("from", options.from);
    if (options?.to) params.append("to", options.to);
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/telemetry/route-transition/summary${query}`);
  },

  async getRateLimitAnalytics(options?: { windowMs?: number }) {
    const params = new URLSearchParams();
    if (options?.windowMs != null) params.append("windowMs", String(options.windowMs));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/security/abuse/rate-limits${query}`);
  },

  async getRateLimitAlerts(options?: { windowMs?: number }) {
    const params = new URLSearchParams();
    if (options?.windowMs != null) params.append("windowMs", String(options.windowMs));
    const query = params.toString() ? `?${params.toString()}` : "";
    return core.request(`/security/abuse/rate-limits/alerts${query}`);
  },
});

export type { ApiResponse };
