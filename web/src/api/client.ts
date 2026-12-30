// SPDX-License-Identifier: GPL-3.0-only

import type {
  AdminResetPasswordRequest,
  AlertDeliveryItem,
  AlertWebhookCreateRequest,
  AlertWebhookItem,
  AlertWebhookUpdateRequest,
  AuditLogItem,
  AuditVerifyResponse,
  BackgroundJobItem,
  ChangePasswordRequest,
  CveFeedImportRequest,
  CveFeedImportResponse,
  CveSearchResponse,
  CveSyncRequest,
  CveSyncResponse,
  DriftResponse,
  DryRunOutcomeInput,
  EnrollmentTokenCreateRequest,
  EnrollmentTokenListItem,
  EnrollmentTokenResponse,
  EolCatalogImportRequest,
  EolCatalogImportResponse,
  EolCatalogItem,
  EolFleetReevaluateResponse,
  FindingItem,
  FleetRescanResponse,
  HostCredentialRevokeResponse,
  HostDetailResponse,
  HostListResponse,
  HostUpdateRequest,
  LoginResponse,
  LogoutResponse,
  MaintenancePruneResponse,
  MfaConfirmResponse,
  MfaEnrollResponse,
  PackageRecord,
  PaginatedResponse,
  PatchPlanCreateRequest,
  PatchPlanItem,
  SnapshotCreatedResponse,
  SnapshotSummary,
  TokenResponse,
  ToolBundleListItem,
  ToolBundleManifestResponse,
  ToolBundleRegisterInput,
  ToolBundleUpdateRequest,
  UserCreateRequest,
  UserProfile,
  UserUpdateRequest,
  VaultRotateResponse,
  VaultStatusResponse,
  WaveHealthReportInput,
} from "../types/api";

const TOKEN_STORAGE_KEY = "hostgrid_access_token";
export const DEFAULT_TIMEOUT_MS = 15_000;
export const UPLOAD_TIMEOUT_MS = 180_000;

let unauthorizedListener: (() => void) | null = null;

function stepUpHeaders(stepUpCode?: string): Record<string, string> {
  const cleaned = stepUpCode?.trim();
  return cleaned ? { "X-HostGrid-StepUp-Code": cleaned } : {};
}

export function registerUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedListener = handler;
}

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly retryAfterSeconds: number | null;

  constructor(status: number, detail: string, retryAfterSeconds: number | null = null) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function getStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token === null) {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } else {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    }
  } catch {
    // Ignore storage unavailability in restricted contexts.
  }
}

const AUTH_NO_AUTO_LOGOUT_PATHS = new Set([
  "/api/v1/auth/login",
  "/api/v1/auth/mfa/verify",
  "/api/v1/auth/mfa/disable",
  "/api/v1/auth/logout",
  "/api/v1/auth/change-password",
]);

interface RequestOptions extends RequestInit {
  readonly timeoutMs?: number;
}

function parseRetryAfter(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = Number(trimmed);
    return Number.isFinite(secs) && secs >= 0 ? secs : null;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, Math.ceil((dateMs - Date.now()) / 1000));
  }
  return null;
}

function formatProblemDetail(problem: unknown, fallback: string): string {
  if (!problem || typeof problem !== "object") {
    return fallback;
  }
  const rec = problem as { detail?: unknown; title?: unknown };
  if (typeof rec.detail === "string" && rec.detail.trim()) {
    return rec.detail.trim();
  }
  if (Array.isArray(rec.detail) && rec.detail.length > 0) {
    const parts = rec.detail
      .map((entry) => {
        if (typeof entry === "string") return entry;
        if (entry && typeof entry === "object") {
          const item = entry as { msg?: unknown; loc?: unknown };
          const loc = Array.isArray(item.loc) ? item.loc.join(".") : "";
          const msg = typeof item.msg === "string" ? item.msg : "";
          if (loc && msg) return `${loc}: ${msg}`;
          if (msg) return msg;
        }
        return "";
      })
      .filter(Boolean);
    if (parts.length > 0) {
      return parts.join("; ");
    }
  }
  if (typeof rec.title === "string" && rec.title.trim()) {
    return rec.title.trim();
  }
  return fallback;
}

async function fetchWithTimeout(path: string, options: RequestOptions = {}): Promise<Response> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: externalSignal, ...init } = options;
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => {
    controller.abort();
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const timerId = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    return await fetch(path, { ...init, signal: controller.signal });
  } catch (err) {
    if (timedOut) {
      throw new ApiError(408, "Tiempo de espera agotado al contactar el Control Plane.");
    }
    throw err;
  } finally {
    window.clearTimeout(timerId);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}

async function handleErrorResponse(path: string, resp: Response): Promise<never> {
  if (resp.status === 401 && !AUTH_NO_AUTO_LOGOUT_PATHS.has(path) && unauthorizedListener) {
    unauthorizedListener();
  }
  const retryAfter = resp.status === 429 ? parseRetryAfter(resp.headers?.get("Retry-After") ?? null) : null;
  let detail = `Error HTTP ${resp.status}`;
  try {
    const problem: unknown = await resp.json();
    detail = formatProblemDetail(problem, detail);
  } catch {
    // Non-JSON error body.
  }
  if (resp.status === 429 && retryAfter !== null && !detail.includes(`${retryAfter}`)) {
    detail = `${detail} (Reintenta en ${retryAfter}s)`;
  }
  throw new ApiError(resp.status, detail, retryAfter);
}

async function apiRequest<T>(path: string, init: RequestOptions = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetchWithTimeout(path, { ...init, headers });
  if (!resp.ok) {
    await handleErrorResponse(path, resp);
  }
  if (resp.status === 204 || resp.status === 205) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

async function apiTextRequest(path: string, init: RequestOptions = {}): Promise<string> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetchWithTimeout(path, { ...init, headers });
  if (!resp.ok) {
    await handleErrorResponse(path, resp);
  }
  return await resp.text();
}

async function apiBlobRequest(
  path: string,
  init: RequestOptions = {}
): Promise<{ readonly blob: Blob; readonly sha256: string | null }> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetchWithTimeout(path, { timeoutMs: UPLOAD_TIMEOUT_MS, ...init, headers });
  if (!resp.ok) {
    await handleErrorResponse(path, resp);
  }
  const blob = await resp.blob();
  const sha256 = resp.headers?.get("X-HostGrid-SHA256") ?? null;
  return { blob, sha256 };
}

export interface HostFilters {
  readonly search?: string;
  readonly os_family?: string;
  readonly eol_status?: string;
  readonly connectivity_mode?: string;
  readonly repo_access_ok?: string;
}

export interface HostListOptions {
  readonly limit?: number;
  readonly offset?: number;
  readonly signal?: AbortSignal;
}

export function createIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export const hostGridApi = {
  login(username: string, password: string): Promise<LoginResponse> {
    return apiRequest<LoginResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },

  verifyMfaLogin(challengeToken: string, code: string): Promise<TokenResponse> {
    return apiRequest<TokenResponse>("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ challenge_token: challengeToken, code }),
    });
  },

  enrollMfa(stepUpCode?: string): Promise<MfaEnrollResponse> {
    return apiRequest<MfaEnrollResponse>("/api/v1/auth/mfa/enroll", {
      method: "POST",
      headers: stepUpHeaders(stepUpCode),
    });
  },

  confirmMfa(code: string): Promise<MfaConfirmResponse> {
    return apiRequest<MfaConfirmResponse>("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },

  regenerateRecoveryCodes(stepUpCode?: string): Promise<MfaConfirmResponse> {
    return apiRequest<MfaConfirmResponse>("/api/v1/auth/mfa/recovery-codes/regenerate", {
      method: "POST",
      headers: stepUpHeaders(stepUpCode),
    });
  },

  disableMfa(currentPassword: string, code: string): Promise<TokenResponse> {
    return apiRequest<TokenResponse>("/api/v1/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, code }),
    });
  },

  me(): Promise<UserProfile> {
    return apiRequest<UserProfile>("/api/v1/auth/me");
  },

  refreshSession(): Promise<TokenResponse> {
    return apiRequest<TokenResponse>("/api/v1/auth/refresh", { method: "POST" });
  },

  logout(): Promise<LogoutResponse> {
    return apiRequest<LogoutResponse>("/api/v1/auth/logout", { method: "POST" });
  },

  changePassword(payload: ChangePasswordRequest): Promise<TokenResponse> {
    return apiRequest<TokenResponse>("/api/v1/auth/change-password", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  listHosts(filters: HostFilters = {}, options: HostListOptions = {}): Promise<HostListResponse> {
    const params = new URLSearchParams();
    params.set("limit", String(options.limit ?? 100));
    if (options.offset && options.offset > 0) {
      params.set("offset", String(options.offset));
    }
    if (filters.search) params.set("search", filters.search);
    if (filters.os_family) params.set("os_family", filters.os_family);
    if (filters.eol_status) params.set("eol_status", filters.eol_status);
    if (filters.connectivity_mode) params.set("connectivity_mode", filters.connectivity_mode);
    if (filters.repo_access_ok === "true" || filters.repo_access_ok === "false") {
      params.set("repo_access_ok", filters.repo_access_ok);
    }
    return apiRequest<HostListResponse>(`/api/v1/hosts?${params.toString()}`, {
      signal: options.signal,
    });
  },

  getHost(hostId: string, signal?: AbortSignal): Promise<HostDetailResponse> {
    return apiRequest<HostDetailResponse>(`/api/v1/hosts/${encodeURIComponent(hostId)}`, {
      signal,
    });
  },

  updateHost(hostId: string, payload: HostUpdateRequest): Promise<HostDetailResponse> {
    return apiRequest<HostDetailResponse>(`/api/v1/hosts/${encodeURIComponent(hostId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  deleteHost(hostId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/hosts/${encodeURIComponent(hostId)}`, {
      method: "DELETE",
    });
  },

  listHostSnapshots(
    hostId: string,
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<SnapshotSummary>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    return apiRequest<PaginatedResponse<SnapshotSummary>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/snapshots?${params.toString()}`,
      { signal }
    );
  },

  listHostPackages(
    hostId: string,
    search?: string,
    limit = 100,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<PackageRecord>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    if (search) params.set("search", search);
    return apiRequest<PaginatedResponse<PackageRecord>>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/packages?${params.toString()}`,
      { signal }
    );
  },

  listSnapshotFindings(
    snapshotId: string,
    severity?: string,
    category?: string,
    limit = 100,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<FindingItem>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    if (severity) params.set("severity", severity);
    if (category) params.set("category", category);
    return apiRequest<PaginatedResponse<FindingItem>>(
      `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/findings?${params.toString()}`,
      { signal }
    );
  },

  getSnapshotDrift(snapshotId: string, signal?: AbortSignal): Promise<DriftResponse> {
    return apiRequest<DriftResponse>(
      `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/drift`,
      { signal }
    );
  },

  searchCves(query: string, signal?: AbortSignal): Promise<CveSearchResponse> {
    const params = new URLSearchParams({ q: query });
    return apiRequest<CveSearchResponse>(`/api/v1/cves/search?${params.toString()}`, { signal });
  },

  syncCveAdvisories(payload: CveSyncRequest): Promise<CveSyncResponse> {
    return apiRequest<CveSyncResponse>("/api/v1/cves/sync-feed", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  importBundle(file: File): Promise<SnapshotCreatedResponse> {
    const form = new FormData();
    form.append("file", file);
    return apiRequest<SnapshotCreatedResponse>("/api/v1/snapshots/import-bundle", {
      method: "POST",
      body: form,
      timeoutMs: UPLOAD_TIMEOUT_MS,
    });
  },

  importAgentless(payloadJson: string): Promise<SnapshotCreatedResponse> {
    return apiRequest<SnapshotCreatedResponse>("/api/v1/snapshots/import-agentless", {
      method: "POST",
      body: payloadJson,
    });
  },

  exportHostReport(hostId: string, format: "json" | "sarif"): Promise<Record<string, unknown>> {
    return apiRequest<Record<string, unknown>>(
      `/api/v1/reports/hosts/${encodeURIComponent(hostId)}?format=${format}`
    );
  },

  exportHostTextReport(hostId: string, format: "markdown" | "html"): Promise<string> {
    return apiTextRequest(
      `/api/v1/reports/hosts/${encodeURIComponent(hostId)}?format=${format}`
    );
  },

  importCveFeed(payload: CveFeedImportRequest): Promise<CveFeedImportResponse> {
    return apiRequest<CveFeedImportResponse>("/api/v1/cves/import-feed", {
      method: "POST",
      body: JSON.stringify(payload),
      timeoutMs: UPLOAD_TIMEOUT_MS,
    });
  },

  rescanFleetCves(): Promise<FleetRescanResponse> {
    return apiRequest<FleetRescanResponse>("/api/v1/cves/rescan-fleet", {
      method: "POST",
      timeoutMs: UPLOAD_TIMEOUT_MS,
    });
  },

  rescanFleetCvesAsync(): Promise<BackgroundJobItem> {
    return apiRequest<BackgroundJobItem>("/api/v1/cves/rescan-fleet?async_mode=true", {
      method: "POST",
    });
  },

  listAuditLogs(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<AuditLogItem>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    return apiRequest<PaginatedResponse<AuditLogItem>>(
      `/api/v1/audit/logs?${params.toString()}`,
      { signal }
    );
  },

  verifyWormAudit(): Promise<AuditVerifyResponse> {
    return apiRequest<AuditVerifyResponse>("/api/v1/audit/verify");
  },

  listPatchPlans(
    statusFilter?: string,
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<PatchPlanItem>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    if (statusFilter) params.set("status", statusFilter);
    return apiRequest<PaginatedResponse<PatchPlanItem>>(
      `/api/v1/patching/plans?${params.toString()}`,
      { signal }
    );
  },

  getPatchPlan(planId: string, signal?: AbortSignal): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(`/api/v1/patching/plans/${encodeURIComponent(planId)}`, {
      signal,
    });
  },

  createPatchPlan(payload: PatchPlanCreateRequest, idempotencyKey?: string): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>("/api/v1/patching/plans", {
      method: "POST",
      headers: { "Idempotency-Key": idempotencyKey ?? createIdempotencyKey() },
      body: JSON.stringify(payload),
    });
  },

  cancelPatchPlan(planId: string, rationale: string): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(
      `/api/v1/patching/plans/${encodeURIComponent(planId)}/cancel`,
      {
        method: "POST",
        body: JSON.stringify({ rationale }),
      }
    );
  },

  submitPatchDryRun(
    planId: string,
    outcomes: readonly DryRunOutcomeInput[]
  ): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(
      `/api/v1/patching/plans/${encodeURIComponent(planId)}/dry-run`,
      {
        method: "POST",
        body: JSON.stringify({ outcomes }),
      }
    );
  },

  decidePatchPlan(
    planId: string,
    decision: "approved" | "rejected",
    rationale: string,
    stepUpCode?: string
  ): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(
      `/api/v1/patching/plans/${encodeURIComponent(planId)}/decision`,
      {
        method: "POST",
        headers: stepUpHeaders(stepUpCode),
        body: JSON.stringify({ decision, rationale }),
      }
    );
  },

  startCanaryExecution(planId: string, stepUpCode?: string): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(
      `/api/v1/patching/plans/${encodeURIComponent(planId)}/execute`,
      {
        method: "POST",
        headers: stepUpHeaders(stepUpCode),
      }
    );
  },

  reportWaveHealth(planId: string, payload: WaveHealthReportInput): Promise<PatchPlanItem> {
    return apiRequest<PatchPlanItem>(
      `/api/v1/patching/plans/${encodeURIComponent(planId)}/wave-report`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  },

  listUsers(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<UserProfile>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<UserProfile>>(`/api/v1/users?${params.toString()}`, {
      signal,
    });
  },

  createUser(payload: UserCreateRequest): Promise<UserProfile> {
    return apiRequest<UserProfile>("/api/v1/users", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateUser(userId: string, payload: UserUpdateRequest): Promise<UserProfile> {
    return apiRequest<UserProfile>(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },

  resetUserPassword(userId: string, newPassword: string): Promise<UserProfile> {
    const payload: AdminResetPasswordRequest = { new_password: newPassword };
    return apiRequest<UserProfile>(
      `/api/v1/users/${encodeURIComponent(userId)}/reset-password`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    );
  },

  resetUserMfa(userId: string): Promise<UserProfile> {
    return apiRequest<UserProfile>(
      `/api/v1/users/${encodeURIComponent(userId)}/reset-mfa`,
      { method: "POST" }
    );
  },

  getVaultStatus(signal?: AbortSignal): Promise<VaultStatusResponse> {
    return apiRequest<VaultStatusResponse>("/api/v1/vault/status", { signal });
  },

  rotateVaultSecrets(stepUpCode?: string): Promise<VaultRotateResponse> {
    return apiRequest<VaultRotateResponse>("/api/v1/vault/rotate-secrets", {
      method: "POST",
      headers: stepUpHeaders(stepUpCode),
    });
  },

  listAlertWebhooks(
    limit = 50,
    offset = 0,
    options?: { readonly signal?: AbortSignal }
  ): Promise<PaginatedResponse<AlertWebhookItem>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<AlertWebhookItem>>(
      `/api/v1/alerts/webhooks?${params.toString()}`,
      { signal: options?.signal }
    );
  },

  createAlertWebhook(payload: AlertWebhookCreateRequest): Promise<AlertWebhookItem> {
    return apiRequest<AlertWebhookItem>("/api/v1/alerts/webhooks", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  updateAlertWebhook(
    webhookId: string,
    payload: AlertWebhookUpdateRequest
  ): Promise<AlertWebhookItem> {
    return apiRequest<AlertWebhookItem>(
      `/api/v1/alerts/webhooks/${encodeURIComponent(webhookId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      }
    );
  },

  deleteAlertWebhook(webhookId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/alerts/webhooks/${encodeURIComponent(webhookId)}`, {
      method: "DELETE",
    });
  },

  testAlertWebhook(webhookId: string): Promise<AlertDeliveryItem> {
    return apiRequest<AlertDeliveryItem>(
      `/api/v1/alerts/webhooks/${encodeURIComponent(webhookId)}/test`,
      { method: "POST" }
    );
  },

  listAlertDeliveries(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<AlertDeliveryItem>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<AlertDeliveryItem>>(
      `/api/v1/alerts/deliveries?${params.toString()}`,
      { signal }
    );
  },

  getOpsMetrics(signal?: AbortSignal): Promise<string> {
    return apiTextRequest("/api/v1/ops/metrics", { signal });
  },

  pruneExpiredAuthArtifacts(dryRun = false): Promise<MaintenancePruneResponse> {
    const suffix = dryRun ? "?dry_run=true" : "";
    return apiRequest<MaintenancePruneResponse>(`/api/v1/ops/maintenance/prune${suffix}`, {
      method: "POST",
    });
  },

  listOpsJobs(
    limit = 25,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<BackgroundJobItem>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<BackgroundJobItem>>(
      `/api/v1/ops/jobs?${params.toString()}`,
      { signal }
    );
  },

  getOpsJob(jobId: string, signal?: AbortSignal): Promise<BackgroundJobItem> {
    return apiRequest<BackgroundJobItem>(`/api/v1/ops/jobs/${encodeURIComponent(jobId)}`, {
      signal,
    });
  },

  revokeHostCredential(
    hostId: string,
    rationale: string
  ): Promise<HostCredentialRevokeResponse> {
    return apiRequest<HostCredentialRevokeResponse>(
      `/api/v1/hosts/${encodeURIComponent(hostId)}/revoke-credential`,
      {
        method: "POST",
        body: JSON.stringify({ rationale }),
      }
    );
  },

  listEnrollmentTokens(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<EnrollmentTokenListItem>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<EnrollmentTokenListItem>>(
      `/api/v1/enrollments/tokens?${params.toString()}`,
      { signal }
    );
  },

  createEnrollmentToken(
    payload: EnrollmentTokenCreateRequest
  ): Promise<EnrollmentTokenResponse> {
    return apiRequest<EnrollmentTokenResponse>("/api/v1/enrollments/tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  deleteEnrollmentToken(tokenId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/enrollments/tokens/${encodeURIComponent(tokenId)}`, {
      method: "DELETE",
    });
  },

  listToolBundles(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<ToolBundleListItem>> {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    return apiRequest<PaginatedResponse<ToolBundleListItem>>(
      `/api/v1/bundles?${params.toString()}`,
      { signal }
    );
  },

  updateToolBundle(
    bundleId: string,
    payload: ToolBundleUpdateRequest
  ): Promise<ToolBundleListItem> {
    return apiRequest<ToolBundleListItem>(
      `/api/v1/bundles/${encodeURIComponent(bundleId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      }
    );
  },

  downloadToolBundle(
    tool: string,
    version: string,
    arch?: string
  ): Promise<{ readonly blob: Blob; readonly sha256: string | null }> {
    const params = new URLSearchParams();
    if (arch) params.set("arch", arch);
    const qs = params.toString() ? `?${params.toString()}` : "";
    return apiBlobRequest(
      `/api/v1/bundles/${encodeURIComponent(tool)}/${encodeURIComponent(version)}/download${qs}`
    );
  },

  registerToolBundle(input: ToolBundleRegisterInput): Promise<ToolBundleManifestResponse> {
    const form = new FormData();
    form.append("tool_name", input.tool_name);
    form.append("version", input.version);
    form.append("arch", input.arch);
    form.append("file", input.file);
    if (input.signature_b64 && input.signature_b64.trim()) {
      form.append("signature_b64", input.signature_b64.trim());
    }
    return apiRequest<ToolBundleManifestResponse>("/api/v1/bundles/register", {
      method: "POST",
      body: form,
      timeoutMs: UPLOAD_TIMEOUT_MS,
    });
  },

  listEolCatalog(
    osFamily?: string,
    limit = 100,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResponse<EolCatalogItem>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    if (osFamily && osFamily.trim()) params.set("os_family", osFamily.trim().toLowerCase());
    return apiRequest<PaginatedResponse<EolCatalogItem>>(`/api/v1/eol?${params.toString()}`, {
      signal,
    });
  },

  importEolCatalog(payload: EolCatalogImportRequest): Promise<EolCatalogImportResponse> {
    return apiRequest<EolCatalogImportResponse>("/api/v1/eol/import", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  reevaluateFleetEol(): Promise<EolFleetReevaluateResponse> {
    return apiRequest<EolFleetReevaluateResponse>("/api/v1/eol/reevaluate-fleet", {
      method: "POST",
    });
  },
};
