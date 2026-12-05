/**
 * Typed API client for MoonWitness v2.1 Activation endpoints.
 * Same-origin fetch with credentials, CSRF token handling, and typed error union.
 */

export type ApiErrorCode =
  | "SETUP_CLOSED"
  | "INVALID_TOKEN"
  | "TOKEN_EXPIRED"
  | "EMAIL_EXISTS"
  | "VALIDATION_FAILED"
  | "INVALID_CREDENTIALS"
  | "SETUP_REQUIRED"
  | "RID_BINDING_FAILED"
  | "UNAUTHORIZED"
  | "CSRF_INVALID"
  | "NAME_CONFLICT"
  | "IMAGE_PULL_FAILED"
  | "QUOTA_EXCEEDED"
  | "NOT_FOUND"
  | "INVALID_STATE"
  | "NO_PREVIOUS_DEPLOYMENT"
  | "UNKNOWN_ERROR";

export class ApiError extends Error {
  constructor(
    public readonly code: ApiErrorCode,
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** Extract CSRF token from cookie */
function getCsrfToken(): string | null {
  const match = document.cookie.match(/(?:^|;\s*)mw_csrf_token=([^;]+)/);
  return match ? match[1] : null;
}

/** Base fetch wrapper with credentials, CSRF, and error normalization */
async function fetchApi<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");

  // Attach CSRF token on mutating requests
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: "include", // send/receive cookies
    cache: "no-store",
  });

  // Handle non-JSON responses
  const contentType = res.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");

  if (!res.ok) {
    let code: ApiErrorCode = "UNKNOWN_ERROR";
    let message = `HTTP ${res.status} ${res.statusText}`;

    if (isJson) {
      try {
        const body = await res.json();
        if (body?.code && typeof body.code === "string") {
          code = body.code as ApiErrorCode;
        }
        if (body?.error && typeof body.error === "string") {
          message = body.error;
        }
      } catch {
        // ignore parse errors, use fallback
      }
    }

    throw new ApiError(code, res.status, message);
  }

  // 204 No Content
  if (res.status === 204) {
    return undefined as T;
  }

  if (!isJson) {
    throw new ApiError("UNKNOWN_ERROR", res.status, "Expected JSON response");
  }

  return res.json() as Promise<T>;
}

/** GET helper */
export function getApi<T>(path: string): Promise<T> {
  return fetchApi<T>(path, { method: "GET" });
}

/** POST helper */
export function postApi<T>(path: string, body: unknown, extraHeaders?: HeadersInit): Promise<T> {
  return fetchApi<T>(path, {
    method: "POST",
    body: JSON.stringify(body),
    headers: extraHeaders,
  });
}

/* ──────────────────────────────────────────────────────────────
 * Typed endpoint contracts (per activation-api-contract.md §2)
 * ────────────────────────────────────────────────────────────── */

export type AuthStatusResponse = {
  setupRequired: boolean;
  version: string;
  buildDate: string; // RFC3339
};

export type SetupRequest = {
  token: string; // 64 hex chars
  name: string; // 1..100
  email: string; // email format
  ridSubject?: string; // optional OIDC subject
  password?: string; // optional, min 12 chars
};

export type Viewer = {
  subject: string;
  tenantId: string;
  role: string;
  authClass: "setup" | "web_session";
};

export type SetupResponse = {
  viewer: Viewer;
  sessionCookie: string; // Set-Cookie header value
};

export type LoginRequest = {
  email: string;
  password: string;
  ridToken?: string;
};

export type LoginResponse = {
  viewer: Viewer;
  csrfToken: string; // value of mw_csrf_token cookie
};

export type StatusResponse = {
  app: {
    version: string;
    uptimeSeconds: number;
    database: string;
    docker: string;
  };
  activation: {
    v21Enabled: boolean;
    dynamicCaddyEnabled: boolean;
    mwuiEmbeddedEnabled: boolean;
  };
  setup: {
    completed: boolean;
    ownerEmail: string;
  };
};

export type App = {
  id: string;
  name: string;
  slug: string;
  status: "running" | "stopped" | "failed" | "deploying";
  image: string;
  port: number;
  minInstances: number;
  createdAt: string; // RFC3339
  updatedAt: string; // RFC3339
  customDomains: string[];
};

export type AppsResponse = {
  apps: App[];
};

export type DeployRequest = {
  name: string; // 1..63, DNS label
  slug: string; // 1..63, DNS label, unique per tenant
  image: string; // valid image ref
  port?: number; // 1..65535, default 8080
  env?: Record<string, string>;
  minInstances?: number; // 0..10, default 0
};

export type DeployResponse = {
  app: App;
  deploymentId: string;
  correlationId: string;
};

export type Domain = {
  id: string;
  appId: string;
  domain: string;
  status: "pending" | "verifying" | "verified" | "failed" | "expired";
  verificationMethod: "dns" | "http" | "email";
  verifiedAt: string | null; // RFC3339
  expiresAt: string | null; // RFC3339
};

export type DomainsResponse = {
  domains: Domain[];
};

export type HealthResponse = {
  status: "healthy" | "degraded" | "unhealthy";
  checks: {
    database: "ok" | "fail";
    docker: "ok" | "fail";
    caddyReconcile: "ok" | "stale" | "fail";
  };
  timestamp: string; // RFC3339
};

export type RollbackRequest = {
  appId: string;
  deploymentId?: string; // omit = previous
};

export type RollbackResponse = {
  app: App;
  deploymentId: string;
  correlationId: string;
};

/* ──────────────────────────────────────────────────────────────
 * Endpoint methods
 * ────────────────────────────────────────────────────────────── */

export const api = {
  // Public endpoints (no session required)
  authStatus: () => getApi<AuthStatusResponse>("/api/auth/status"),
  setup: (body: SetupRequest) => postApi<SetupResponse>("/api/auth/setup", body, {
    "X-MW-Setup-Token": body.token,
  }),
  login: (body: LoginRequest) => postApi<LoginResponse>("/api/auth/login", body),
  health: () => getApi<HealthResponse>("/api/health"),

  // Protected endpoints (require web_session + CSRF on mutations)
  logout: () => postApi<void>("/api/auth/logout", {}),
  status: () => getApi<StatusResponse>("/api/status"),
  apps: () => getApi<AppsResponse>("/api/apps"),
  deploy: (body: DeployRequest) => postApi<DeployResponse>("/api/apps", body),
  domains: () => getApi<DomainsResponse>("/api/domains"),
  rollback: (body: RollbackRequest) => postApi<RollbackResponse>("/api/rollback", body),

  // Export error class for consumers
  ApiError,
};