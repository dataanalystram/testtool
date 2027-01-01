import {
  API_VERSION,
  API_VERSION_HEADER,
  IDEMPOTENCY_KEY_HEADER,
  isProblem,
  PROBLEM_JSON_CONTENT_TYPE,
  REQUEST_ID_HEADER,
  type ErrorResponse,
} from "./contracts";

/** An RFC 9457 problem (application/problem+json) or a transport-level failure. */
export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    readonly status: number,
    readonly problem: ErrorResponse | null,
    readonly requestId: string,
    message: string,
  ) {
    super(message);
  }
  get code(): string | null {
    return this.problem?.code ?? null;
  }
}

export interface ApiClientOptions {
  baseUrl: string;
  getAccessToken: () => string | null;
  fetchImpl?: typeof fetch;
  newId?: () => string;
}

export interface ApiClient {
  get<T>(path: string, init?: { signal?: AbortSignal }): Promise<T>;
  /** GET that also returns the response's x-request-id (correlation id shown to users and support). */
  getWithMeta<T>(path: string, init?: { signal?: AbortSignal }): Promise<{ data: T; requestId: string }>;
  /** Mutations always carry an idempotency-key (generated when not supplied). */
  post<T>(path: string, body: unknown, init?: { signal?: AbortSignal; idempotencyKey?: string }): Promise<T>;
  /** PUT (idempotent replace / edit); carries an idempotency-key like every mutation. */
  put<T>(path: string, body: unknown, init?: { signal?: AbortSignal; idempotencyKey?: string }): Promise<T>;
  /** DELETE (no body); carries an idempotency-key like every mutation. */
  del<T = void>(path: string, init?: { signal?: AbortSignal; idempotencyKey?: string }): Promise<T>;
  /** POST with a raw text body and explicit content type (e.g. application/yaml metric definitions). */
  postText<T>(path: string, body: string, contentType: string, init?: { signal?: AbortSignal }): Promise<T>;
}

/**
 * crates/api on main (before the problem+json migration) answers `{"error": {code, message, correlation_id}}`.
 * Map it to the same ErrorResponse shape so views show one error format either way.
 */
export function legacyProblem(v: unknown, status: number): ErrorResponse | null {
  if (!v || typeof v !== "object") return null;
  const e = (v as { error?: unknown }).error;
  if (!e || typeof e !== "object") return null;
  const o = e as Record<string, unknown>;
  if (typeof o.code !== "string") return null;
  const message = typeof o.message === "string" ? o.message : o.code;
  return { code: o.code, title: message, detail: message, status, correlation_id: typeof o.correlation_id === "string" ? o.correlation_id : null };
}

function defaultId(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/**
 * Typed fetch client following CONTRACTS.md API conventions: x-axiom-api-version: 1, x-request-id on
 * every call, idempotency-key on mutations, problem+json errors. The tenant is never sent by the
 * browser: the API derives it from the validated bearer token.
 */
export function createApiClient({ baseUrl, getAccessToken, fetchImpl, newId = defaultId }: ApiClientOptions): ApiClient {
  const doFetch = fetchImpl ?? ((...a: Parameters<typeof fetch>) => fetch(...a));

  type Method = "GET" | "POST" | "PUT" | "DELETE";
  async function send<T>(method: Method, path: string, body: unknown, signal?: AbortSignal, idempotencyKey?: string, contentType?: string): Promise<T> {
    return (await sendMeta<T>(method, path, body, signal, idempotencyKey, contentType)).data;
  }

  async function sendMeta<T>(
    method: Method,
    path: string,
    body: unknown,
    signal?: AbortSignal,
    idempotencyKey?: string,
    contentType?: string,
  ): Promise<{ data: T; requestId: string }> {
    if (!path.startsWith("/")) throw new Error(`API path must start with '/': ${path}`);
    const requestId = newId();
    const headers: Record<string, string> = {
      accept: `application/json, ${PROBLEM_JSON_CONTENT_TYPE}`,
      [API_VERSION_HEADER]: API_VERSION,
      [REQUEST_ID_HEADER]: requestId,
    };
    const token = getAccessToken();
    if (token) headers.authorization = `Bearer ${token}`;
    const hasBody = method === "POST" || method === "PUT";
    if (method !== "GET") headers[IDEMPOTENCY_KEY_HEADER] = idempotencyKey ?? newId();
    if (hasBody) headers["content-type"] = contentType ?? "application/json";
    const res = await doFetch(`${baseUrl}${path}`, {
      method,
      headers,
      credentials: "omit",
      signal,
      body: !hasBody ? undefined : contentType ? String(body) : JSON.stringify(body),
    });
    const rid = res.headers.get(REQUEST_ID_HEADER) ?? requestId;
    if (!res.ok) {
      let problem: ErrorResponse | null = null;
      try {
        const parsed: unknown = await res.json();
        problem = isProblem(parsed) ? parsed : legacyProblem(parsed, res.status);
      } catch {
        problem = null;
      }
      throw new ApiError(res.status, problem, rid, problem ? (problem.detail ?? problem.title) : `HTTP ${res.status}`);
    }
    if (res.status === 204) return { data: undefined as T, requestId: rid };
    return { data: (await res.json()) as T, requestId: rid };
  }

  return {
    get: (path, init) => send("GET", path, undefined, init?.signal),
    getWithMeta: (path, init) => sendMeta("GET", path, undefined, init?.signal),
    post: (path, body, init) => send("POST", path, body, init?.signal, init?.idempotencyKey),
    put: (path, body, init) => send("PUT", path, body, init?.signal, init?.idempotencyKey),
    del: (path, init) => send("DELETE", path, undefined, init?.signal, init?.idempotencyKey),
    postText: (path, body, contentType, init) => send("POST", path, body, init?.signal, undefined, contentType),
  };
}
