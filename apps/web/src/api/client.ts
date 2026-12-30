import type { ErrorResponse } from "./contract_shim";

export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    readonly status: number,
    readonly body: ErrorResponse | null,
    message: string,
  ) {
    super(message);
  }
}

export interface ApiClientOptions {
  baseUrl: string;
  getAccessToken: () => string | null;
  fetchImpl?: typeof fetch;
}

export interface ApiClient {
  get<T>(path: string, init?: { signal?: AbortSignal }): Promise<T>;
}

function newRequestId(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : String(Date.now());
}

/**
 * Minimal typed fetch client. The tenant is never sent by the browser: the API derives it from the
 * validated bearer token (tenant switcher is bound to token claims only).
 */
export function createApiClient({ baseUrl, getAccessToken, fetchImpl }: ApiClientOptions): ApiClient {
  const doFetch = fetchImpl ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
  return {
    async get<T>(path: string, init?: { signal?: AbortSignal }): Promise<T> {
      if (!path.startsWith("/")) throw new Error(`API path must start with '/': ${path}`);
      const headers: Record<string, string> = { Accept: "application/json", "X-Request-Id": newRequestId() };
      const token = getAccessToken();
      if (token) headers.Authorization = `Bearer ${token}`;
      const res = await doFetch(`${baseUrl}${path}`, { method: "GET", headers, credentials: "omit", signal: init?.signal });
      if (!res.ok) {
        let body: ErrorResponse | null = null;
        try {
          body = (await res.json()) as ErrorResponse;
        } catch {
          body = null;
        }
        throw new ApiError(res.status, body, body?.message ?? `HTTP ${res.status}`);
      }
      return (await res.json()) as T;
    },
  };
}
