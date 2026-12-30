import { ApiError, createApiClient } from "./client";

function fakeFetch(status: number, body: unknown) {
  return vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));
}

test("sends bearer token and request id, never a tenant header or cookies", async () => {
  const f = fakeFetch(200, { ok: true });
  const c = createApiClient({ baseUrl: "https://api.test/api/v1", getAccessToken: () => "tok", fetchImpl: f as unknown as typeof fetch });
  await expect(c.get("/connectors")).resolves.toEqual({ ok: true });
  const [url, init] = f.mock.calls[0]!;
  expect(url).toBe("https://api.test/api/v1/connectors");
  const h = init!.headers as Record<string, string>;
  expect(h.Authorization).toBe("Bearer tok");
  expect(h["X-Request-Id"]).toBeTruthy();
  expect(Object.keys(h).some((k) => k.toLowerCase().includes("tenant"))).toBe(false);
  expect(init!.credentials).toBe("omit");
});

test("omits Authorization when signed out", async () => {
  const f = fakeFetch(200, {});
  await createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: f as unknown as typeof fetch }).get("/x");
  expect((f.mock.calls[0]![1]!.headers as Record<string, string>).Authorization).toBeUndefined();
});

test("maps error bodies to ApiError", async () => {
  const f = fakeFetch(403, { code: "forbidden", message: "Denied by policy" });
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: f as unknown as typeof fetch });
  const err = await c.get("/x").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(403);
  expect((err as ApiError).message).toBe("Denied by policy");
});

test("rejects relative paths", async () => {
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: fakeFetch(200, {}) as unknown as typeof fetch });
  await expect(c.get("x")).rejects.toThrow();
});
