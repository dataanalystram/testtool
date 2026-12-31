import { ApiError, createApiClient } from "./client";

function fakeFetch(status: number, body: unknown, contentType = "application/json") {
  return vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify(body), { status, headers: { "content-type": contentType } }));
}
const ids = () => {
  let n = 0;
  return () => `id-${++n}`;
};

test("GET sends api version, request id and bearer; never a tenant header or cookies", async () => {
  const f = fakeFetch(200, { ok: true });
  const c = createApiClient({ baseUrl: "https://api.test/api/v1", getAccessToken: () => "tok", fetchImpl: f as unknown as typeof fetch, newId: ids() });
  await expect(c.get("/connectors")).resolves.toEqual({ ok: true });
  const [url, init] = f.mock.calls[0]!;
  expect(url).toBe("https://api.test/api/v1/connectors");
  const h = init!.headers as Record<string, string>;
  expect(h["x-axiom-api-version"]).toBe("1");
  expect(h["x-request-id"]).toBe("id-1");
  expect(h.authorization).toBe("Bearer tok");
  expect(h["idempotency-key"]).toBeUndefined();
  expect(Object.keys(h).some((k) => k.toLowerCase().includes("tenant"))).toBe(false);
  expect(init!.credentials).toBe("omit");
});

test("POST carries an idempotency-key (supplied or generated)", async () => {
  const f = fakeFetch(200, {});
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: f as unknown as typeof fetch, newId: ids() });
  await c.post("/x", { a: 1 }, { idempotencyKey: "k-1" });
  await c.post("/x", { a: 1 });
  expect((f.mock.calls[0]![1]!.headers as Record<string, string>)["idempotency-key"]).toBe("k-1");
  expect((f.mock.calls[1]![1]!.headers as Record<string, string>)["idempotency-key"]).toMatch(/^id-/);
  expect(f.mock.calls[0]![1]!.body).toBe('{"a":1}');
});

test("omits authorization when signed out", async () => {
  const f = fakeFetch(200, {});
  await createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: f as unknown as typeof fetch }).get("/x");
  expect((f.mock.calls[0]![1]!.headers as Record<string, string>).authorization).toBeUndefined();
});

test("maps RFC 9457 problem+json to ApiError", async () => {
  const f = fakeFetch(403, { type: "about:blank", title: "Forbidden", status: 403, code: "forbidden", detail: "Denied by policy" }, "application/problem+json");
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: f as unknown as typeof fetch, newId: ids() });
  const err = await c.get("/x").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(403);
  expect((err as ApiError).code).toBe("forbidden");
  expect((err as ApiError).message).toBe("Denied by policy");
  expect((err as ApiError).requestId).toBe("id-1");
});

test("non-problem error bodies are not trusted as problems", async () => {
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: fakeFetch(500, { message: "x" }) as unknown as typeof fetch });
  const err = (await c.get("/x").catch((e: unknown) => e)) as ApiError;
  expect(err.problem).toBeNull();
  expect(err.message).toBe("HTTP 500");
});

test("rejects relative paths", async () => {
  const c = createApiClient({ baseUrl: "", getAccessToken: () => null, fetchImpl: fakeFetch(200, {}) as unknown as typeof fetch });
  await expect(c.get("x")).rejects.toThrow();
});
