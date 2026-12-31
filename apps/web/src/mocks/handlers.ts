import { http, HttpResponse } from "msw";
import { PLANNED, REAL } from "@/api/endpoints";
import { approvals, catalogAssets, connectors, neighbourhood, ontologySchema } from "./data";
import { linkables, seedFeed } from "./feed";

/** Dev-only MSW handlers for PLANNED paths. Every response carries `x-axiom-mock: 1`. */
export function handlers(apiBase: string) {
  const h = { "x-axiom-mock": "1" };
  const url = (p: string) => `${apiBase}${p}`;
  const feed = seedFeed();
  const close = (id: string, status: "done" | "reminded") => {
    const item = feed.find((i) => i.id === id);
    if (!item) return HttpResponse.json({ type: "about:blank", title: "Not Found", status: 404, code: "not_found" }, { status: 404, headers: { ...h, "content-type": "application/problem+json" } });
    item.status = status;
    return new HttpResponse(null, { status: 204, headers: h });
  };
  return [
    http.get(url(REAL.feed), () => HttpResponse.json({ items: feed, next_cursor: null }, { headers: h })),
    http.post(url("/feed/:id/done"), ({ params }) => close(String(params.id), "done")),
    http.post(url("/feed/:id/remind"), ({ params }) => close(String(params.id), "reminded")),
    http.get(url(PLANNED.linkables), () => HttpResponse.json(linkables, { headers: h })),
    http.get(url(PLANNED.connectors), () => HttpResponse.json(connectors, { headers: h })),
    http.get(url(PLANNED.approvals), () => HttpResponse.json(approvals, { headers: h })),
    http.get(url(PLANNED.catalogAssets), () => HttpResponse.json(catalogAssets, { headers: h })),
    http.get(url(PLANNED.ontologySchema), () => HttpResponse.json(ontologySchema, { headers: h })),
    http.get(url("/graph/entities/:id/neighbourhood"), ({ params }) =>
      params.id === "customer-1"
        ? HttpResponse.json(neighbourhood, { headers: h })
        : HttpResponse.json(
            { type: "about:blank", title: "Not Found", status: 404, code: "not_found", detail: "No synthetic entity with that id" },
            { status: 404, headers: { ...h, "content-type": "application/problem+json" } },
          ),
    ),
  ];
}
