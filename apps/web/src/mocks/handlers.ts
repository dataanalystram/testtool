import { http, HttpResponse } from "msw";
import { PLANNED } from "@/api/endpoints";
import { approvals, catalogAssets, connectors, neighbourhood, ontologySchema } from "./data";

/** Dev-only MSW handlers for PLANNED paths. Every response carries `x-axiom-mock: 1`. */
export function handlers(apiBase: string) {
  const h = { "x-axiom-mock": "1" };
  const url = (p: string) => `${apiBase}${p}`;
  return [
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
