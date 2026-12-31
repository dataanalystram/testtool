import { Badge, Card, PageHeader } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useParams } from "react-router";
import { useOntologyApi } from "@/api/ontology";
import { ApiProblem, Loading } from "./common";

/** Source evidence record (GET /v1/evidence/{id}): where a fact came from, captured when, with its content hash. */
export function EvidenceView() {
  const { id = "" } = useParams();
  const api = useOntologyApi();
  const q = useQuery({ queryKey: ["ontology", "evidence", id], queryFn: ({ signal }) => api.evidence(id, signal), retry: false });
  return (
    <div className="ax-stack" data-testid="evidence-view" data-real="true">
      <PageHeader title="Source evidence" description="The source record an ontology fact was built from, as captured at sync time." />
      {q.isLoading && <Loading label="Loading evidence" />}
      {q.error ? <ApiProblem error={q.error} what="Evidence" /> : null}
      {q.data && (
        <Card
          title={`${q.data.source_system} · ${q.data.source_object}`}
          actions={
            <span className="ax-inline">
              {q.data.synthetic && <Badge tone="warning">Synthetic</Badge>}
              <Badge>{q.data.classification}</Badge>
            </span>
          }
        >
          <dl className="ax-dl" data-testid="evidence-fields">
            <div className="ax-dl__row">
              <dt>Source system</dt>
              <dd>
                <code>{q.data.source_system}</code>
              </dd>
            </div>
            <div className="ax-dl__row">
              <dt>Source object</dt>
              <dd>{q.data.source_object}</dd>
            </div>
            <div className="ax-dl__row">
              <dt>Source record id</dt>
              <dd>
                <code data-testid="evidence-source-id">{q.data.source_id}</code>
              </dd>
            </div>
            <div className="ax-dl__row">
              <dt>Captured</dt>
              <dd>{new Date(q.data.captured_at).toISOString().replace("T", " ").slice(0, 16)} UTC</dd>
            </div>
            <div className="ax-dl__row">
              <dt>Content SHA-256</dt>
              <dd>
                <code>{q.data.content_sha256}</code>
              </dd>
            </div>
            <div className="ax-dl__row">
              <dt>Markings</dt>
              <dd>{q.data.markings.length ? q.data.markings.join(", ") : "none"}</dd>
            </div>
          </dl>
          <h3 className="ax-h3">Excerpt</h3>
          {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
          <pre className="ax-pre" tabIndex={0} aria-label="Evidence excerpt (JSON)">
            {JSON.stringify(q.data.excerpt, null, 2)}
          </pre>
        </Card>
      )}
    </div>
  );
}
