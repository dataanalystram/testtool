import type { ReactNode } from "react";

export interface BackendPendingProps {
  /** Module name, e.g. "Data Catalog". */
  module: string;
  /** Owning workstream, e.g. "E (M3 Catalog and Governance)". */
  workstream: string;
  /** Versioned contract path the screen will call once published, if known. */
  contract?: string;
  children?: ReactNode;
}

/** Honest empty state for a module whose backend API does not exist yet. Renders no fabricated data. */
export function BackendPending({ module, workstream, contract, children }: BackendPendingProps) {
  return (
    <section className="ax-pending" aria-labelledby="pending-title" data-testid="backend-pending">
      <h2 id="pending-title" className="ax-pending__title">
        Not available yet
      </h2>
      <p>
        {module} is not connected to a backend service yet, so it shows no data and none of its actions are offered.
      </p>
      <dl className="ax-pending__facts">
        <dt>Owning workstream</dt>
        <dd>{workstream}</dd>
        {contract && (
          <>
            <dt>Planned API</dt>
            <dd>
              <code>{contract}</code>
            </dd>
          </>
        )}
      </dl>
      {children}
    </section>
  );
}
