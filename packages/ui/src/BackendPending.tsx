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
        Not yet available — backend pending (workstream {workstream})
      </h2>
      <p>
        {module} has no Axiom backend API to call yet, so this screen shows no data. It will connect once the owning
        workstream publishes its versioned API contract.
      </p>
      {contract && (
        <p>
          Planned contract: <code>{contract}</code>
        </p>
      )}
      {children}
    </section>
  );
}
