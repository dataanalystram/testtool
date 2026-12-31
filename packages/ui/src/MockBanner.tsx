/** Persistent, non-dismissible banner shown on every screen while dev-only MSW mocks are active. */
export function MockBanner() {
  return (
    <div className="ax-mock-banner" role="status" aria-live="polite" data-testid="mock-banner">
      <strong>MOCK DATA — not connected.</strong> Synthetic responses from a local mock server (VITE_AXIOM_MOCKS=1). Nothing on
      this screen comes from an Axiom backend.
    </div>
  );
}
