export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="ax-spinner" role="status">
      <span className="ax-spinner__dot" aria-hidden="true" />
      <span>{label}…</span>
    </div>
  );
}
