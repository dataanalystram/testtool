/** Keyboard shortcut hint, e.g. <Kbd keys="Ctrl K" />. Purely visual: shortcuts are also exposed via aria-keyshortcuts. */
export function Kbd({ keys, className }: { keys: string; className?: string }) {
  return (
    <span className={className ?? "ax-kbd-group"} aria-hidden="true">
      {keys.split(" ").map((k, i) => (
        <kbd key={`${k}-${i}`} className="ax-kbd">
          {k}
        </kbd>
      ))}
    </span>
  );
}
