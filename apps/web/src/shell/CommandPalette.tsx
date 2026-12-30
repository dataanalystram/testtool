import { Dialog } from "@axiom/ui";
import { useEffect, useId, useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router";
import { searchModules } from "@/modules/registry";

/** ARIA 1.2 combobox + listbox inside a native modal dialog. Opens with Ctrl/⌘+K. */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listId = useId();
  const results = useMemo(() => searchModules(query), [query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
    }
  }, [open]);
  useEffect(() => setActive(0), [query]);

  const go = (i: number) => {
    const m = results[i];
    if (!m) return;
    onClose();
    void navigate(m.path);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, Math.max(results.length - 1, 0)));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(active);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} label="Command palette" className="ax-dialog ax-palette">
      <div className="ax-palette__inner">
        <label htmlFor={`${listId}-input`} className="ax-visually-hidden">
          Go to module
        </label>
        <input
          id={`${listId}-input`}
          className="ax-palette__input"
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={results[active] ? `${listId}-${results[active].id}` : undefined}
          placeholder="Go to module…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={onKeyDown}
          // Focus on open is the expected palette behaviour (WAI-ARIA dialog pattern).
          // eslint-disable-next-line jsx-a11y/no-autofocus
          autoFocus
        />
        <ul id={listId} role="listbox" aria-label="Modules" className="ax-palette__list">
          {results.map((m, i) => (
            <li
              key={m.id}
              id={`${listId}-${m.id}`}
              role="option"
              aria-selected={i === active}
              className={i === active ? "ax-palette__item is-active" : "ax-palette__item"}
              onMouseEnter={() => setActive(i)}
              onClick={() => go(i)}
              onKeyDown={() => undefined}
              tabIndex={-1}
            >
              <span className="ax-palette__title">{m.title}</span>
              <span className="ax-palette__group">{m.group}</span>
            </li>
          ))}
          {results.length === 0 && (
            <li role="option" aria-selected="false" aria-disabled="true" className="ax-palette__empty">
              No matching modules
            </li>
          )}
        </ul>
        <p className="ax-palette__hint">↑ ↓ to move · Enter to open · Esc to close</p>
      </div>
    </Dialog>
  );
}
