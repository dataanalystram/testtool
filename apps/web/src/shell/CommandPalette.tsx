import { Dialog, Kbd } from "@axiom/ui";
import { useEffect, useId, useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router";
import { useCommands, type Action } from "@/commands/CommandContext";
import { hintOf } from "@/commands/keys";
import { searchModules } from "@/modules/registry";

interface Entry {
  id: string;
  title: string;
  section: string;
  hint?: string;
  disabledReason?: string;
  run: () => void;
}

export const APPLE = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);

function matches(a: Action, q: string): boolean {
  return [a.title, a.section, ...(a.keywords ?? [])].some((s) => s.toLowerCase().includes(q));
}

/**
 * Cmd/Ctrl+K command menu: every registered action (with its shortcut hint) plus every module.
 * ARIA 1.2 combobox + listbox inside a native modal dialog.
 */
export function CommandPalette() {
  const { actions, paletteOpen: open, setPaletteOpen } = useCommands();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listId = useId();
  const onClose = () => setPaletteOpen(false);

  const entries = useMemo<Entry[]>(() => {
    const q = query.trim().toLowerCase();
    const acts = actions.filter((a) => !q || matches(a, q)).map((a) => ({ id: `a-${a.id}`, title: a.title, section: a.section, hint: a.shortcut ? hintOf(a.shortcut, APPLE) : undefined, disabledReason: a.disabledReason, run: a.run }));
    const mods = searchModules(query).map((m) => ({ id: `m-${m.id}`, title: m.title, section: `Go to · ${m.group}`, run: () => void navigate(m.path) }));
    return [...acts, ...mods];
  }, [actions, query, navigate]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
    }
  }, [open]);
  useEffect(() => setActive(0), [query]);

  const go = (i: number) => {
    const e = entries[i];
    if (!e || e.disabledReason) return;
    onClose();
    e.run();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, Math.max(entries.length - 1, 0)));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(active);
    }
  };

  const optionId = (e: Entry) => `${listId}-${e.id}`;

  return (
    <Dialog open={open} onClose={onClose} label="Command menu" className="ax-dialog ax-palette">
      <div className="ax-palette__inner">
        <label htmlFor={`${listId}-input`} className="ax-visually-hidden">
          Search actions and modules
        </label>
        <input
          id={`${listId}-input`}
          className="ax-palette__input"
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={entries[active] ? optionId(entries[active]) : undefined}
          placeholder="Type a command or search…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={onKeyDown}
          // Focus on open is the expected palette behaviour (WAI-ARIA dialog pattern).
          // eslint-disable-next-line jsx-a11y/no-autofocus
          autoFocus
        />
        <ul id={listId} role="listbox" aria-label="Actions and modules" className="ax-palette__list">
          {entries.map((e, i) => (
            <li
              key={e.id}
              id={optionId(e)}
              role="option"
              aria-selected={i === active}
              aria-disabled={e.disabledReason ? true : undefined}
              className={i === active ? "ax-palette__item is-active" : "ax-palette__item"}
              onMouseEnter={() => setActive(i)}
              onClick={() => go(i)}
              onKeyDown={() => undefined}
              tabIndex={-1}
            >
              <span className="ax-palette__main">
                <span className="ax-palette__title">{e.title}</span>
                {e.disabledReason && <span className="ax-palette__why">{e.disabledReason}</span>}
              </span>
              <span className="ax-palette__meta">
                <span className="ax-palette__group">{e.section}</span>
                {e.hint && <Kbd keys={e.hint.replace(/ then /g, " ")} />}
              </span>
            </li>
          ))}
          {entries.length === 0 && (
            <li role="option" aria-selected="false" aria-disabled="true" className="ax-palette__empty">
              No matching actions or modules
            </li>
          )}
        </ul>
        <p className="ax-palette__hint">↑ ↓ to move · Enter to run · Esc to close · ? for all shortcuts</p>
      </div>
    </Dialog>
  );
}
