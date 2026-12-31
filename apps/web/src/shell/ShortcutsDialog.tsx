import { Dialog, Kbd } from "@axiom/ui";
import { useCommands } from "@/commands/CommandContext";
import { hintOf } from "@/commands/keys";
import { APPLE } from "./CommandPalette";

/** "?" — every shortcut currently available, grouped by section. */
export function ShortcutsDialog() {
  const { actions, helpOpen, setHelpOpen } = useCommands();
  const withKeys = [{ id: "palette", title: "Open command menu", section: "General", shortcut: "mod+k" }, { id: "help", title: "Show keyboard shortcuts", section: "General", shortcut: "?" }, ...actions.filter((a) => a.shortcut)];
  const sections = [...new Set(withKeys.map((a) => a.section))];
  return (
    <Dialog open={helpOpen} onClose={() => setHelpOpen(false)} label="Keyboard shortcuts" className="ax-dialog ax-shortcuts">
      {/* The list can scroll (many actions on Home): keyboard users must be able to reach it (WCAG 2.1.1). */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
      <div className="ax-shortcuts__inner" data-testid="shortcuts-dialog" role="region" aria-label="Keyboard shortcuts list" tabIndex={0}>
        <h2 className="ax-shortcuts__title">Keyboard shortcuts</h2>
        {sections.map((s) => (
          <section key={s} aria-label={s}>
            <h3 className="ax-shortcuts__section">{s}</h3>
            <dl className="ax-shortcuts__list">
              {withKeys
                .filter((a) => a.section === s)
                .map((a) => (
                  <div key={a.id} className="ax-shortcuts__row">
                    <dt>{a.title}</dt>
                    <dd>
                      <Kbd keys={hintOf(a.shortcut as string, APPLE).replace(/ then /g, " ")} />
                      <span className="ax-visually-hidden">{hintOf(a.shortcut as string, APPLE)}</span>
                    </dd>
                  </div>
                ))}
            </dl>
          </section>
        ))}
        <p className="ax-palette__hint">Shortcuts are ignored while you type in a field. Esc closes.</p>
      </div>
    </Dialog>
  );
}
