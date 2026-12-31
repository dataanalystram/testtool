import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { chordOf, isTypingTarget, matchShortcut } from "./keys";

/** One action reachable from the command menu and, optionally, a keyboard shortcut. */
export interface Action {
  id: string;
  title: string;
  /** Section in the command menu, e.g. "Feed", "Navigation", "View". */
  section: string;
  /** Shortcut in keys.ts syntax ("e", "g h", "mod+k", "?"). */
  shortcut?: string;
  keywords?: string[];
  run: () => void;
  /** When set the action is shown disabled with this reason (honest, never silently hidden). */
  disabledReason?: string;
}

interface CommandState {
  actions: Action[];
  register: (owner: string, actions: Action[]) => void;
  unregister: (owner: string) => void;
  paletteOpen: boolean;
  setPaletteOpen: (v: boolean) => void;
  helpOpen: boolean;
  setHelpOpen: (v: boolean) => void;
}

const Ctx = createContext<CommandState | null>(null);

/**
 * Keyboard-first command layer: every action registered here is listed in the Cmd/Ctrl+K menu with its
 * shortcut hint, and single-key shortcuts fire when focus is not in a text field or a modal.
 */
export function CommandProvider({ children }: { children: ReactNode }) {
  const [owners, setOwners] = useState<Record<string, Action[]>>({});
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const pending = useRef<{ chord: string; at: number } | null>(null);

  const register = useCallback((owner: string, actions: Action[]) => setOwners((o) => ({ ...o, [owner]: actions })), []);
  const unregister = useCallback(
    (owner: string) =>
      setOwners((o) => {
        const { [owner]: _drop, ...rest } = o;
        return rest;
      }),
    [],
  );
  const actions = useMemo(() => Object.values(owners).flat(), [owners]);

  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const modalOpen = paletteOpen || helpOpen;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const chord = chordOf(e);
      if (chord === "mod+k") {
        e.preventDefault();
        setHelpOpen(false);
        setPaletteOpen(true);
        return;
      }
      if (modalOpen || e.defaultPrevented || isTypingTarget(e.target)) return;
      if (document.querySelector("dialog[open], [role='menu']")) return;
      if (chord === "?") {
        e.preventDefault();
        setHelpOpen(true);
        return;
      }
      const list = actionsRef.current.filter((a) => a.shortcut && !a.disabledReason);
      const now = Date.now();
      const prev = pending.current && now - pending.current.at < 1200 ? pending.current.chord : null;
      const m = matchShortcut(prev, chord, list.map((a) => a.shortcut as string));
      if (m === "pending") {
        pending.current = { chord, at: now };
        return;
      }
      pending.current = null;
      if (!m) return;
      const action = list.find((a) => a.shortcut === m);
      if (action) {
        e.preventDefault();
        action.run();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modalOpen]);

  const value = useMemo<CommandState>(
    () => ({ actions, register, unregister, paletteOpen, setPaletteOpen, helpOpen, setHelpOpen }),
    [actions, register, unregister, paletteOpen, helpOpen],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useCommands(): CommandState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useCommands must be used inside CommandProvider");
  return v;
}

/** Registers actions while the calling component is mounted. Pass a memoised array. */
export function useActions(owner: string, actions: Action[]): void {
  const { register, unregister } = useCommands();
  useEffect(() => {
    register(owner, actions);
  }, [owner, actions, register]);
  useEffect(() => () => unregister(owner), [owner, unregister]);
}
