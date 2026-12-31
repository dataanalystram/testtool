/** Pure keyboard helpers (unit-tested). Shortcut syntax: "e", "shift+d", "?", "g h" (sequence), "mod+k" (Ctrl or ⌘). */

export interface KeyLike {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

/** True when the key event comes from a place where typing must not trigger shortcuts. */
export function isTypingTarget(t: EventTarget | null): boolean {
  if (!t || typeof (t as HTMLElement).tagName !== "string") return false;
  const el = t as HTMLElement;
  const tag = el.tagName.toLowerCase();
  if (tag === "textarea" || tag === "select") return true;
  if (tag === "input") {
    const type = ((el as HTMLInputElement).type || "text").toLowerCase();
    return !["checkbox", "radio", "button", "submit", "reset", "range"].includes(type);
  }
  return el.isContentEditable === true;
}

/** Normalises one key press to the shortcut syntax ("mod+k", "shift+d", "?", "j"). */
export function chordOf(e: KeyLike): string {
  const k = e.key.length === 1 ? e.key.toLowerCase() : e.key.toLowerCase();
  const parts: string[] = [];
  if (e.ctrlKey || e.metaKey) parts.push("mod");
  if (e.altKey) parts.push("alt");
  // Shift is implied by printable symbols like "?"; only record it for letters.
  if (e.shiftKey && /^[a-z]$/.test(k)) parts.push("shift");
  parts.push(k);
  return parts.join("+");
}

/**
 * Matches a pressed chord against shortcut definitions, honouring two-key sequences ("g h").
 * Returns the matched shortcut, "pending" when the chord starts a sequence, or null.
 */
export function matchShortcut(pending: string | null, chord: string, shortcuts: string[]): string | "pending" | null {
  if (pending) {
    const seq = `${pending} ${chord}`;
    if (shortcuts.includes(seq)) return seq;
  }
  if (shortcuts.includes(chord)) return chord;
  if (shortcuts.some((s) => s.startsWith(`${chord} `))) return "pending";
  return null;
}

/** Human hint for a shortcut: "mod+k" -> "Ctrl K" (or "⌘ K" on Apple platforms), "g h" -> "G H". */
export function hintOf(shortcut: string, apple = false): string {
  return shortcut
    .split(" ")
    .map((chord) =>
      chord
        .split("+")
        .map((p) => (p === "mod" ? (apple ? "⌘" : "Ctrl") : p === "shift" ? "Shift" : p === "alt" ? (apple ? "⌥" : "Alt") : p === "escape" ? "Esc" : p === "enter" ? "Enter" : p.length === 1 ? p.toUpperCase() : p))
        .join(" "),
    )
    .join(" then ");
}

/** aria-keyshortcuts value for a single-chord shortcut ("mod+k" -> "Control+K Meta+K"). Sequences return undefined. */
export function ariaKeys(shortcut: string): string | undefined {
  if (shortcut.includes(" ")) return undefined;
  const parts = shortcut.split("+");
  const key = (parts.pop() ?? "").toUpperCase();
  const mods = parts.map((p) => (p === "shift" ? "Shift" : p === "alt" ? "Alt" : p));
  if (mods.includes("mod")) {
    const rest = mods.filter((m) => m !== "mod");
    return [["Control", ...rest, key].join("+"), ["Meta", ...rest, key].join("+")].join(" ");
  }
  return [...mods, key].join("+");
}
