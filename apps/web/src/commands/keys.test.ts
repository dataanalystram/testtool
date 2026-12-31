import { ariaKeys, chordOf, hintOf, isTypingTarget, matchShortcut } from "./keys";

const k = (key: string, o: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean; shiftKey: boolean }> = {}) => ({ key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...o });

test("chords", () => {
  expect(chordOf(k("j"))).toBe("j");
  expect(chordOf(k("K", { ctrlKey: true }))).toBe("mod+k");
  expect(chordOf(k("k", { metaKey: true }))).toBe("mod+k");
  expect(chordOf(k("?", { shiftKey: true }))).toBe("?");
  expect(chordOf(k("D", { shiftKey: true }))).toBe("shift+d");
});

test("sequences and single keys", () => {
  const s = ["e", "g h", "g a", "mod+k"];
  expect(matchShortcut(null, "e", s)).toBe("e");
  expect(matchShortcut(null, "g", s)).toBe("pending");
  expect(matchShortcut("g", "h", s)).toBe("g h");
  expect(matchShortcut("g", "x", s)).toBeNull();
  expect(matchShortcut(null, "z", s)).toBeNull();
});

test("hints and aria-keyshortcuts", () => {
  expect(hintOf("mod+k")).toBe("Ctrl K");
  expect(hintOf("mod+k", true)).toBe("⌘ K");
  expect(hintOf("g h")).toBe("G then H");
  expect(ariaKeys("mod+k")).toBe("Control+K Meta+K");
  expect(ariaKeys("e")).toBe("E");
  expect(ariaKeys("g h")).toBeUndefined();
});

test("typing targets suppress shortcuts", () => {
  expect(isTypingTarget(document.createElement("input"))).toBe(true);
  expect(isTypingTarget(document.createElement("textarea"))).toBe(true);
  const cb = document.createElement("input");
  cb.type = "checkbox";
  expect(isTypingTarget(cb)).toBe(false);
  expect(isTypingTarget(document.createElement("div"))).toBe(false);
  expect(isTypingTarget(null)).toBe(false);
});
