import { describe, expect, test } from "vitest";
import { labelFontFor, MIN_SCREEN_LABEL_PX, shortLabel } from "./graphLabels";

describe("graph labels", () => {
  test("short labels are kept, long ones truncated with an ellipsis", () => {
    expect(shortLabel("Customer N")).toBe("Customer N");
    const s = shortLabel("Customer November data migration (synthetic)");
    expect(Array.from(s)).toHaveLength(22);
    expect(s.endsWith("…")).toBe(true);
  });
  test("on-screen size never drops below the minimum at fit zoom", () => {
    for (const z of [0.35, 0.5, 0.7, 0.85, 1, 1.5, 2.5]) {
      const px = labelFontFor(z) * z;
      expect(px).toBeGreaterThanOrEqual(Math.min(MIN_SCREEN_LABEL_PX, 32 * z) - 1e-9);
    }
    expect(labelFontFor(1)).toBe(13);
    expect(labelFontFor(0.5)).toBe(22);
    expect(labelFontFor(Number.NaN)).toBe(13);
  });
});
