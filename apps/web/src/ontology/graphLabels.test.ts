import { describe, expect, test } from "vitest";
import { defaultEdgeLabelMode, labelFontFor, MIN_SCREEN_LABEL_PX, provenanceLabel, shortLabel } from "./graphLabels";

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

describe("link labels and provenance", () => {
  test("small graphs label every link; busy graphs label only the selected object's links", () => {
    expect(defaultEdgeLabelMode(0)).toBe("all");
    expect(defaultEdgeLabelMode(6)).toBe("all");
    expect(defaultEdgeLabelMode(7)).toBe("selected");
    expect(defaultEdgeLabelMode(120)).toBe("selected");
  });
  test("provenance keys are shown as words, never raw keys", () => {
    expect(provenanceLabel("method")).toBe("Method");
    expect(provenanceLabel("recorded_at")).toBe("Recorded");
    expect(provenanceLabel("rule")).toBe("Rule");
    expect(provenanceLabel("match_score_basis")).toBe("Match score basis");
  });
});
