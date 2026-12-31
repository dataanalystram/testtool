import { describe, expect, test } from "vitest";
import type { LineageResponse } from "@/api/catalog";
import { emptyLineage, levelText, lineageFrontier, mergeLineage, signedLevels } from "./lineageModel";

const e = (id: string, source: string, target: string) => ({ id, source, target, level: "table" as const, process: null, transformation: null });
const n = (id: string, hop: number) => ({ id, hop, name: id, asset_type: "table", qualified_name: `x.${id}` });

describe("lineage model", () => {
  test("levels are signed by direction: upstream negative, downstream positive", () => {
    const l = signedLevels("v", [e("1", "a", "v"), e("2", "b", "v"), e("3", "v", "d"), e("4", "d", "dd")]);
    expect(l.get("a")).toBe(-1);
    expect(l.get("b")).toBe(-1);
    expect(l.get("d")).toBe(1);
    expect(l.get("dd")).toBe(2);
  });

  test("merge keeps only what the API returned; edges to absent (hidden) nodes are dropped", () => {
    const r: LineageResponse = { nodes: [n("v", 0), n("a", 1)], edges: [e("1", "a", "v"), e("x", "hidden", "v")], depth_reached: 1, truncated: false };
    const s = mergeLineage(emptyLineage("v"), "v", r);
    expect([...s.nodes.keys()].sort()).toEqual(["a", "v"]);
    expect([...s.edges.keys()]).toEqual(["1"]);
    expect(s.expanded.has("v")).toBe(true);
    expect(lineageFrontier(s)).toEqual(["a"]);
  });

  test("level text", () => {
    expect(levelText(0)).toBe("focus");
    expect(levelText(-2)).toBe("2 upstream");
    expect(levelText(1)).toBe("1 downstream");
  });
});
