import type { FeedItem, LinkRef } from "@/api/views";
import { counts, filterLinkables, linkRoute, mentionQuery, moveIndex, nextAfterRemoval, splitMentions, visibleItems } from "./feedLogic";

const item = (id: string, signal: boolean, tags: string[] = [], status: FeedItem["status"] = "open"): FeedItem => ({
  id, kind: "risk", title: id, summary: "", signal, tags, source: "s", created_at: "t", status, links: [],
});
const items = [item("a", true, ["finance"]), item("b", true), item("c", false, ["finance"]), item("d", true, [], "done")];

test("signal/noise tabs, tag filter and counts ignore closed items", () => {
  expect(visibleItems(items, "signal", null).map((i) => i.id)).toEqual(["a", "b"]);
  expect(visibleItems(items, "noise", null).map((i) => i.id)).toEqual(["c"]);
  expect(visibleItems(items, "signal", "finance").map((i) => i.id)).toEqual(["a"]);
  expect(counts(items)).toEqual({ signal: 2, noise: 1 });
});

test("j/k movement clamps and selection follows removal", () => {
  expect(moveIndex(-1, 1, 3)).toBe(0);
  expect(moveIndex(2, 1, 3)).toBe(2);
  expect(moveIndex(0, -1, 3)).toBe(0);
  expect(moveIndex(0, 1, 0)).toBe(-1);
  const list = visibleItems(items, "signal", null);
  expect(nextAfterRemoval(list, 0)).toBe("b");
  expect(nextAfterRemoval(list, 1)).toBe("a");
  expect(nextAfterRemoval([list[0] as FeedItem], 0)).toBeNull();
});

const L: LinkRef[] = [
  { kind: "entity", id: "e1", label: "Customer A", preview: "p" },
  { kind: "evidence", id: "ev1", label: "Invoice ageing", preview: "p" },
];

test("@-mention query detection and filtering", () => {
  expect(mentionQuery("see @Cus", 8)).toEqual({ start: 4, query: "Cus" });
  expect(mentionQuery("@", 1)).toEqual({ start: 0, query: "" });
  expect(mentionQuery("mail@x", 6)).toBeNull();
  expect(filterLinkables(L, "inv").map((l) => l.id)).toEqual(["ev1"]);
  expect(filterLinkables(L, "entity").map((l) => l.id)).toEqual(["e1"]);
});

test("notes render mentions as links; routes are per kind", () => {
  expect(splitMentions("ask @Customer A about @Invoice ageing.", L)).toEqual(["ask ", L[0], " about ", L[1], "."]);
  expect(splitMentions("plain", L)).toEqual(["plain"]);
  expect(linkRoute({ kind: "evidence", id: "ev 1" })).toBe("/trust/evidence?ref=ev%201");
});
