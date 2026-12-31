import { diffRows, isOpen, parseParams } from "./diffModel";

test("modify edits become one row per changed property; notify and links are readable", () => {
  const rows = diffRows({
    action_type: "open_exposure_review",
    edits: [
      { op: "modify", object: "c-1", object_type: "customer", before: { health_score: 55 }, after: { health_score: 35 }, expected_version: 1 },
      { op: "notify", recipients: { kind: "current_user" }, template: "exposure_review_opened" },
      { op: "create_link", link_type: "risk_on", source: { kind: "created", value: "r" }, target: { kind: "existing", value: "c-1" } },
      { op: "weird", x: 1 },
    ],
  });
  expect(rows[0]).toEqual({ op: "modify", target: "customer c-1", property: "health_score", before: "55", after: "35" });
  expect(rows[1]?.target).toBe("template exposure_review_opened");
  expect(rows[2]?.property).toBe("new:r → c-1");
  expect(rows[3]?.op).toBe("weird");
  expect(diffRows(null)).toEqual([]);
});

test("parameters must be a JSON object", () => {
  expect(parseParams('{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
  expect(parseParams("[1]").ok).toBe(false);
  expect(parseParams("{").ok).toBe(false);
  expect(isOpen("changes_requested")).toBe(true);
  expect(isOpen("approved")).toBe(false);
});
