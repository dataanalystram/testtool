import { absoluteTime, displayName, relativeTime, shortId } from "./format";

const NOW = new Date("2027-01-01T12:00:00Z");

test("displayName strips the synthetic suffix only", () => {
  expect(displayName("Customer November (synthetic)")).toBe("Customer November");
  expect(displayName("Renewal risk high: Customer November (synthetic)")).toBe("Renewal risk high: Customer November");
  expect(displayName("CRM (synthetic fixture)")).toBe("CRM (synthetic fixture)");
  expect(displayName("")).toBe("");
});

test("relativeTime: recent instants are relative, date-only instants are dates", () => {
  expect(relativeTime("2027-01-01T11:59:40Z", NOW, "en-GB")).toMatch(/now/);
  expect(relativeTime("2027-01-01T11:50:00Z", NOW, "en-GB")).toMatch(/10 min/);
  expect(relativeTime("2027-01-01T09:00:00Z", NOW, "en-GB")).toMatch(/3 hr/);
  expect(relativeTime("2026-12-31T10:00:00Z", NOW, "en-GB")).toMatch(/yesterday/);
  expect(relativeTime("2026-12-31T00:00:00+00:00", NOW, "en-GB")).toBe("31 Dec 2026");
  expect(relativeTime("2026-11-02T10:00:00Z", NOW, "en-GB")).toBe("2 Nov 2026");
  expect(relativeTime("not a date", NOW)).toBe("not a date");
});

test("absoluteTime never shows raw ISO", () => {
  expect(absoluteTime("2026-12-31T00:00:00+00:00", "en-GB")).toBe("31 Dec 2026");
  expect(absoluteTime("2026-12-31T20:28:24.147002Z", "en-GB")).not.toContain("T20");
  expect(absoluteTime("2026-12-31", "en-GB")).toBe("31 Dec 2026");
  expect(absoluteTime(null)).toBe("—");
});

test("shortId truncates long ids only", () => {
  expect(shortId("33a389df-2628-4f8b-8a3c-000000000000")).toBe("33a389df");
  expect(shortId("t-1")).toBe("t-1");
});
