import { canAuthorOntology, formatMinor, markingsFromRoles, missingMarkings, objectTitle, truncate } from "./access";

test("markings come only from axiom-marking-* roles", () => {
  expect(markingsFromRoles(["axiom-analyst", "axiom-marking-finance", "marking-x", "axiom-marking-hr"])).toEqual(["finance", "hr"]);
});

test("only ontology admins and admins are offered authoring", () => {
  expect(canAuthorOntology(["axiom-analyst"])).toBe(false);
  expect(canAuthorOntology(["axiom-ontology-admin"])).toBe(true);
});

test("a type is hidden when any marking is missing (AND semantics)", () => {
  expect(missingMarkings({ markings: ["finance", "hr"] }, ["finance"])).toEqual(["hr"]);
  expect(missingMarkings({ markings: [] }, [])).toEqual([]);
});

test("titles and money formatting", () => {
  expect(objectTitle({ id: "0123456789", properties: { name: "Acme (synthetic)" } })).toBe("Acme (synthetic)");
  expect(objectTitle({ id: "0123456789abc", properties: {} })).toBe("01234567…");
  expect(formatMinor(480000000, "EUR")).toContain("4,800,000");
  expect(truncate("abcdef", 4)).toBe("abc…");
});
