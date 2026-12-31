import { readFileSync } from "node:fs";
import { join } from "node:path";
import { API_BASE_PATH, CONTRACTS_VERSION, isProblem } from "./contracts";

test("generated types track the committed contract snapshot version", () => {
  const snap = JSON.parse(readFileSync(join(__dirname, "../../../../crates/contracts/schema/contracts.schema.json"), "utf8")) as { contracts_version: string };
  expect(CONTRACTS_VERSION).toBe(snap.contracts_version);
  expect(API_BASE_PATH).toBe("/api/v1");
});

test("isProblem requires title, status and code", () => {
  expect(isProblem({ title: "Not Found", status: 404, code: "not_found" })).toBe(true);
  expect(isProblem({ message: "nope" })).toBe(false);
  expect(isProblem(null)).toBe(false);
});
