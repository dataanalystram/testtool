import { safeReturnTo } from "./OidcAuthProvider";

test("returnTo only allows same-origin paths", () => {
  expect(safeReturnTo("/catalog")).toBe("/catalog");
  expect(safeReturnTo("//evil.test/x")).toBe("/");
  expect(safeReturnTo("https://evil.test")).toBe("/");
  expect(safeReturnTo(undefined)).toBe("/");
});
