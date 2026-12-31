import { readConfig } from "./config";

test("mocks are never enabled outside the dev server", () => {
  expect(readConfig({ DEV: false, VITE_AXIOM_MOCKS: "1" }).mocks).toBe(false);
  expect(readConfig({ DEV: true, VITE_AXIOM_MOCKS: "1" }).mocks).toBe(true);
  expect(readConfig({ DEV: true, VITE_AXIOM_MOCKS: "0" }).mocks).toBe(false);
});

test("api base trailing slashes are trimmed", () => {
  expect(readConfig({ VITE_API_BASE: "https://api.test/api/v1//" }).apiBase).toBe("https://api.test/api/v1");
});
