// Flat config. Run from the repo root via `npm run lint` so packages/ui is linted with the same rules.
import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "**/test-results/**", "**/playwright-report/**", "**/public/mockServiceWorker.js"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2022, sourceType: "module", globals: { ...globals.browser } },
    plugins: { "react-hooks": reactHooks, "jsx-a11y": jsxA11y },
    rules: {
      ...reactHooks.configs.recommended.rules,
      ...jsxA11y.flatConfigs.strict.rules,
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "no-restricted-globals": ["error", { name: "eval", message: "eval is forbidden (CSP)." }],
      "no-new-func": "error",
    },
  },
  {
    files: ["apps/web/build/**/*.ts", "apps/web/e2e/**/*.ts", "apps/web/*.config.ts", "apps/web/*.config.js", "build/**/*.ts", "e2e/**/*.ts", "*.config.ts", "*.config.js"],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: ["**/*.test.{ts,tsx}", "**/test/**/*.ts"],
    languageOptions: { globals: { ...globals.node, vi: "readonly", test: "readonly", expect: "readonly", describe: "readonly", it: "readonly" } },
  },
);
