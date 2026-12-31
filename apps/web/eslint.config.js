// Flat config. Run from the repo root via `npm run lint` so packages/ui is linted with the same rules.
import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["**/dist/**", "**/node_modules/**", "**/test-results/**", "**/playwright-report/**", "**/public/mockServiceWorker.js", "**/src/api/generated/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { files: ["**/*.mjs"], languageOptions: { ecmaVersion: 2022, sourceType: "module", globals: { ...globals.node } } },
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2022, sourceType: "module", globals: { ...globals.browser } },
    plugins: { "react-hooks": reactHooks, "jsx-a11y": jsxA11y },
    rules: {
      ...reactHooks.configs.recommended.rules,
      ...jsxA11y.flatConfigs.strict.rules,
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      // Recommended-config role allowances (strict omits them): ARIA listbox/option on ul/li is valid.
      "jsx-a11y/no-noninteractive-element-to-interactive-role": [
        "error",
        { ul: ["listbox", "menu", "menubar", "radiogroup", "tablist", "tree", "treegrid"], ol: ["listbox", "menu", "menubar", "radiogroup", "tablist", "tree", "treegrid"], li: ["menuitem", "option", "row", "tab", "treeitem"], table: ["grid"], td: ["gridcell"] },
      ],
      "no-restricted-globals": ["error", { name: "eval", message: "eval is forbidden (CSP)." }],
      "no-new-func": "error",
    },
  },
  {
    files: ["**/*.mjs", "apps/web/build/**/*.ts", "apps/web/e2e/**/*.ts", "apps/web/e2e-mocks/**/*.ts", "apps/web/*.config.ts", "apps/web/*.config.js", "build/**/*.ts", "e2e/**/*.ts", "*.config.ts", "*.config.js"],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    files: ["**/*.test.{ts,tsx}", "**/test/**/*.ts"],
    languageOptions: { globals: { ...globals.node, vi: "readonly", test: "readonly", expect: "readonly", describe: "readonly", it: "readonly" } },
  },
);
