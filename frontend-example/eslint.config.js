// ESLint: likely bugs in the example frontend's scripts (undefined or unused names, unreachable code and the like).
// AI generated.
import js from "@eslint/js";
import globals from "globals";

// Each page loads api.js first as a plain script; its functions, and showNav of nav.js, are shared with the page's own
// script
const shared = ["call", "once", "show", "problem", "MAILPIT", "API", "showNav"];

export default [
  { ignores: ["node_modules/", "eslint.config.js"] },
  js.configs.recommended,
  {
    files: ["**/*.js"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "script",
      globals: { ...globals.browser, ...Object.fromEntries(shared.map(name => [name, "readonly"])) },
    },
  },
  {
    files: ["nav.js"],
    languageOptions: { globals: { showNav: "off" } },
    rules: { "no-unused-vars": ["error", { varsIgnorePattern: "^showNav$" }] },
  },
  {
    // api.js defines the shared functions: they mustn't be declared twice, and they look unused there
    files: ["api.js"],
    languageOptions: { globals: Object.fromEntries(shared.map(name => [name, "off"])) },
    rules: { "no-unused-vars": ["error", { varsIgnorePattern: `^(${shared.join("|")})$` }] },
  },
];
