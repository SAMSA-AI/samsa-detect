// Test-only shims for Nuxt auto-imported composables.
//
// The unit tests run under plain Vitest + @vue/test-utils + happy-dom (deterministic, no
// on-the-fly Nuxt build). The components/composables call Nuxt auto-imports
// (useI18n / useRuntimeConfig) without importing them; the vitest config auto-imports these
// names from THIS module so they resolve. (useId comes from Vue 3.5 directly.) Tests
// override them per-file with `vi.mock("~/tests/nuxt-shims", ...)`.

/** Default i18n: `t` echoes the key (+ JSON params) so assertions target keys, not copy. */
export function useI18n() {
  return {
    t: (key: string, params?: Record<string, unknown>) =>
      params ? `${key}:${JSON.stringify(params)}` : key,
    locale: { value: "en" },
    locales: { value: [{ code: "en", name: "English" }, { code: "de", name: "Deutsch" }] },
    setLocale: () => {},
  };
}

/** Default runtime config: same-origin relative API calls. */
export function useRuntimeConfig() {
  return { public: { detectApiBase: "" } };
}
