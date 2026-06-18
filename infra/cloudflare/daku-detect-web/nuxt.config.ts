// Nuxt config for the public detection web UI (SAM-162 / E5.4).
//
// Static-only (no SSR): `nuxt generate` emits prerendered HTML/CSS/JS into
// `.output/public`, which is the Cloudflare Pages deliverable. The UI renders the
// ARCHITECTURE.md section 8.3 detection response from POST /v1/public/detect and is
// WCAG 2.1 AA / ETSI EN 301 549 compliant. EN + DE only (Phase 1).
//
// No analytics, no default third-party scripts. The only third-party resource is the
// Cloudflare Turnstile widget, loaded lazily by TurnstileChallenge.vue ONLY after the
// edge Worker challenges a request (never on initial page load).
import { fileURLToPath } from "node:url";

export default defineNuxtConfig({
  // Static site generation, no server runtime.
  ssr: false,
  nitro: {
    // Emit a fully static site (no server functions) for Cloudflare Pages.
    preset: "static",
  },

  modules: ["@nuxtjs/i18n", "@nuxt/eslint"],

  i18n: {
    // Single static page-set: no locale prefixing in the URL; the LanguageSwitcher
    // toggles the active locale and updates <html lang> via useHead. English first,
    // German second (Phase 1 scope). Italian + French are Phase 2 (out of scope).
    locales: [
      { code: "en", language: "en", name: "English", file: "en.json" },
      { code: "de", language: "de", name: "Deutsch", file: "de.json" },
    ],
    defaultLocale: "en",
    strategy: "no_prefix",
    langDir: "locales/",
    restructureDir: "i18n",
    // Persist the visitor's explicit choice only (no IP/geo detection — no-PII).
    detectBrowserLanguage: {
      useCookie: true,
      cookieKey: "detect_locale",
      redirectOn: "root",
    },
    bundle: {
      // Explicitly disable the translation-directive optimisation (it is flagged as
      // problematic upstream and slated for removal); silences the build-time warning.
      optimizeTranslationDirective: false,
    },
  },

  runtimeConfig: {
    public: {
      // Base URL for the detection API. Empty => same-origin relative calls
      // (`/v1/public/detect`), which is the production layout: Cloudflare Pages serves
      // the UI on detect.samsa.ai/ and the SAM-161 Worker fronts detect.samsa.ai/v1/*.
      //
      // IMPORTANT (static deploy): this is a STATIC site (ssr:false + `nuxi generate`), so
      // public runtime config is BAKED INTO THE CLIENT BUNDLE AT BUILD TIME and cannot be
      // changed afterwards. To target a non-same-origin API (e.g. preview), set the env var
      // `NUXT_PUBLIC_DETECT_API_BASE=https://preview-detect.samsa.ai` BEFORE `nuxi generate`
      // (Nuxt maps it onto this key during prerender). A Cloudflare Pages environment
      // variable set AFTER the build has NO effect on the prerendered client. See README.
      detectApiBase: "",
    },
  },

  app: {
    head: {
      htmlAttrs: { lang: "en" },
      title: "Samsa AI content verification",
      meta: [
        { charset: "utf-8" },
        { name: "viewport", content: "width=device-width, initial-scale=1" },
        {
          name: "description",
          content:
            "Check whether an image or video carries Samsa AI provenance. We do not retain your upload.",
        },
        { name: "color-scheme", content: "light dark" },
      ],
    },
  },

  css: ["~/assets/css/main.css"],

  alias: {
    "~": fileURLToPath(new URL(".", import.meta.url)),
  },

  compatibilityDate: "2024-11-01",
});
