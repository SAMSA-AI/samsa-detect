import { fileURLToPath } from "node:url";
import vue from "@vitejs/plugin-vue";
import AutoImport from "unplugin-auto-import/vite";
import { defineConfig } from "vitest/config";

// Unit tests run under plain Vitest + @vue/test-utils + happy-dom — deterministic and fast,
// with no on-the-fly Nuxt build. Auto-imports mirror Nuxt's: Vue reactivity APIs are
// injected automatically, and the Nuxt composables the components use (useI18n,
// useRuntimeConfig, useId) are auto-imported from tests/nuxt-shims.ts so component setup()
// resolves them. Tests override the shims per-file via vi.mock(). The `~` alias maps to the
// project root, matching nuxt.config.ts.
const rootDir = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  plugins: [
    vue(),
    AutoImport({
      imports: [
        // Vue provides reactivity APIs + useId (3.5+); Nuxt-specific composables come from
        // the test shims.
        "vue",
        {
          "~/tests/nuxt-shims": ["useI18n", "useRuntimeConfig"],
        },
      ],
      dts: false,
      vueTemplate: true,
    }),
  ],
  resolve: {
    alias: {
      "~": rootDir,
    },
  },
  test: {
    globals: true,
    environment: "happy-dom",
    include: ["tests/unit/**/*.test.ts"],
  },
});
