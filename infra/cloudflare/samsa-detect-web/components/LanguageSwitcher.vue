<script setup lang="ts">
// Locale toggle. A labelled group of buttons (aria-pressed reflects the active locale);
// switching updates vue-i18n's locale and the <html lang> attribute (via the layout's
// useHead binding to `locale`). No IP/geo detection — the user's explicit choice only.
import { computed } from "vue";

const { locale, locales, setLocale, t } = useI18n();

const available = computed(() =>
  (locales.value as Array<{ code: string; name: string }>).map((l) => ({
    code: l.code,
    name: l.name,
  })),
);

function choose(code: string) {
  // @nuxtjs/i18n setLocale persists the cookie + updates `locale`.
  setLocale(code as typeof locale.value);
}
</script>

<template>
  <nav class="lang-switch" :aria-label="t('language.label')">
    <button
      v-for="l in available"
      :key="l.code"
      type="button"
      class="tag"
      :aria-pressed="locale === l.code"
      @click="choose(l.code)"
    >
      {{ l.name }}
    </button>
  </nav>
</template>
