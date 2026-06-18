<script setup lang="ts">
// App shell: semantic landmarks (header / main / footer), a skip-to-content link, and the
// <html lang> binding that follows the active locale (WCAG 3.1.1 / 3.1.2).
const { t, locale } = useI18n();

useHead({
  htmlAttrs: { lang: locale },
});
</script>

<template>
  <div class="page">
    <a href="#main-content" class="skip-link">{{ t("site.skipToContent") }}</a>
    <AppHeader />
    <main id="main-content" tabindex="-1" class="container">
      <slot />
    </main>
    <AppFooter />
  </div>
</template>
