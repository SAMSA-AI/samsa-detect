<script setup lang="ts">
const { t } = useI18n();
</script>

<template>
  <header class="site-header">
    <div class="container" style="display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap">
      <div>
        <p style="margin: 0; font-weight: 700; font-size: 1.1rem">{{ t("site.title") }}</p>
      </div>
      <LanguageSwitcher />
    </div>
  </header>
</template>
