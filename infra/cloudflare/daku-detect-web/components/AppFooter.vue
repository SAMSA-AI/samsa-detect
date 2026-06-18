<script setup lang="ts">
const { t } = useI18n();
</script>

<template>
  <footer class="site-footer">
    <div class="container">
      <p style="margin: 0">{{ t("footer.about") }}</p>
      <p style="margin: 0.5rem 0 0">{{ t("footer.noRetention") }}</p>
    </div>
  </footer>
</template>
