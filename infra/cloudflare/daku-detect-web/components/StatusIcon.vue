<script setup lang="ts">
// Decorative status glyph. ALWAYS accompanied by a visible text label in the parent, so
// it is aria-hidden and never the sole carrier of meaning (no colour-only signalling).
// The distinct shapes (check / cross / question / info / warning) mean the status is
// distinguishable without relying on colour at all.
withDefaults(
  defineProps<{
    name: "check" | "cross" | "question" | "warning" | "info";
    klass?: string;
  }>(),
  { klass: "banner__icon" },
);
</script>

<template>
  <svg
    :class="klass"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    focusable="false"
  >
    <template v-if="name === 'check'">
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12.5l2.5 2.5L16 9" />
    </template>
    <template v-else-if="name === 'cross'">
      <circle cx="12" cy="12" r="9" />
      <path d="M9 9l6 6M15 9l-6 6" />
    </template>
    <template v-else-if="name === 'question'">
      <circle cx="12" cy="12" r="9" />
      <path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.8.4-1 .8-1 1.7" />
      <path d="M12 17h.01" />
    </template>
    <template v-else-if="name === 'warning'">
      <path d="M12 3l9 16H3z" />
      <path d="M12 10v4" />
      <path d="M12 17h.01" />
    </template>
    <template v-else>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5" />
      <path d="M12 8h.01" />
    </template>
  </svg>
</template>
