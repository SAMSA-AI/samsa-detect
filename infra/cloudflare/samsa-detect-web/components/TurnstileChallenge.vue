<script setup lang="ts">
// Cloudflare Turnstile challenge (SAM-161 edge can return 403 challenge_required).
//
// Rendered when useDetection status is `challenge` OR `challenge_failed` — the retry
// affordance MUST stay visible after a failed token (otherwise the component would vanish
// on turnstile_failed and the user would be stuck). The `failed` prop drives the
// role="alert" retry copy + a widget reset.
//
// No-PII / no-default-third-party: the Turnstile script
// (challenges.cloudflare.com/turnstile/v0/api.js) is injected lazily on mount — i.e. ONLY
// after a challenge — never on initial page load. On a token callback we emit it so the
// parent resubmits the RETAINED file (no re-selection). The widget is reset on failure.
import { onBeforeUnmount, onMounted, ref, watch } from "vue";

const props = defineProps<{
  sitekey: string | null;
  failed?: boolean;
}>();

const emit = defineEmits<{ (e: "token", token: string): void }>();

const { t } = useI18n();

// Explicit render mode (`?render=explicit`): the script does NOT auto-scan the DOM for
// `.cf-turnstile` elements on load. We mount this widget dynamically (only after a 403
// challenge) and register the token callback via `turnstile.render()` ourselves, so the
// implicit auto-scan must be disabled — otherwise the script could render the widget
// before our callback is wired up, leaving a challenged user with no token to resubmit.
const TURNSTILE_SRC =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

const widgetEl = ref<HTMLElement | null>(null);
const regionEl = ref<HTMLElement | null>(null);
const loaded = ref(false);
let widgetId: string | undefined;

interface TurnstileApi {
  render: (
    el: HTMLElement,
    opts: { sitekey: string; callback: (token: string) => void },
  ) => string;
  reset: (id?: string) => void;
  remove: (id?: string) => void;
}

function getTurnstile(): TurnstileApi | undefined {
  return (globalThis as unknown as { turnstile?: TurnstileApi }).turnstile;
}

function ensureScript(): Promise<void> {
  return new Promise((resolve) => {
    if (getTurnstile()) {
      resolve();
      return;
    }
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${TURNSTILE_SRC}"]`,
    );
    if (existing) {
      existing.addEventListener("load", () => resolve(), { once: true });
      // If it already loaded, the turnstile global is present (handled above).
      return;
    }
    const script = document.createElement("script");
    script.src = TURNSTILE_SRC;
    script.async = true;
    script.defer = true;
    script.addEventListener("load", () => resolve(), { once: true });
    document.head.appendChild(script);
  });
}

function renderWidget() {
  const api = getTurnstile();
  if (!api || !widgetEl.value || !props.sitekey) return;
  widgetId = api.render(widgetEl.value, {
    sitekey: props.sitekey,
    callback: (token: string) => emit("token", token),
  });
}

async function mountWidget() {
  await ensureScript();
  loaded.value = true;
  renderWidget();
}

onMounted(() => {
  void mountWidget();
  // Move focus to the challenge region so AT users land on the new content.
  regionEl.value?.focus();
});

// On transition into the failed state, reset the widget so a fresh token can be obtained.
watch(
  () => props.failed,
  (isFailed) => {
    if (isFailed) {
      getTurnstile()?.reset(widgetId);
    }
  },
);

onBeforeUnmount(() => {
  const api = getTurnstile();
  if (api && widgetId) api.remove(widgetId);
});
</script>

<template>
  <section
    ref="regionEl"
    class="card"
    tabindex="-1"
    :aria-label="t('challenge.heading')"
  >
    <h2>{{ t("challenge.heading") }}</h2>

    <p v-if="!failed" role="status">{{ t("challenge.prompt") }}</p>
    <div v-else class="banner banner--error" role="alert">
      <StatusIcon name="warning" />
      <p style="margin: 0">{{ t("challenge.failed") }}</p>
    </div>

    <p v-if="!loaded" role="status">{{ t("challenge.loading") }}</p>
    <!-- Plain container (NOT class="cf-turnstile"): we render into it explicitly via
         turnstile.render(); the auto-scan is disabled by `?render=explicit` and must not
         have a `.cf-turnstile` element to latch onto either. -->
    <div ref="widgetEl" class="turnstile-widget" />
  </section>
</template>
