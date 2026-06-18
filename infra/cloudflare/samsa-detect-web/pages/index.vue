<script setup lang="ts">
// Upload + result page. Wires the dropzone, the privacy notice (prominent, on the upload
// page per AC), the async detection flow, the Turnstile challenge, the result card, and
// error states — with screen-reader announcements (aria-live) and focus management.
import { computed, nextTick, ref, watch } from "vue";

const { t } = useI18n();
const detection = useDetection();

// The visible error copy and the live-region announcement share one rule: translate the
// composable's error key, falling back to a generic message if it is somehow unset.
const errorMessage = computed(() =>
  detection.errorKey.value
    ? t(`errors.${detection.errorKey.value}`)
    : t("errors.error_generic"),
);

// No-PII: we track ONLY that a file has been selected, never its name. A local filename
// can carry a person's name / customer ID / case number; rendering it would leak that PII
// into the DOM — including onto the page where the Turnstile third-party script is later
// injected during a challenge. (The upload itself already sends a constant filename.)
const hasSelection = ref(false);

// Polite live-region text announced to assistive tech as the async flow progresses.
const liveMessage = ref("");

async function onFile(file: File) {
  hasSelection.value = true;
  await detection.detect(file);
}

function onTurnstileToken(token: string) {
  // Resubmit the retained file with the challenge token (no re-selection needed).
  void detection.detect(undefined, token);
}

function startOver() {
  detection.reset();
  hasSelection.value = false;
}

// Announce status changes + move focus to the most relevant region.
watch(
  () => detection.status.value,
  async (status) => {
    if (status === "uploading") {
      liveMessage.value = t("status.uploading");
    } else if (status === "success") {
      liveMessage.value = t("status.resultReady");
      await nextTick();
      document.getElementById("result-heading")?.focus();
    } else if (status === "error") {
      liveMessage.value = errorMessage.value;
      await nextTick();
      document.getElementById("error-alert")?.focus();
    } else {
      liveMessage.value = "";
    }
  },
);
</script>

<template>
  <div>
    <h1>{{ t("site.title") }}</h1>
    <p>{{ t("site.tagline") }}</p>

    <!-- Polite announcer for async status (visually hidden; read by screen readers). -->
    <p class="visually-hidden" role="status" aria-live="polite">{{ liveMessage }}</p>

    <section aria-labelledby="upload-heading">
      <h2 id="upload-heading">{{ t("upload.heading") }}</h2>
      <UploadDropzone :disabled="detection.isBusy.value" @file="onFile" />

      <p v-if="hasSelection" style="margin-top: 0.75rem">
        {{ t("upload.fileSelected") }}
      </p>

      <!-- Privacy notice, prominent on the upload page (AC + Code Measure 2.1). -->
      <div class="banner banner--neutral" style="margin-top: 1rem" aria-labelledby="privacy-heading">
        <StatusIcon name="info" />
        <div>
          <p id="privacy-heading" style="margin: 0; font-weight: 700">{{ t("privacy.heading") }}</p>
          <p style="margin: 0.25rem 0 0">{{ t("privacy.notice") }}</p>
        </div>
      </div>
    </section>

    <!-- In-flight indicator. -->
    <p v-if="detection.isBusy.value" style="display: flex; align-items: center; gap: 0.75rem; margin-top: 1.5rem">
      <span class="spinner" aria-hidden="true" />
      <span>{{ t("status.uploading") }}</span>
    </p>

    <!-- Turnstile challenge (renders for challenge AND challenge_failed). -->
    <TurnstileChallenge
      v-if="detection.inChallenge.value"
      :sitekey="detection.challengeSitekey.value"
      :failed="detection.status.value === 'challenge_failed'"
      @token="onTurnstileToken"
    />

    <!-- Error state. -->
    <div
      v-if="detection.status.value === 'error'"
      id="error-alert"
      class="banner banner--error"
      role="alert"
      tabindex="-1"
      style="margin-top: 1.5rem"
    >
      <StatusIcon name="cross" />
      <div>
        <p style="margin: 0; font-weight: 700">{{ t("errors.heading") }}</p>
        <p style="margin: 0.25rem 0 0">{{ errorMessage }}</p>
        <p v-if="detection.retryAfter.value" style="margin: 0.25rem 0 0">
          {{ t("errors.retryAfter", { seconds: detection.retryAfter.value }) }}
        </p>
        <p style="margin: 0.75rem 0 0">
          <button type="button" class="btn btn-secondary" @click="startOver">
            {{ t("upload.verifyAgain") }}
          </button>
        </p>
      </div>
    </div>

    <!-- Success result. -->
    <template v-if="detection.status.value === 'success' && detection.result.value">
      <ResultCard :response="detection.result.value" />
      <p>
        <button type="button" class="btn btn-secondary" @click="startOver">
          {{ t("upload.verifyAgain") }}
        </button>
      </p>
    </template>
  </div>
</template>
