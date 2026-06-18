<script setup lang="ts">
// Renders the ARCHITECTURE.md 8.3 detection response.
//
// The verdict heading + explanation are technique-aware (resolveVerdict), NOT keyed on
// `detected` alone — a verified C2PA Samsa credential and a watermark-only Samsa signal
// both yield detected="samsa" but must read differently (lean-on-C2PA). The status
// indicator pairs an icon glyph + colour + a text label (never colour alone).
import { computed } from "vue";
import type { DetectResponse, ManifestSummary } from "~/types/detection";
import { isMetadataTechnique } from "~/types/detection";
import { resolveVerdict } from "~/utils/verdict";

const props = defineProps<{ response: DetectResponse }>();
const { t } = useI18n();

const verdict = computed(() => resolveVerdict(props.response));

const bannerClass = computed(() => `banner--${verdict.value.tone}`);
const iconName = computed<"check" | "warning" | "question">(() => {
  if (verdict.value.tone === "ok") return "check";
  if (verdict.value.tone === "warn") return "warning";
  return "question";
});

const title = computed(() => t(`result.${verdict.value.key}.title`));
const explanation = computed(() => t(`result.${verdict.value.key}.explanation`));

const manifest = computed<ManifestSummary | null>(() => {
  const meta = props.response.techniques.find(isMetadataTechnique);
  return meta?.manifest ?? null;
});

const c2paLink = computed(() => props.response.external_verification?.c2pa ?? null);
const pdfUrl = computed(() => {
  const url = props.response.result_pdf_url;
  return typeof url === "string" && url.length > 0 ? url : null;
});

const manifestRows = computed(() => {
  const m = manifest.value;
  if (!m) return [] as Array<{ labelKey: string; value: string }>;
  const rows: Array<{ labelKey: string; value: string }> = [];
  if (m.claim_generator) rows.push({ labelKey: "manifest.claimGenerator", value: m.claim_generator });
  if (m.digital_source_type) rows.push({ labelKey: "manifest.digitalSourceType", value: m.digital_source_type });
  if (m.upstream_provider) rows.push({ labelKey: "manifest.upstreamProvider", value: m.upstream_provider });
  if (m.upstream_model) rows.push({ labelKey: "manifest.upstreamModel", value: m.upstream_model });
  if (m.timestamp) rows.push({ labelKey: "manifest.timestamp", value: m.timestamp });
  return rows;
});
</script>

<template>
  <section class="card" aria-labelledby="result-heading">
    <h2 id="result-heading" tabindex="-1">{{ t("result.heading") }}</h2>

    <!-- Verdict banner: icon + text label + colour (icon/text never colour-only). -->
    <div class="banner" :class="bannerClass">
      <StatusIcon :name="iconName" />
      <div>
        <p style="margin: 0; font-weight: 700; font-size: 1.1rem">{{ title }}</p>
        <p style="margin: 0.5rem 0 0">{{ explanation }}</p>
      </div>
    </div>

    <!-- Per-technique breakdown. -->
    <h3>{{ t("techniques.heading") }}</h3>
    <ul class="tech-list">
      <TechniqueRow
        v-for="(tech, i) in response.techniques"
        :key="`${tech.type}-${i}`"
        :technique="tech"
      />
    </ul>

    <!-- Manifest summary (only when a manifest is present). -->
    <template v-if="manifestRows.length > 0 || (manifest && manifest.assertions.length > 0)">
      <h3>{{ t("manifest.heading") }}</h3>
      <dl class="manifest">
        <template v-for="row in manifestRows" :key="row.labelKey">
          <dt>{{ t(row.labelKey) }}</dt>
          <dd>{{ row.value }}</dd>
        </template>
        <template v-if="manifest && manifest.assertions.length > 0">
          <dt>{{ t("manifest.assertions") }}</dt>
          <dd>
            <ul style="margin: 0; padding-left: 1.2rem">
              <li v-for="(a, i) in manifest.assertions" :key="i">{{ a }}</li>
            </ul>
          </dd>
        </template>
      </dl>
    </template>

    <!-- Independent C2PA verification link. -->
    <template v-if="c2paLink">
      <h3>{{ t("external.heading") }}</h3>
      <p>{{ t("external.description") }}</p>
      <p>
        <a :href="c2paLink" target="_blank" rel="noopener noreferrer">
          {{ t("external.linkText") }}
          <span class="visually-hidden">{{ t("external.newTabHint") }}</span>
        </a>
      </p>
    </template>

    <!-- Signed-PDF download: only when the backend supplies a URL (currently null). -->
    <p v-if="pdfUrl">
      <a :href="pdfUrl" target="_blank" rel="noopener noreferrer">
        {{ t("pdf.linkText") }}
        <span class="visually-hidden">{{ t("pdf.newTabHint") }}</span>
      </a>
    </p>

    <p style="margin-top: 1rem; color: var(--color-text-muted); font-size: 0.85rem">
      {{ t("result.requestId", { id: response.request_id }) }}
    </p>
  </section>
</template>
