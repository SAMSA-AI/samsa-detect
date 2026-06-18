<script setup lang="ts">
// One detection technique in the breakdown. The metadata technique is framed as the
// authoritative provenance check; watermark as a supporting/corroborating signal — this
// matches the lean-on-C2PA posture in ARCHITECTURE.md 8.2/8.3.
//
// No colour-only signalling: each row carries an icon glyph + the technique label + a
// plain-language result phrase + a confidence tag (text). Colour, where present, is
// supplementary.
import { computed } from "vue";
import type { Technique } from "~/types/detection";
import { isMetadataTechnique } from "~/types/detection";

const props = defineProps<{ technique: Technique }>();
const { t } = useI18n();

const isMetadata = computed(() => isMetadataTechnique(props.technique));
const kind = computed(() => (isMetadata.value ? "metadata" : "watermark"));

const resultPhrase = computed(() =>
  t(`techniques.${kind.value}.result.${props.technique.result}`),
);

const iconName = computed<"check" | "cross" | "question" | "info">(() => {
  if (props.technique.result === "samsa") return "check";
  if (props.technique.result === "tampered") return "cross";
  if (props.technique.result === "absent") return "info";
  // non_samsa / low_confidence
  return "question";
});

const vendorId = computed(() =>
  props.technique.type === "watermark" ? props.technique.vendor_id : null,
);
</script>

<template>
  <li class="tech-row">
    <div class="tech-row__head">
      <StatusIcon :name="iconName" klass="tech-icon" />
      <span style="font-weight: 600">{{ t(`techniques.${kind}.label`) }}</span>
      <span class="tag">{{ t(`techniques.${kind}.role`) }}</span>
    </div>
    <p style="margin: 0.5rem 0 0">{{ resultPhrase }}</p>
    <p style="margin: 0.25rem 0 0; color: var(--color-text-muted); font-size: 0.9rem">
      {{ t("techniques.confidence.label") }}:
      {{ t(`techniques.confidence.${technique.confidence}`) }}
    </p>
    <p
      v-if="vendorId"
      style="margin: 0.25rem 0 0; color: var(--color-text-muted); font-size: 0.85rem"
    >
      {{ t("techniques.vendorId", { id: vendorId }) }}
    </p>
  </li>
</template>
