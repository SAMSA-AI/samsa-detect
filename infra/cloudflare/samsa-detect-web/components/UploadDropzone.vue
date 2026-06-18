<script setup lang="ts">
// Keyboard-accessible upload with a drag-and-drop enhancement.
//
// Accessibility (WCAG 2.1 AA): the focusable, AT-operable control is a labelled
// <input type="file"> exposed through a visible "Choose file" button (a <label>). The
// drop surface is a NON-interactive container (no role="button", no tabindex) so it does
// not nest an interactive control inside another — that would violate 4.1.2
// (nested-interactive). Drag-and-drop is a pointer-only enhancement; keyboard users use the
// always-present input/button, which is the WCAG-recommended equivalent. Every input path
// (click, keyboard via the native input, drop) funnels into one `emitFile` handler.
import { ref } from "vue";

const props = defineProps<{ disabled?: boolean }>();
const emit = defineEmits<{ (e: "file", file: File): void }>();

const { t } = useI18n();

const isDragging = ref(false);
const descId = useId();

function emitFile(file: File | undefined | null) {
  if (!file || props.disabled) return;
  emit("file", file);
}

function onInputChange(event: Event) {
  const target = event.target as HTMLInputElement;
  emitFile(target.files?.[0]);
  // Allow re-selecting the same file later by clearing the value.
  target.value = "";
}

function onDragOver(event: DragEvent) {
  // Always cancel the browser's default drag/drop handling (otherwise a file dropped while
  // a verification is in flight would make the browser navigate away and abort the flow);
  // only the visual + file handling is gated on `disabled`.
  event.preventDefault();
  if (props.disabled) return;
  isDragging.value = true;
}

function onDragLeave() {
  isDragging.value = false;
}

function onDrop(event: DragEvent) {
  // Always cancel the default drop (prevents navigating away / opening the file when busy);
  // then ignore the dropped file if the dropzone is disabled.
  event.preventDefault();
  isDragging.value = false;
  if (props.disabled) return;
  emitFile(event.dataTransfer?.files?.[0]);
}
</script>

<template>
  <!-- Non-interactive drop surface: a group, NOT a button. The focusable control is the
       labelled file input below. Drag/drop is a pointer enhancement only. -->
  <div
    class="dropzone"
    :class="{ 'dropzone--active': isDragging }"
    role="group"
    :aria-label="t('upload.heading')"
    :aria-describedby="descId"
    @dragover="onDragOver"
    @dragenter="onDragOver"
    @dragleave="onDragLeave"
    @drop="onDrop"
  >
    <p style="margin: 0; font-weight: 600">
      {{ isDragging ? t("upload.dropzoneActive") : t("upload.dropzoneLabel") }}
    </p>

    <!-- The labelled native file input is the primary, fully-accessible control. The
         <label> is keyboard-focusable via the input it wraps; clicking/activating it opens
         the picker natively (no extra JS click handler needed). -->
    <label class="btn">
      {{ t("upload.chooseFile") }}
      <input
        type="file"
        class="visually-hidden"
        accept="image/jpeg,image/png,image/webp,image/gif,video/mp4,video/quicktime,video/webm"
        :disabled="disabled"
        @change="onInputChange"
      >
    </label>

    <p :id="descId" style="margin: 0; color: var(--color-text-muted); font-size: 0.9rem">
      <span>{{ t("upload.constraints") }}</span>
    </p>
  </div>
</template>
