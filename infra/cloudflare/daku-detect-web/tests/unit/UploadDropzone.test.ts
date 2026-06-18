import { describe, expect, it } from "vitest";
import { mount } from "@vue/test-utils";
import UploadDropzone from "~/components/UploadDropzone.vue";

// `useI18n` is auto-imported from tests/nuxt-shims (t echoes the key).
//
// Accessibility contract under test: the focusable, AT-operable control is the labelled
// <input type=file> (the keyboard path), NOT a role=button wrapper (which would nest
// interactive controls — a WCAG 4.1.2 violation). The drop surface is a non-interactive
// group; drag-and-drop is a pointer enhancement.

describe("UploadDropzone", () => {
  it("emits `file` when a file is chosen via the native input (keyboard/AT path)", async () => {
    const wrapper = mount(UploadDropzone);
    const input = wrapper.find('input[type="file"]');
    const f = new File([new Uint8Array([1])], "a.png", { type: "image/png" });
    Object.defineProperty(input.element, "files", { value: [f], configurable: true });
    await input.trigger("change");
    expect(wrapper.emitted("file")?.[0]?.[0]).toBe(f);
  });

  it("exposes the file input inside a <label> (so it is keyboard-operable, no nested button)", () => {
    const wrapper = mount(UploadDropzone);
    const label = wrapper.find("label.btn");
    expect(label.exists()).toBe(true);
    expect(label.find('input[type="file"]').exists()).toBe(true);
    // The drop surface must NOT be an interactive role (avoids nested-interactive).
    const zone = wrapper.find(".dropzone");
    expect(zone.attributes("role")).toBe("group");
    expect(zone.attributes("tabindex")).toBeUndefined();
  });

  it("emits `file` on drop (drag-and-drop pointer enhancement)", async () => {
    const wrapper = mount(UploadDropzone);
    const f = new File([new Uint8Array([1])], "drop.png", { type: "image/png" });
    await wrapper.find(".dropzone").trigger("drop", { dataTransfer: { files: [f] } });
    expect(wrapper.emitted("file")?.[0]?.[0]).toBe(f);
  });

  it("does not emit on drop when disabled", async () => {
    const wrapper = mount(UploadDropzone, { props: { disabled: true } });
    const f = new File([new Uint8Array([1])], "x.png", { type: "image/png" });
    await wrapper.find(".dropzone").trigger("drop", { dataTransfer: { files: [f] } });
    expect(wrapper.emitted("file")).toBeUndefined();
  });

  it("still cancels the default drop/dragover when disabled (no navigate-away while busy)", async () => {
    // A file dropped during an in-flight verification must NOT trigger the browser's
    // default file-drop navigation; preventDefault is called even though the file is
    // ignored. (@vue/test-utils dispatches a real Event, so defaultPrevented is observable.)
    const wrapper = mount(UploadDropzone, { props: { disabled: true } });
    const zone = wrapper.find(".dropzone");

    const drop = new Event("drop", { cancelable: true, bubbles: true });
    Object.defineProperty(drop, "dataTransfer", { value: { files: [] } });
    zone.element.dispatchEvent(drop);
    expect(drop.defaultPrevented).toBe(true);

    const dragover = new Event("dragover", { cancelable: true, bubbles: true });
    zone.element.dispatchEvent(dragover);
    expect(dragover.defaultPrevented).toBe(true);
    // And it stays inactive (disabled => no visual drag state).
    expect(zone.classes()).not.toContain("dropzone--active");
  });

  it("disables the file input when disabled", () => {
    const wrapper = mount(UploadDropzone, { props: { disabled: true } });
    expect(wrapper.find('input[type="file"]').attributes("disabled")).toBeDefined();
  });

  it("toggles the active style + text on dragover (not colour-only — text swaps too)", async () => {
    const wrapper = mount(UploadDropzone);
    const zone = wrapper.find(".dropzone");
    await zone.trigger("dragover");
    expect(zone.classes()).toContain("dropzone--active");
    expect(wrapper.text()).toContain("upload.dropzoneActive");
  });
});
