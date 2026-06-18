import { describe, expect, it } from "vitest";
import { mount } from "@vue/test-utils";
import TechniqueRow from "~/components/TechniqueRow.vue";
import StatusIcon from "~/components/StatusIcon.vue";
import type { Technique } from "~/types/detection";

function mountRow(technique: Technique) {
  return mount(TechniqueRow, {
    props: { technique },
    global: { components: { StatusIcon } },
  });
}

describe("TechniqueRow", () => {
  it("frames the metadata technique as the authoritative check", () => {
    const wrapper = mountRow({ type: "metadata", result: "samsa", confidence: "high" });
    expect(wrapper.text()).toContain("techniques.metadata.label");
    expect(wrapper.text()).toContain("techniques.metadata.role");
    expect(wrapper.text()).toContain("techniques.metadata.result.samsa");
  });

  it("frames the watermark technique as corroboration and shows its vendor id", () => {
    const wrapper = mountRow({ type: "watermark", result: "samsa", confidence: "medium", vendor_id: "samsa-trustmark-v1" });
    expect(wrapper.text()).toContain("techniques.watermark.label");
    expect(wrapper.text()).toContain("techniques.watermark.role");
    expect(wrapper.text()).toContain("samsa-trustmark-v1");
  });

  it("pairs an icon glyph with the text (no colour-only signalling)", () => {
    const wrapper = mountRow({ type: "watermark", result: "absent", confidence: "low" });
    expect(wrapper.find("svg").exists()).toBe(true);
    expect(wrapper.text()).toContain("techniques.watermark.result.absent");
    expect(wrapper.text()).toContain("techniques.confidence.label");
  });

  it("does not show a vendor id for non-samsa watermark results", () => {
    const wrapper = mountRow({ type: "watermark", result: "low_confidence", confidence: "low" });
    expect(wrapper.text()).not.toContain("techniques.vendorId");
  });
});
