import { describe, expect, it } from "vitest";
import { mount } from "@vue/test-utils";
import ResultCard from "~/components/ResultCard.vue";
import TechniqueRow from "~/components/TechniqueRow.vue";
import StatusIcon from "~/components/StatusIcon.vue";
import type { DetectResponse } from "~/types/detection";

function response(overrides: Partial<DetectResponse> = {}): DetectResponse {
  return {
    request_id: "req-1",
    detected: "samsa",
    techniques: [
      {
        type: "metadata",
        result: "samsa",
        confidence: "high",
        manifest: {
          claim_generator: "Samsa AI v1.0.0",
          digital_source_type: "TrainedAlgorithmicMedia",
          upstream_provider: "fal",
          upstream_model: "flux-pro/kontext",
          timestamp: "2026-08-15T12:34:56Z",
          assertions: ["c2pa.actions.v2 [created]"],
        },
      },
      { type: "watermark", result: "samsa", confidence: "medium", vendor_id: "samsa-trustmark-v1" },
    ],
    external_verification: { c2pa: "https://verify.contentauthenticity.org" },
    result_pdf_url: null,
    responded_at: "2026-08-15T12:35:01Z",
    ...overrides,
  };
}

function mountCard(resp: DetectResponse) {
  return mount(ResultCard, {
    props: { response: resp },
    global: { components: { TechniqueRow, StatusIcon } },
  });
}

describe("ResultCard", () => {
  it("renders the samsa_signed verdict with an icon AND a text label (no colour-only)", () => {
    const wrapper = mountCard(response());
    expect(wrapper.text()).toContain("result.samsa_signed.title");
    expect(wrapper.text()).toContain("result.samsa_signed.explanation");
    expect(wrapper.find(".banner svg").exists()).toBe(true);
  });

  it("renders the watermark-only samsa verdict distinctly from samsa_signed", () => {
    const wrapper = mountCard(
      response({
        detected: "samsa",
        techniques: [
          { type: "metadata", result: "absent", confidence: "low" },
          { type: "watermark", result: "samsa", confidence: "high", vendor_id: "v" },
        ],
      }),
    );
    expect(wrapper.text()).toContain("result.samsa_watermark.title");
    expect(wrapper.text()).not.toContain("result.samsa_signed.title");
  });

  it("renders the verify.contentauthenticity.org external link with safe rel", () => {
    const wrapper = mountCard(response());
    const link = wrapper.find('a[href="https://verify.contentauthenticity.org"]');
    expect(link.exists()).toBe(true);
    expect(link.attributes("rel")).toContain("noopener");
    expect(link.attributes("target")).toBe("_blank");
  });

  it("hides the PDF download link when result_pdf_url is null", () => {
    const wrapper = mountCard(response({ result_pdf_url: null }));
    expect(wrapper.text()).not.toContain("pdf.linkText");
  });

  it("shows the PDF download link when result_pdf_url is a non-empty string", () => {
    const wrapper = mountCard(response({ result_pdf_url: "https://detect.samsa.ai/v1/public/detect/result/x/pdf" }));
    expect(wrapper.text()).toContain("pdf.linkText");
    expect(wrapper.find('a[href*="/pdf"]').exists()).toBe(true);
  });

  it("renders the manifest summary as a description list when present", () => {
    const wrapper = mountCard(response());
    expect(wrapper.find("dl.manifest").exists()).toBe(true);
    expect(wrapper.text()).toContain("Samsa AI v1.0.0");
  });

  it("renders one technique row per technique", () => {
    const wrapper = mountCard(response());
    expect(wrapper.findAll(".tech-row")).toHaveLength(2);
  });
});
