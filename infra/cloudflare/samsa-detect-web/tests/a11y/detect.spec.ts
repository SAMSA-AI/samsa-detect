import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

// WCAG 2.1 A + AA automated audit (the automated half of SAM-162's audit AC; the manual
// NVDA + VoiceOver pass is OPS-TODO). Each view must report ZERO violations. The site is
// served by `wrangler pages dev .output/public` (the deployed static artifact) via the
// Playwright webServer.

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

async function expectNoViolations(page: import("@playwright/test").Page) {
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  expect(results.violations, JSON.stringify(results.violations, null, 2)).toEqual([]);
}

const SAMPLE_RESPONSE = {
  request_id: "550e8400-e29b-41d4-a716-446655440000",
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
        assertions: ["c2pa.actions.v2 [created, watermarked.bound]"],
      },
    },
    { type: "watermark", result: "samsa", confidence: "medium", vendor_id: "samsa-trustmark-v1" },
  ],
  external_verification: { c2pa: "https://verify.contentauthenticity.org" },
  result_pdf_url: null,
  responded_at: "2026-08-15T12:35:01Z",
};

async function uploadDummyFile(page: import("@playwright/test").Page) {
  const input = page.locator('input[type="file"]');
  await input.setInputFiles({
    name: "sample.png",
    mimeType: "image/png",
    buffer: Buffer.from([0x89, 0x50, 0x4e, 0x47]),
  });
}

test("upload view (English) has no WCAG 2.1 AA violations", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expectNoViolations(page);
});

test("upload view (German) has no WCAG 2.1 AA violations", async ({ page }) => {
  await page.goto("/");
  // Switch to German via the language toggle.
  await page.getByRole("button", { name: "Deutsch" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "de");
  await expectNoViolations(page);
});

test("success result card has no WCAG 2.1 AA violations", async ({ page }) => {
  await page.route("**/v1/public/detect", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(SAMPLE_RESPONSE) }),
  );
  await page.goto("/");
  await uploadDummyFile(page);
  await expect(page.getByRole("heading", { name: /result|ergebnis/i })).toBeVisible();
  await expectNoViolations(page);
});

test("error state has no WCAG 2.1 AA violations", async ({ page }) => {
  await page.route("**/v1/public/detect", (route) =>
    route.fulfill({ status: 503, contentType: "application/json", headers: { "Retry-After": "5" }, body: JSON.stringify({ detail: "x" }) }),
  );
  await page.goto("/");
  await uploadDummyFile(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await expectNoViolations(page);
});

test("challenge state markup has no WCAG 2.1 AA violations", async ({ page }) => {
  await page.route("**/v1/public/detect", (route) =>
    route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify({ error: "challenge_required", sitekey: "1x00000000000000000000AA" }) }),
  );
  await page.goto("/");
  await uploadDummyFile(page);
  // Our challenge region markup is asserted; the third-party Turnstile iframe is out of
  // our control, so exclude it from the axe scan (we audit the surrounding markup only).
  await expect(page.getByRole("heading", { name: /additional verification|zusätzliche/i })).toBeVisible();
  const results = await new AxeBuilder({ page })
    .withTags(WCAG_TAGS)
    .exclude("iframe")
    .analyze();
  expect(results.violations, JSON.stringify(results.violations, null, 2)).toEqual([]);
});
