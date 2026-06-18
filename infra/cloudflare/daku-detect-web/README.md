# daku-detect-web

Static Nuxt 3 web UI for `detect.samsa.ai` (the public AI-content detection service,
`daku-detect`), satisfying **SAM-162 / E5.4**. It is the WCAG 2.1 Level AA / ETSI EN
301 549 user-facing detector required by ARCHITECTURE.md section 8.4 and Code of Practice
Measure 2.3 (a clear, layperson-comprehensible result indicating the technique used and
the confidence level). It is a sibling package inside the `daku` repo, alongside the
`daku-detect-edge` Worker and the `daku-detect` origin app; the whole unit is published
under EUPL-1.2 in E5.6.

This package is **app + config-as-code only**. The live provisioning a coding session
cannot perform (Cloudflare Pages project creation + deploy, DNS / custom domain, narrowing
the SAM-161 Worker route, and the manual NVDA + VoiceOver screen-reader pass) is enumerated
under [OPS-TODO](#ops-todo).

## What it does

- **Drag-and-drop upload** with a keyboard- and screen-reader-accessible `<input type=file>`
  fallback. The focusable, AT-operable control is a labelled native file input (surfaced via
  a visible "Choose file" button); the drop surface itself is a non-interactive
  `role="group"` container (no `tabindex`, no `role="button"`) so an interactive control is
  not nested inside another (WCAG 4.1.2). Drag-and-drop is a pointer-only enhancement;
  keyboard and screen-reader users use the always-present input. Every input path (file
  picker, native input change, drop) funnels into one handler.
- Uploads the file to `POST /v1/public/detect` and renders the **ARCHITECTURE.md section
  8.3** response: a plain-language **result card** with the top-level verdict, a
  **per-technique breakdown**, the C2PA manifest summary, the
  `verify.contentauthenticity.org` independent-verification link, and a signed-PDF download
  link when the backend supplies one (`result_pdf_url`; currently `null`).
- **Lean-on-C2PA presentation.** The result copy is technique-aware, not keyed on the
  top-level `detected` value alone: a verified Samsa **Content Credential** (authoritative)
  reads differently from a **watermark-only** Samsa signal (corroboration, where the
  metadata may have been stripped), even though both yield `detected="samsa"`.
- **Privacy notice** on the upload page (verbatim): *"We do not retain your upload.
  Verification is performed in memory and discarded."*
- **EN + DE** localisation (Phase 1). German uses informal pronouns (Du/Dein/Dich/Dir).
  Italian + French are Phase 2 (out of scope here).

## Accessibility (WCAG 2.1 AA / ETSI EN 301 549)

- Semantic landmarks (`<header>`/`<main>`/`<nav>`/`<footer>`), a skip-to-content link,
  visible focus on every interactive element, and `<html lang>` that follows the locale.
- **No colour-only signals**: every status (verdict, technique result, error) pairs a
  distinct icon glyph + a text label with the colour. Distinguishable in greyscale.
- Text contrast >= 4.5:1 in both light and dark schemes (see `assets/css/main.css`).
- An `aria-live` region announces "Verifying…", "Result ready", and error text; focus
  moves to the result heading on success and to the error alert on failure.
- `prefers-reduced-motion` disables the spinner animation and transitions.
- **Automated audit** via `@axe-core/playwright` asserting zero WCAG 2.1 A/AA violations on
  the EN upload view, the DE upload view, a success result card, the error state, and the
  challenge-state markup (`npm run test:a11y`). The **manual** NVDA + VoiceOver pass is a
  human sign-off (OPS-TODO #3) — axe covers only the automated half of the AC.

## Abuse-prevention (Turnstile) flow

The fronting Worker (SAM-161) can return `403 { error: "challenge_required", sitekey }` for
suspicious traffic. The UI handles this accessibly: it lazily loads the Cloudflare Turnstile
widget **only after a challenge** (never on initial page load — no default third-party
scripts), keeps the already-selected file in memory, and resubmits with the
`cf-turnstile-response` header. A `403 { error: "turnstile_failed" }` shows an accessible
retry without requiring re-selection.

## Layout

```
app.vue                  Root: <NuxtLayout>/<NuxtPage>
nuxt.config.ts           ssr:false, static preset, @nuxtjs/i18n (en+de), runtimeConfig
wrangler.jsonc           Cloudflare Pages config-as-code (no account_id; OPS deploys)
layouts/default.vue      Skip link + header/main/footer landmarks + <html lang>
pages/index.vue          Upload + privacy notice + result/error/challenge orchestration
components/
  UploadDropzone.vue     Keyboard-accessible drag-and-drop + <input type=file>
  ResultCard.vue         Technique-aware verdict + per-technique breakdown + manifest
  TechniqueRow.vue       One technique (metadata=authoritative, watermark=corroboration)
  TurnstileChallenge.vue Conditional Turnstile widget (challenge + challenge_failed)
  StatusIcon.vue         Decorative status glyphs (aria-hidden; text always accompanies)
  AppHeader/AppFooter/LanguageSwitcher.vue
composables/useDetection.ts  Upload -> POST /v1/public/detect -> status machine (no PII)
utils/verdict.ts         resolveVerdict(): (detected, metadata, watermark) -> copy key
types/detection.ts       ARCH 8.3 response types + edge 403 challenge body types
i18n/locales/en.json,de.json
assets/css/main.css      AA-contrast tokens, focus, .visually-hidden, reduced-motion
tests/unit/              vitest + @nuxt/test-utils (components, composable, verdict, i18n)
tests/a11y/              @playwright/test + @axe-core/playwright (zero-violation audit)
```

## Develop / test

This package uses npm (matching the repo's `package-lock.json` convention and the
`daku-detect-edge` sibling).

```bash
cd infra/cloudflare/daku-detect-web
npm install
npm run dev          # nuxi dev (local dev server)
npm test             # vitest run (unit: components, composable, verdict, i18n parity)
npm run typecheck    # nuxi typecheck (vue-tsc)
npm run lint         # eslint (flat config via @nuxt/eslint)
npm run generate     # nuxt generate -> .output/public (the Cloudflare Pages artifact)
npm run test:a11y    # playwright + axe (builds + serves the static artifact via wrangler)
```

Local dev against a non-same-origin API (e.g. preview): set
`NUXT_PUBLIC_DETECT_API_BASE=https://preview-detect.samsa.ai` before `npm run dev`. The
default (empty) makes the UI call a same-origin relative `/v1/public/detect`, which is the
production layout.

## OPS-TODO

Live steps a human operator must run; the pipeline only authors the app + config above. Per
`CLAUDE.md` Cloudflare safety, deploy to the **preview** account
(`<CLOUDFLARE_ACCOUNT_ID>`) first; the production account
(`<CLOUDFLARE_ACCOUNT_ID>`) is read-only for the pipeline.

1. **Create the Pages project + first deploy.** Build the artifact (`npm run generate`)
   and deploy `.output/public`:
   ```bash
   # Same-origin production layout (Pages + Worker share detect.samsa.ai): no API base needed.
   npm run generate
   CLOUDFLARE_ACCOUNT_ID=<preview-or-prod> npx wrangler pages deploy .output/public \
     --project-name daku-detect-web
   ```
   For a **non-same-origin** environment (e.g. preview UI calling a different API host), the
   API base must be baked in AT BUILD TIME — this is a static site, so a Pages env var set
   after the build does NOT reach the client (see OPS-TODO #4):
   ```bash
   NUXT_PUBLIC_DETECT_API_BASE=https://preview-detect.samsa.ai npm run generate
   CLOUDFLARE_ACCOUNT_ID=<preview> npx wrangler pages deploy .output/public \
     --project-name daku-detect-web-preview
   ```
   (Or create the project + connect the repo via the Cloudflare dashboard; if you do, set
   `NUXT_PUBLIC_DETECT_API_BASE` as a **build-time** variable so it is present during
   `nuxi generate`, not as a runtime/Functions variable.)

2. **Routing + DNS (REQUIRED — this is the deployable architecture).** The UI and the API
   share the apex host `detect.samsa.ai`. Because the SAM-161 Worker proxies **every** path
   it owns straight to the FastAPI origin (no path gate), set up the split as:
   - Cloudflare Pages **custom domain** = `detect.samsa.ai` (serves the static UI).
   - **Narrow the SAM-161 Worker route** to `detect.samsa.ai/v1/*` (NOT `detect.samsa.ai/*`)
     so only the API surface goes through the rate-limiting / no-PII Worker → origin, and
     everything else (`/`, `/_nuxt/*`, assets) is served by Pages. Without this narrowing
     the Worker would proxy `/` and `/_nuxt/*` to the origin and 404 the UI. This is also
     noted in `daku-detect-edge/README.md` OPS-TODO #5.
   - For preview, mirror with `preview-detect.samsa.ai` (Pages) + the Worker on
     `preview-detect.samsa.ai/v1/*`.

3. **Manual screen-reader pass (REQUIRED for the audit AC).** axe is automated-only. A human
   must run a manual pass with **NVDA** (Windows + Firefox) and **VoiceOver** (macOS +
   Safari) over the upload, result, error, and challenge views and sign off: landmarks +
   skip link work, the upload control is reachable + operable by keyboard via the
   "Choose file" button / native `<input type=file>` (the drop surface is a non-interactive
   `role="group"`; drag-and-drop is a pointer-only enhancement, not a keyboard path), the
   live-region announces status changes, focus lands on the result/alert, and the verdict +
   per-technique copy is comprehensible. Record the sign-off on SAM-162.

4. **API base (only if not same-origin) — must be set at BUILD TIME.** This is a static
   site (`ssr:false` + `nuxi generate`): Nuxt bakes `runtimeConfig.public` into the client
   bundle during prerender, so a Cloudflare Pages environment variable set *after* the build
   has NO effect on the deployed client. If the API is on a different host than the Pages UI,
   set `NUXT_PUBLIC_DETECT_API_BASE` **before `npm run generate`** (as shown in step 1), and
   re-deploy the freshly generated `.output/public`. The default (empty) is correct for the
   same-origin production layout in step 2.

5. **Turnstile sitekey.** The UI consumes the sitekey the Worker returns in a
   `challenge_required` 403 at runtime; ensure `TURNSTILE_SITEKEY` on the Worker is the real
   widget key (`daku-detect-edge` OPS-TODO #2) so challenged users can complete detection.

6. **EUPL-1.2 publication** of the whole `daku-detect` unit (origin + edge + this web UI) is
   handled in E5.6, not here.

7. **CI required-check** (optional): add a workflow running `npm ci && npm run lint &&
   npm run typecheck && npm test && npm run test:a11y` and add it to branch protection after
   observing it pass (mirrors the `daku-detect-edge` optional CI note).
