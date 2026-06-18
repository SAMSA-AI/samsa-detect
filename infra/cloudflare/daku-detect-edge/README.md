# daku-detect-edge

Cloudflare Worker fronting `detect.samsa.ai` (the public AI-content detection API,
`daku-detect`). It is the public abuse-prevention layer required by ARCHITECTURE.md
section 4.5, satisfying SAM-161 / E5.3 and OPS-TODO #8 in `k8s/daku-detect/README.md`.

This package is **config-as-code only**. The live provisioning steps a coding session
cannot perform (Bot Fight toggle, Turnstile keys, `wrangler deploy`, route binding, DNS,
secrets, the IP-header Transform Rule) are enumerated under [OPS-TODO](#ops-todo).

## What the Worker enforces

- **Rate limits** (ARCH 4.5): 30 requests / IP / minute, 1000 / IP / day, and a global
  100 requests / second across the system. A breach returns `429` with a `Retry-After`
  header. Per-IP limits are checked first, so one abusive IP cannot exhaust the global
  budget for everyone else.
- **Turnstile challenge for suspicious traffic**: traffic with a low Cloudflare bot score
  (when Bot Management / Super Bot Fight is enabled) or a missing User-Agent must solve a
  Cloudflare Turnstile challenge and resubmit with the `cf-turnstile-response` header.
- **No request-body logging** (Code of Practice Measure 2.1): Cloudflare invocation logging
  is disabled in `wrangler.jsonc` (`observability.enabled = false`, no Logpush), and the
  Worker code never reads the request body for logging.
- **Verbatim pass-through** (ARCH 13.2): the origin response is returned unmodified (no
  header stripping, no body rewriting).

Bot Fight Mode itself is a separate zone-level dashboard control (see OPS-TODO); it is not
configured in code.

## No-PII contract (Code Measure 2.1)

The Worker may use the client IP **ephemerally** for rate limiting, but it never logs or
persists the IP, User-Agent, or request body, and it forwards only a coarse region bucket
to the origin.

- **Rate-limit keying.** The per-IP Durable Object is addressed by an HMAC pseudonym,
  `HMAC-SHA256(RATE_LIMIT_HMAC_KEY, ip + ":" + utcDate)`, not the raw IP. The secret salt
  makes the pseudonym non-brute-forceable; folding the UTC date into the HMAC input makes
  yesterday's pseudonym unlinkable to today's. The Durable Object stores only integer
  counters keyed by window and never stores or logs the IP or the pseudonym.
- **Region forwarding.** The Worker computes the coarse bucket `eu | us | other` from the
  trusted `request.cf.country` (never the spoofable inbound `CF-IPCountry` header) and
  forwards only that bucket in the custom `X-Samsa-Region-Bucket` header. A custom header is
  not stripped by Cloudflare on the origin hop (unlike `CF-IPCountry` to non-proxied
  origins), so this is deployment-independent. `daku-detect`'s detection endpoint reads
  `X-Samsa-Region-Bucket` first and falls back to `CF-IPCountry`; only the coarse bucket is
  ever persisted there.
- **Request sanitization.** The request forwarded to the origin is built from a minimal
  safe-header allowlist (`Content-Type`, `Accept`); `User-Agent`, `Cookie`, `Authorization`,
  and all IP/forwarding headers are dropped. This is defense-in-depth: Cloudflare re-adds
  `CF-Connecting-IP` (and may add `X-Forwarded-For` / `True-Client-IP`) on the edge-to-origin
  hop after the Worker runs, which is handled by the IP-header Transform Rule in OPS-TODO #6.
- **Logging.** The only logging path (`logDecision`) accepts a closed shape carrying just an
  event name, the coarse region bucket, the decision, and the HTTP status. No call site can
  log a body, IP, or User-Agent.

## Layout

```
src/
  index.ts        Worker entry: fetch orchestration + per-IP HMAC pseudonym
  config.ts       Limit thresholds, body cap, header + endpoint constants
  rate-limit.ts   RateLimiterDO Durable Object (per-IP minute+day, global second)
  turnstile.ts    Suspicious-traffic detection + Turnstile siteverify
  region.ts       request.cf.country -> coarse eu|us|other bucket (trusted signal only)
  sanitize.ts     Sanitized origin request (safe-header allowlist + region bucket)
  responses.ts    429 (+Retry-After), 403 challenge/forbidden, 413, CORS
  logging.ts      No-PII structured logger (closed DecisionLog shape)
  types.ts        Env bindings + shared types
test/             vitest + @cloudflare/vitest-pool-workers (no live Cloudflare calls)
```

## Develop / test

This package uses npm (matching the repo's `package-lock.json` convention).

```bash
cd infra/cloudflare/daku-detect-edge
npm install
npm test            # vitest run (workerd via @cloudflare/vitest-pool-workers)
npm run typecheck   # tsc --noEmit
npm run check       # wrangler deploy --dry-run (config validity; no deploy)
```

## OPS-TODO

Live steps a human operator must run; the pipeline only authors the config above. Per
`CLAUDE.md` Cloudflare safety, deploy to the **preview** account
(`<CLOUDFLARE_ACCOUNT_ID>`) first; the production account
(`<CLOUDFLARE_ACCOUNT_ID>`) is read-only for the pipeline.

1. **Bot Fight Mode**: enable in the Cloudflare dashboard (Security -> Bots) for the
   `samsa.ai` zone. Bot Fight alone does **not** expose `request.cf.botManagement.score` to
   the Worker; for the Worker's score-threshold path to activate, enable **Bot Management /
   Super Bot Fight Mode**. Without it the Worker falls back to its empty-User-Agent
   heuristic, and Bot Fight + the rate limits remain the primary controls.
2. **Turnstile widget + keys**: create a Turnstile widget, set `TURNSTILE_SITEKEY` (var),
   and `wrangler secret put TURNSTILE_SECRET`.
3. **Rate-limit HMAC secret**: `wrangler secret put RATE_LIMIT_HMAC_KEY` with a high-entropy
   random value (salts the per-IP Durable Object pseudonym). Rotate per security policy.
4. **Deploy**: `CLOUDFLARE_ACCOUNT_ID=<preview-or-prod> wrangler deploy`. The Durable Object
   migration (`v1`) applies on first deploy.
5. **Route binding + origin hostname**: set the Worker `routes` to `detect.samsa.ai/*` (and
   `preview-detect.samsa.ai/*`) and set `ORIGIN_URL` to the origin hostname. IMPORTANT: the
   ingress routes by `Host` (overlays under `k8s/daku-detect` match `detect.samsa.ai` /
   `preview-detect.samsa.ai`). Cloudflare sets a subrequest's `Host` to match the fetch URL
   and ignores a manually-set `Host` header, so the Worker fetches the **public host** URL
   (the inbound `detect.samsa.ai`) and redirects the connection to the origin via
   `cf.resolveOverride = <ORIGIN_URL host>`. The origin therefore sees `Host: detect.samsa.ai`
   (ingress matches) while the bytes reach the configured origin, with no loop back through
   the Worker route. Requirements for `ORIGIN_URL`'s host: it must be a record **in the same
   Cloudflare zone and proxied (orange-cloud)** -- `resolveOverride` only accepts an in-zone
   proxied hostname (CF docs). Provision e.g. `origin-detect.samsa.ai` (proxied, pointing at
   the ingress LB); the ingress already accepts the forwarded `detect.samsa.ai` Host, so no
   ingress host change is needed.

   **Coexistence with the static UI (SAM-162):** once the `daku-detect-web` static UI is
   deployed to Cloudflare Pages on the same apex host, set this Worker's route to
   `detect.samsa.ai/v1/*` (and `preview-detect.samsa.ai/v1/*`), NOT `detect.samsa.ai/*`.
   The Worker forwards every path it owns to the API origin with no path gate, so a `/*`
   route would proxy `/` and `/_nuxt/*` to the origin and 404 the Pages UI; scoping to
   `/v1/*` keeps the API behind the Worker while Pages serves the UI for all other paths.
6. **Strip visitor-IP headers on the origin hop (REQUIRED for no-PII)**: Cloudflare re-adds
   `CF-Connecting-IP` (and may add `X-Forwarded-For` / `True-Client-IP`) on the
   edge-to-origin hop after the Worker runs, which Worker code cannot strip. The zone-level
   "Remove visitor IP headers" Managed Transform is **not** route-scopable, and other Samsa
   services (e.g. the R2 / download Workers) legitimately read `CF-Connecting-IP`, so do not
   enable it zone-wide. Instead create a **request-header Transform Rule** (Rules -> Transform
   Rules -> Modify Request Header, or an `http_request_late_transform` Ruleset / Snippet) that
   removes `CF-Connecting-IP`, `X-Forwarded-For`, `True-Client-IP`, **and** `X-Samsa-Edge`.

   **Match on the `X-Samsa-Edge` marker, NOT on `http.host`.** The Worker sets `X-Samsa-Edge: 1`
   on its origin subrequest only; the inbound browser request never carries it. A
   `http.host`-scoped rule would also match the browser's initial request to `detect.samsa.ai`
   (the subrequest keeps that Host), stripping `CF-Connecting-IP` before the Worker reads it --
   and the Worker fails closed with `503` whenever that header is absent, taking the public API
   down. Use an expression that fires only on the marked origin subrequest, e.g.:

   ```
   any(http.request.headers["x-samsa-edge"][*] eq "1")
   ```

   Removing `X-Samsa-Edge` in the same rule keeps the internal marker off the origin.
   **Verify (preview, before prod)**: point the route at a temporary header-echo origin (or
   use Cloudflare Trace) and confirm (a) the three IP headers and `X-Samsa-Edge` are absent
   from what the origin receives, and (b) a normal browser request still succeeds (the Worker
   returns 2xx, not 503), proving the inbound `CF-Connecting-IP` was preserved.
7. **DNS**: ensure `detect.samsa.ai` resolves (also tracked in `k8s/daku-detect/README.md`
   OPS-TODO #2); the Worker route sits in front of the ingress.
8. **CF secrets**: `TURNSTILE_SECRET`, `RATE_LIMIT_HMAC_KEY` (and any per-env `ORIGIN_URL`
   override) via `wrangler secret put`.
9. **CI required-check** (optional): add `.github/workflows/daku-detect-edge-ci.yml` to
   branch protection after observing it pass.
