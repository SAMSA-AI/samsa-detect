// Detection composable: owns the upload -> POST /v1/public/detect -> result/error flow.
//
// No-PII: the selected File and the response live only in in-memory refs for the active
// session; nothing is logged or persisted. The File is retained across an edge Turnstile
// challenge (so the user does not re-select), and cleared on success / reset / reselect.
//
// Status machine:
//   idle -> uploading -> success                          (200)
//   idle -> uploading -> error                            (400/413/415/429/503/network)
//   idle -> uploading -> challenge                        (403 challenge_required)
//   challenge        -> uploading -> challenge_failed      (403 turnstile_failed)
//   challenge_failed -> uploading -> success/...           (retry with a fresh token)

import { computed, ref } from "vue";
import type { DetectResponse, EdgeChallengeBody } from "~/types/detection";

// No-PII: a user's local filename can itself carry identifying text (a person's name,
// a customer ID, a case number). The backend only needs the multipart part to carry SOME
// filename so it is classified as a file part (samsa-detect/app/api/detect/views.py reads
// the presence of a `filename` param, never its value, and sniffs the MIME from magic
// bytes). So we send a constant, content-free filename and never forward the real one.
const UPLOAD_FILENAME = "upload";

export type DetectionStatus =
  | "idle"
  | "uploading"
  | "success"
  | "error"
  | "challenge"
  | "challenge_failed";

/** i18n keys for every error/challenge message the composable can surface. */
export type DetectionMessageKey =
  | "error_too_large"
  | "error_unsupported"
  | "error_malformed"
  | "error_rate_limited"
  | "error_unavailable"
  | "error_network"
  | "error_generic"
  | "challenge_failed";

export function useDetection() {
  const config = useRuntimeConfig();
  const apiBase = (config.public.detectApiBase as string) || "";
  const endpoint = `${apiBase}/v1/public/detect`;

  const status = ref<DetectionStatus>("idle");
  const result = ref<DetectResponse | null>(null);
  const errorKey = ref<DetectionMessageKey | null>(null);
  const retryAfter = ref<number | null>(null);
  const challengeSitekey = ref<string | null>(null);

  // Retained for resubmission after a challenge. Not exposed; cleared on terminal states.
  // No-PII: we retain a sanitized `File` carrying the CONSTANT filename, never the original
  // `File`, so the user's real filename does not persist in memory past the moment of
  // selection (the filename can carry a name / customer ID / case number — see
  // UPLOAD_FILENAME). Storing the constant name on the object itself also guarantees the
  // multipart filename regardless of `FormData.append`'s blob-filename handling.
  const pendingFile = ref<File | null>(null);

  const isBusy = computed(() => status.value === "uploading");
  const inChallenge = computed(
    () => status.value === "challenge" || status.value === "challenge_failed",
  );

  function reset(): void {
    status.value = "idle";
    result.value = null;
    errorKey.value = null;
    retryAfter.value = null;
    challengeSitekey.value = null;
    pendingFile.value = null;
  }

  function parseRetryAfter(header: string | null): number | null {
    if (!header) return null;
    const seconds = Number(header);
    return Number.isFinite(seconds) && seconds >= 0 ? seconds : null;
  }

  /**
   * Enter a terminal, non-retryable error state. No-PII: only `challenge` /
   * `challenge_failed` need the retained File (to resubmit with a token); every other
   * terminal path has no retry that needs it, so drop the in-memory File reference here
   * rather than keeping it around until the next reset/reselect.
   */
  function fail(key: DetectionMessageKey, retry: number | null = null): void {
    status.value = "error";
    errorKey.value = key;
    retryAfter.value = retry;
    pendingFile.value = null;
  }

  async function readEdgeBody(response: Response): Promise<EdgeChallengeBody | null> {
    try {
      const data = (await response.json()) as EdgeChallengeBody;
      return data && typeof data.error === "string" ? data : null;
    } catch {
      return null;
    }
  }

  async function handle403(response: Response): Promise<void> {
    const body = await readEdgeBody(response);
    if (body?.error === "challenge_required") {
      challengeSitekey.value = body.sitekey ?? null;
      status.value = "challenge";
      return;
    }
    if (body?.error === "turnstile_failed") {
      // Keep the retained File: the user resubmits with a fresh token, no re-selection.
      status.value = "challenge_failed";
      errorKey.value = "challenge_failed";
      return;
    }
    // Any other 403: treat as a generic, non-retryable error (drops the retained File).
    fail("error_generic");
  }

  /**
   * Submit a file for detection. Pass `turnstileToken` when resubmitting after an edge
   * challenge; it is sent as the `cf-turnstile-response` header (read by the Worker, never
   * placed in the body). On the first call the bytes are retained as a NAMELESS Blob so a
   * challenge retry does not need the file again — and the real filename never persists.
   */
  async function detect(file?: File, turnstileToken?: string): Promise<void> {
    if (file) {
      // Selecting a new file invalidates a stale challenge, and immediately strips the
      // filename: retain a sanitized File carrying the constant name, never the original.
      challengeSitekey.value = null;
      pendingFile.value = new File([file], UPLOAD_FILENAME, { type: file.type });
    }
    const target = pendingFile.value;
    if (!target) {
      fail("error_generic");
      return;
    }

    status.value = "uploading";
    errorKey.value = null;
    retryAfter.value = null;
    result.value = null;

    const formData = new FormData();
    // `target` already carries the constant UPLOAD_FILENAME (the real name was stripped at
    // selection); pass it explicitly too so the multipart filename is constant regardless.
    formData.append("file", target, UPLOAD_FILENAME);

    const headers: Record<string, string> = {};
    if (turnstileToken) headers["cf-turnstile-response"] = turnstileToken;

    let response: Response;
    try {
      response = await fetch(endpoint, { method: "POST", body: formData, headers });
    } catch {
      fail("error_network");
      return;
    }

    if (response.status === 200) {
      try {
        result.value = (await response.json()) as DetectResponse;
      } catch {
        fail("error_generic");
        return;
      }
      status.value = "success";
      challengeSitekey.value = null;
      pendingFile.value = null;
      return;
    }

    switch (response.status) {
      case 400:
        fail("error_malformed");
        return;
      case 413:
        fail("error_too_large");
        return;
      case 415:
        fail("error_unsupported");
        return;
      case 403:
        await handle403(response);
        return;
      case 429:
        fail("error_rate_limited", parseRetryAfter(response.headers.get("Retry-After")));
        return;
      case 503:
        fail("error_unavailable", parseRetryAfter(response.headers.get("Retry-After")));
        return;
      default:
        fail("error_generic");
        return;
    }
  }

  return {
    status,
    result,
    errorKey,
    retryAfter,
    challengeSitekey,
    isBusy,
    inChallenge,
    detect,
    reset,
  };
}
