// Rate limiting via a single Durable Object (SAM-161 / E5.3).
//
// One DO class serves all three windows from ARCHITECTURE.md section 4.5:
//   - per-IP minute (30/min)  and per-IP day (1000/day): a per-IP DO instance.
//   - global second (100/sec): one fixed-name "__system__" DO instance.
//
// The native `[[ratelimit]]` binding only supports 10s/60s windows, so it cannot express
// the daily limit; a DO gives all three deterministically and testably.
//
// NO-PII (Code Measure 2.1):
//   - The per-IP DO name is an HMAC pseudonym computed in the Worker (see index.ts), NOT
//     the raw IP, and rotates daily (HMAC input includes the UTC date), so a pseudonym is
//     unlinkable across days and not brute-forceable without RATE_LIMIT_HMAC_KEY.
//   - This DO stores ONLY integer counters keyed by window. It never stores or logs the IP
//     or the pseudonym; the pseudonym exists only as the transient routing name.
//   - An alarm prunes stale window keys so per-day DOs (whose name rotates away) do not
//     retain state.
import { LIMITS, RETRY_AFTER_SECONDS } from "./config";
import type { RateLimitKind, RateLimitResult } from "./types";

const LIMIT_FOR: Record<RateLimitKind, number> = {
  minute: LIMITS.PER_IP_PER_MINUTE,
  day: LIMITS.PER_IP_PER_DAY,
  second: LIMITS.SYSTEM_PER_SECOND,
};

const WINDOW_MS: Record<RateLimitKind, number> = {
  minute: 60_000,
  day: 86_400_000,
  second: 1_000,
};

/** Compute the integer window bucket id for `kind` at time `now` (ms). */
function windowId(kind: RateLimitKind, now: number): number {
  return Math.floor(now / WINDOW_MS[kind]);
}

/** Storage key for a window's counter, e.g. "minute:29384710". */
function counterKey(kind: RateLimitKind, id: number): string {
  return `${kind}:${id}`;
}

/** Build a passing/failing result for a window given the post-increment count. */
function resultFor(kind: RateLimitKind, count: number): RateLimitResult {
  const limit = LIMIT_FOR[kind];
  const allowed = count <= limit;
  return {
    allowed,
    retryAfter: allowed ? 0 : RETRY_AFTER_SECONDS[kind],
    limit,
    remaining: Math.max(0, limit - count),
    kind,
  };
}

/**
 * Durable Object holding fixed-window counters. The Worker calls it with a JSON body
 * `{ kinds: RateLimitKind[] }`; the DO increments each requested window's current-bucket
 * counter and returns the FIRST breached window (or the tightest-remaining allow). Windows
 * are checked in the order supplied, so the Worker controls precedence (per-IP minute then
 * day; system second on its own DO).
 */
export class RateLimiterDO {
  private readonly state: DurableObjectState;

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const { kinds } = (await request.json()) as { kinds: RateLimitKind[] };
    const now = Date.now();

    // Serialize concurrent requests to this DO so counter increments cannot race.
    const result = await this.state.blockConcurrencyWhile(async () => {
      let firstBreach: RateLimitResult | null = null;
      let tightestAllow: RateLimitResult | null = null;

      // Increment EVERY requested window (so e.g. an over-minute request still advances the
      // daily counter), then report the first breached window in the supplied order.
      for (const kind of kinds) {
        const id = windowId(kind, now);
        const key = counterKey(kind, id);
        const current = ((await this.state.storage.get<number>(key)) ?? 0) + 1;
        await this.state.storage.put(key, current);

        const r = resultFor(kind, current);
        if (!r.allowed) {
          if (firstBreach === null) firstBreach = r; // keep the first in supplied order
        } else if (!tightestAllow || r.remaining < tightestAllow.remaining) {
          tightestAllow = r;
        }
      }

      // Schedule pruning of stale windows. Re-armed each request; cheap and idempotent.
      await this.scheduleAlarm(now);

      return firstBreach ?? tightestAllow!;
    });

    return Response.json(result);
  }

  /** Arm a single alarm one day out (covers the longest window) if none is pending. */
  private async scheduleAlarm(now: number): Promise<void> {
    const existing = await this.state.storage.getAlarm();
    if (existing === null) {
      await this.state.storage.setAlarm(now + WINDOW_MS.day);
    }
  }

  /** Prune counter keys whose window has fully elapsed; let the DO go idle when empty. */
  async alarm(): Promise<void> {
    const now = Date.now();
    const all = await this.state.storage.list<number>();
    const stale: string[] = [];
    for (const key of all.keys()) {
      const [kind, idStr] = key.split(":");
      const k = kind as RateLimitKind;
      if (WINDOW_MS[k] === undefined) continue;
      const id = Number(idStr);
      // A window is stale once we are past its bucket (current bucket id is larger).
      if (id < windowId(k, now)) stale.push(key);
    }
    if (stale.length > 0) await this.state.storage.delete(stale);

    // If counters remain (an active window), re-arm; otherwise let the DO evict.
    const remaining = await this.state.storage.list<number>({ limit: 1 });
    if (remaining.size > 0) await this.state.storage.setAlarm(now + WINDOW_MS.day);
  }
}
