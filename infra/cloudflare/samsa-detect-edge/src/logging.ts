// No-PII structured logger (Code of Practice Measure 2.1).
//
// This is the ONLY logging path in the Worker. It accepts the closed `DecisionLog` shape,
// which by construction cannot carry a request body, client IP, User-Agent, URL, headers,
// or any other PII field. There is deliberately no overload that takes a Request, Headers,
// or arbitrary object, so no call site can leak PII through logging.
import type { DecisionLog, Env } from "./types";

export function logDecision(env: Env, fields: DecisionLog): void {
  // Test-only sink lets tests assert the logged fields never contain PII. It carries the
  // same closed shape, so it is not a PII channel.
  if (env.__TEST_LOG_SINK) {
    env.__TEST_LOG_SINK.push(fields);
    return;
  }
  // Production: emit a single structured line. Only the closed DecisionLog fields are
  // serialized; nothing here references the request body, IP, or User-Agent.
  console.log(JSON.stringify({ source: "samsa-detect-edge", ...fields }));
}
