import { describe, expect, it } from "vitest";
import en from "~/i18n/locales/en.json";
import de from "~/i18n/locales/de.json";

// Recursively collect dotted key paths from a nested locale object.
function keyPaths(obj: Record<string, unknown>, prefix = ""): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      out.push(...keyPaths(v as Record<string, unknown>, path));
    } else {
      out.push(path);
    }
  }
  return out;
}

// Collect every leaf string value.
function leafValues(obj: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const v of Object.values(obj)) {
    if (typeof v === "string") out.push(v);
    else if (v && typeof v === "object" && !Array.isArray(v)) {
      out.push(...leafValues(v as Record<string, unknown>));
    }
  }
  return out;
}

describe("i18n locale parity (EN + DE, Phase 1)", () => {
  const enKeys = keyPaths(en as Record<string, unknown>).sort();
  const deKeys = keyPaths(de as Record<string, unknown>).sort();

  it("every English key exists in German", () => {
    const missing = enKeys.filter((k) => !deKeys.includes(k));
    expect(missing, `missing in de.json: ${missing.join(", ")}`).toEqual([]);
  });

  it("every German key exists in English (no orphan keys)", () => {
    const extra = deKeys.filter((k) => !enKeys.includes(k));
    expect(extra, `orphan keys in de.json: ${extra.join(", ")}`).toEqual([]);
  });

  it("German copy uses informal pronouns only (no Sie/Ihr/Ihre/Ihnen)", () => {
    const formal = /\b(Sie|Ihr|Ihre|Ihrer|Ihrem|Ihren|Ihnen)\b/;
    const offenders = leafValues(de as Record<string, unknown>).filter((v) => formal.test(v));
    expect(offenders, `formal pronouns found: ${offenders.join(" | ")}`).toEqual([]);
  });

  it("carries the exact English privacy notice (verbatim AC)", () => {
    expect((en as { privacy: { notice: string } }).privacy.notice).toBe(
      "We do not retain your upload. Verification is performed in memory and discarded.",
    );
  });
});
