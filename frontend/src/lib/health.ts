/** Password health engine. Runs entirely on the client; only aggregate counts are reported. */
import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import * as common from "@zxcvbn-ts/language-common";
import * as en from "@zxcvbn-ts/language-en";
import type { ItemData } from "./items";
import { pwnedCount } from "./hibp";

let factory: ZxcvbnFactory | null = null;
export function zxcvbn(pw: string, inputs: string[] = []) {
  factory ??= new ZxcvbnFactory({ dictionary: { ...common.dictionary, ...en.dictionary }, graphs: common.adjacencyGraphs, translations: en.translations });
  return factory.check(pw.slice(0, 100), inputs);
}

export interface ItemHealth { id: string; name: string; score: number; weak: boolean; reusedWith: string[]; breached: number | null; old: boolean; ageDays: number | null; warning?: string }
export interface HealthSummary { score: number; total: number; weak: number; reused: number; breached: number; old: number; items: ItemHealth[]; breachCheckError?: string }

const OLD_DAYS = 365;

export async function analyze(items: { id: string; data: ItemData; updatedAt?: string }[], checkBreaches: boolean): Promise<HealthSummary> {
  const withPw = items.filter((i) => typeof i.data.password === "string" && (i.data.password as string).length > 0);
  const byPw = new Map<string, string[]>();
  for (const i of withPw) byPw.set(i.data.password!, [...(byPw.get(i.data.password!) ?? []), i.id]);
  let breachErr: string | undefined;
  const res: ItemHealth[] = [];
  for (const i of withPw) {
    const pw = i.data.password!;
    const z = zxcvbn(pw, [i.data.name, String(i.data.username ?? "")].filter(Boolean));
    let breached: number | null = null;
    if (checkBreaches && !breachErr) {
      try { breached = await pwnedCount(pw); } catch { breachErr = "couldn't reach Have I Been Pwned"; }
    }
    const changed = i.data.passwordChangedAt ?? i.data.createdAt ?? i.updatedAt;
    const ageDays = changed ? Math.floor((Date.now() - Date.parse(changed)) / 86400000) : null;
    res.push({ id: i.id, name: i.data.name, score: z.score, weak: z.score < 3, reusedWith: (byPw.get(pw) ?? []).filter((x) => x !== i.id),
      breached, old: ageDays !== null && ageDays > OLD_DAYS, ageDays, warning: z.feedback.warning ?? undefined });
  }
  const n = res.length || 1;
  const weak = res.filter((r) => r.weak).length, reused = res.filter((r) => r.reusedWith.length).length;
  const breached = res.filter((r) => (r.breached ?? 0) > 0).length, old = res.filter((r) => r.old).length;
  const score = res.length ? Math.max(0, Math.round(100 - (100 * (weak * 1 + reused * 1 + breached * 2 + old * 0.25)) / (n * 2))) : 100;
  return { score, total: res.length, weak, reused, breached, old, items: res, breachCheckError: breachErr };
}
