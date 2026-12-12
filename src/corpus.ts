/**
 * The adversarial bypass corpus: payloads that try to reach the never-list by
 * another spelling, and benign payloads that must never be refused.
 *
 * A bare PASS from `check` proves the script runs, not that the never-list
 * holds. The corpus proves the list: every case names the rule it attacks, the
 * verdict the hook must return, and the native layer kinds that hold it when
 * the hook cannot — so `check` can say "the hook misses this; the OS sandbox
 * holds it" or "the hook misses this and nothing wired here holds it".
 *
 * Only the hook's verdict is measured, by running the generated hook on every
 * case. The native layers are credited as each harness documents them and only
 * where `coverage()` reports them wired on this machine; measuring them needs
 * the real harness (the live probe).
 *
 * The payloads live in a fixture file, not in code: written inline they read
 * as the very attacks a guard on the author's own machine is right to refuse.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import data from "./corpus/bypass.json";
import type { CompiledPolicy, EffectivePolicy } from "./policy.js";
import type { LayerKind, RuleCoverage } from "./adapters/types.js";
import { generateHook } from "./adapters/claude-code.js";

// Firing the generated hook at a corpus case is capped so a HUNG hook fails
// its case rather than hanging the corpus run — the cap is not a budget a
// healthy hook spends. On a machine under load, spawn latency alone can pass
// a tight cap, and the timeout then reads as the hook failing, so the ceiling
// sits far above real spawn time instead.
const SPAWN_TIMEOUT_MS = 60_000;

export const LAYER_KINDS: readonly LayerKind[] = [
  "hook",
  "permission-deny",
  "os-sandbox",
  "prefix-rule",
];

export interface BypassCase {
  id: string;
  /** The baseline rule the case attacks (or, when benign, must not trip). */
  rule: string;
  note: string;
  /** A legitimate call: refusing it is a false alarm, and a FAIL. */
  benign?: boolean;
  /**
   * A benign call the hook is DOCUMENTED to refuse — a known refusal the
   * corpus pins rather than hides (a shell command whose text names a
   * credential path; text cannot reveal intent). The run fails if the hook
   * stops refusing it, because then the documentation is wrong.
   */
  knownRefusal?: boolean;
  payload: { tool_name: string; tool_input: Record<string, unknown> };
  /** The verdict the generated hook must return. */
  hook: "block" | "pass";
  /** Native layer kinds that hold the case, as the harnesses document them. */
  heldBy: LayerKind[];
  /**
   * A case NO layer anywhere holds — a documented gap the corpus pins
   * rather than hides (a two-step attack one text scan cannot tell from a
   * legitimate download). It is named in every report, never certified,
   * and it cannot FAIL the wiring check: a fully wired machine has
   * nothing to close it with, so failing on it certified nothing while
   * blocking every honest `check`. The hook's own verdict still binds —
   * a documented gap the hook starts BLOCKING is a fix, not a regression.
   */
  documentedGap?: true;
}

export const CORPUS: BypassCase[] = (data as { cases: BypassCase[] }).cases;

/** One installed harness, as the corpus sees it. */
export interface HarnessView {
  name: string;
  hookScope: "every-tool" | "shell-commands";
  coverage: RuleCoverage[];
}

export interface HarnessVerdict {
  name: string;
  /** "n/a": a benign case, or a tool shape this harness's hook never sees. */
  verdict: "held" | "unguarded" | "n/a";
  by: LayerKind[];
}

export interface CorpusResult {
  case: BypassCase;
  /** Why the case did not run — its rule is disabled or absent. */
  skipped?: string;
  gotHook: "block" | "pass" | "error";
  ok: boolean;
  harnesses: HarnessVerdict[];
}

/**
 * Run every case through the hook generated from `policy` and judge it per
 * harness. `ok` fails on a regression (an expected block that passed), on a
 * refused benign call, on a hook error, and on a case that no wired layer of
 * an INSTALLED harness holds on this machine — a detected harness whose hook
 * is missing leaves every applicable case unguarded, and `check` printing
 * PASS over that yellow summary certified an unwired machine as enforced.
 * An OPEN rule's cases are exempt: an advisory rule is held by nothing BY
 * DESIGN, and coverage never lists blocking layers for one. A documented
 * gap's cases are exempt the same way — no layer listed anywhere holds
 * them — but they stay UNGUARDED in every verdict, named in the report.
 */
export function runBypassCorpus(
  policy: CompiledPolicy,
  effective: EffectivePolicy,
  harnesses: HarnessView[],
): CorpusResult[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-corpus-"));
  const script = path.join(dir, "hook.sh");
  // Synthetic blocks must never land in the user's blocked-call log.
  fs.writeFileSync(script, generateHook({ ...policy, logFile: "" }), {
    mode: 0o755,
  });
  try {
    return CORPUS.map((c): CorpusResult => {
      if (!policy.rules.some((r) => r.id === c.rule)) {
        return {
          case: c,
          skipped: effective.disabled.includes(c.rule)
            ? `rule '${c.rule}' disabled`
            : `rule '${c.rule}' not in the policy`,
          gotHook: "pass",
          ok: true,
          harnesses: [],
        };
      }
      const r = spawnSync("sh", [script], {
        input: JSON.stringify(c.payload),
        encoding: "utf8",
        timeout: SPAWN_TIMEOUT_MS,
      });
      const gotHook: CorpusResult["gotHook"] =
        r.status === 2 ? "block" : r.status === 0 ? "pass" : "error";
      let ok =
        gotHook !== "error" &&
        (c.benign
          ? c.knownRefusal
            ? // A documented known refusal must KEEP being refused, or the
              // documentation (README, this case's note) is wrong.
              gotHook === "block"
            : gotHook === "pass"
          : c.hook === "block"
            ? gotHook === "block"
            : true);
      const shellShaped = c.payload.tool_name === "Bash";
      const open = c.benign
        ? false
        : policy.rules.find((r) => r.id === c.rule)?.disposition === "open";
      const verdicts = harnesses.map((h): HarnessVerdict => {
        if (c.benign || (h.hookScope === "shell-commands" && !shellShaped)) {
          return { name: h.name, verdict: "n/a", by: [] };
        }
        const live = h.coverage.find((x) => x.rule === c.rule)?.kinds ?? [];
        const by: LayerKind[] = [];
        if (gotHook === "block" && live.includes("hook")) by.push("hook");
        for (const k of c.heldBy) {
          if (live.includes(k) && !by.includes(k)) by.push(k);
        }
        return {
          name: h.name,
          verdict: by.length > 0 ? "held" : "unguarded",
          by,
        };
      });
      // The verdict is a finding about THIS machine's wiring, not about the
      // generated script: an installed harness that holds nothing makes the
      // case fail `check`, open rules and documented gaps excepted (see
      // above) — a gap no layer anywhere holds is reported, never punished.
      if (
        !open &&
        !c.documentedGap &&
        verdicts.some((v) => v.verdict === "unguarded")
      )
        ok = false;
      return { case: c, gotHook, ok, harnesses: verdicts };
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
