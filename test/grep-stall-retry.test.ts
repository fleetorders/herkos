import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  BASELINE,
  loadEffectivePolicy,
  ruleHoldsPath,
  validatePolicy,
} from "../src/policy.js";

// The suite must never read THIS machine's user policy: point herkos at an empty dir.
process.env.HERKOS_CONFIG = fs.mkdtempSync(
  path.join(os.tmpdir(), "herkos-test-cfg-"),
);

// The stall is injected where the evaluator meets the machine: the first
// `stall.timeouts` greps come back exactly as spawnSync reports a real one,
// and every later grep runs for real. `stall.kill` makes the next grep die by
// a signal instead, the other way a grep fails to finish.
const stall = vi.hoisted(() => ({ timeouts: 0, kill: false, seen: 0 }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const real = actual.spawnSync;
  const spawnSync = ((cmd: string, args: string[], opts: unknown) => {
    if (cmd !== "grep") return real(cmd, args, opts as never);
    stall.seen++;
    if (stall.kill) {
      stall.kill = false;
      return { status: null, signal: "SIGKILL", stdout: "", stderr: "" };
    }
    if (stall.timeouts > 0) {
      stall.timeouts--;
      return {
        status: null,
        signal: "SIGTERM",
        stdout: "",
        stderr: "",
        error: Object.assign(new Error("spawnSync grep ETIMEDOUT"), {
          code: "ETIMEDOUT",
        }),
      };
    }
    return real(cmd, args, opts as never);
  }) as typeof real;
  return { ...actual, spawnSync };
});

describe("a grep evaluation that times out", () => {
  const policy = loadEffectivePolicy();

  beforeEach(() => {
    stall.timeouts = 0;
    stall.kill = false;
    stall.seen = 0;
  });

  it("is evaluated once more — one stalled grep on a loaded machine is not a refused rule", () => {
    stall.timeouts = 1;
    const v = validatePolicy(policy);
    expect(v.errors).toEqual([]);
    // More than one grep ran, so the retry really replaced the timed-out one.
    expect(stall.seen).toBeGreaterThan(1);
  });

  it("still refuses the rule when every evaluation times out — a slow pattern is not hidden", () => {
    stall.timeouts = Number.POSITIVE_INFINITY;
    const v = validatePolicy(policy);
    expect(
      v.errors.some(
        (e) =>
          e.includes("its patterns could not be checked") &&
          e.includes("grep did not finish within 60s on 2 attempts"),
      ),
    ).toBe(true);
  });

  it("is retried on the discover path too (ruleHoldsPath), which asks grep the same way", () => {
    const rule = BASELINE.find((r) => (r.paths ?? []).length > 0)!;
    const heldPath = rule.paths![0]!;
    stall.timeouts = 1;
    expect(ruleHoldsPath(rule, heldPath)).toBe(true);
    expect(stall.seen).toBe(2);
  });

  it("reports a grep that died by a signal at once, without a second try", () => {
    const rule = BASELINE.find((r) => (r.paths ?? []).length > 0)!;
    stall.kill = true;
    expect(() => ruleHoldsPath(rule, rule.paths![0]!)).toThrow(
      /stopped by SIGKILL/,
    );
    expect(stall.seen).toBe(1);
  });
});
