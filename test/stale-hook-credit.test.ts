import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { isolateConfig } from "./helpers.js";

const cfg = isolateConfig();

const { compile, loadEffectivePolicy } = await import("../src/policy.js");
const { claudeCodeAdapter } = await import("../src/adapters/claude-code.js");
const { codexAdapter } = await import("../src/adapters/codex.js");

/**
 * A STALE installed hook must not be credited for enforcing the CURRENT
 * policy. `herkos check` proves the corpus against a FRESHLY generated
 * script, so the hook layer's credit comes from coverage() — and coverage
 * once granted it on "registered and file exists", letting a policy edited
 * without re-running `herkos init` (a rule re-enabled) pass check while the
 * installed script allowed the very payload the corpus blocked. The credit
 * now requires the installed script's stamp to equal the current policy's.
 */
describe("a stale installed hook is not credited for the current policy", () => {
  const keys = ["HOME", "HERKOS_CONFIG", "CLAUDE_CONFIG_DIR", "CODEX_HOME"];
  const prev: Record<string, string | undefined> = {};
  let home: string;
  let stubDir = "";

  const stub = (body: string): string => {
    const f = path.join(
      stubDir,
      `codex-${Math.random().toString(36).slice(2)}`,
    );
    fs.writeFileSync(f, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    return f;
  };
  const ACCEPTS = `printf '{"matchedRules":[{}],"decision":"forbidden"}\\n'`;
  // The user policy lives under HERKOS_CONFIG, which beforeEach repoints
  // into the temp home — resolve it at CALL time, not module load, or the
  // edit never reaches the compiler.
  const policyFile = (): string =>
    path.join(process.env.HERKOS_CONFIG!, "policy.json");
  const disableARule = (): void =>
    fs.writeFileSync(
      policyFile(),
      JSON.stringify({ disable: ["curl-pipe-shell"] }),
    );

  beforeEach(() => {
    for (const k of keys) prev[k] = process.env[k];
    home = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-stale-"));
    stubDir = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-stub-"));
    process.env.HOME = home;
    process.env.HERKOS_CONFIG = path.join(home, ".config", "herkos");
    process.env.CLAUDE_CONFIG_DIR = path.join(home, ".claude");
    process.env.CODEX_HOME = path.join(home, ".codex");
    for (const d of [
      process.env.HERKOS_CONFIG,
      process.env.CLAUDE_CONFIG_DIR,
      process.env.CODEX_HOME,
    ])
      fs.mkdirSync(d!, { recursive: true });
  });
  afterEach(() => {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(stubDir, { recursive: true, force: true });
    fs.rmSync(policyFile(), { force: true });
  });

  it("Claude Code: coverage withholds the hook layer and says STALE after a policy edit without init", () => {
    claudeCodeAdapter.wire(compile(loadEffectivePolicy()));
    disableARule();
    const current = compile(loadEffectivePolicy());
    const v = claudeCodeAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.state).toBe("stale");
    const cov = claudeCodeAdapter.coverage!(current);
    for (const c of cov) {
      // No rule may claim the hook layer off a script enforcing the older
      // never-list — including rules the edit never touched: the installed
      // hook cannot be carved per rule, so neither is the credit.
      expect(c.kinds).not.toContain("hook");
    }
    const withPatterns = cov.filter(
      (c) =>
        current.rules.find((r) => r.id === c.rule)?.pathRegex !== "" ||
        (current.rules.find((r) => r.id === c.rule)?.commandRegexes.length ??
          0) > 0,
    );
    expect(withPatterns.length).toBeGreaterThan(0);
    expect(
      withPatterns.every((c) => c.layers.join(" ").includes("STALE")),
    ).toBe(true);
  });

  it("Codex: coverage withholds the hook layer, and verify reports the older-policy hook file", () => {
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    disableARule();
    const current = compile(loadEffectivePolicy());
    const v = codexAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.state).toBe("stale");
    const cov = codexAdapter.coverage!(current);
    for (const c of cov) {
      expect(c.kinds).not.toContain("hook");
    }
    const shellScoped = cov.filter((c) =>
      current.rules.some(
        (r) =>
          r.id === c.rule &&
          (r.pathRegex !== "" || r.commandRegexes.length > 0) &&
          r.disposition !== "open",
      ),
    );
    expect(shellScoped.length).toBeGreaterThan(0);
    expect(shellScoped.every((c) => c.layers.join(" ").includes("STALE"))).toBe(
      true,
    );
  });
});
