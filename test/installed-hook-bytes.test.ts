import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { isolateConfig } from "./helpers.js";

isolateConfig();

const { compile, loadEffectivePolicy } = await import("../src/policy.js");
const { claudeCodeAdapter } = await import("../src/adapters/claude-code.js");
const { codexAdapter } = await import("../src/adapters/codex.js");
const { hookPath } = await import("../src/adapters/claude-code.js");

/**
 * The hook layer is credited for the script that is INSTALLED, not for the
 * one herkos would generate. `herkos check` runs a freshly generated script,
 * so an installed one truncated right after its stamp line — the claim
 * intact, the enforcement gone — was credited and check printed PASS over
 * it. The installed bytes must equal the generated script. From an
 * independent review of the repo (2027-01-02).
 */
describe("an installed hook is credited only when it IS the generated script", () => {
  const keys = [
    "HOME",
    "HERKOS_CONFIG",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "HERKOS_CODEX_BIN",
  ];
  const prev: Record<string, string | undefined> = {};
  let home = "";
  let stubDir = "";

  beforeEach(() => {
    for (const k of keys) prev[k] = process.env[k];
    home = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-bytes-"));
    stubDir = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-stub-"));
    process.env.HOME = home;
    process.env.HERKOS_CONFIG = path.join(home, ".config", "herkos");
    process.env.CLAUDE_CONFIG_DIR = path.join(home, ".claude");
    process.env.CODEX_HOME = path.join(home, ".codex");
    for (const d of [
      process.env.HOME,
      process.env.HERKOS_CONFIG,
      process.env.CLAUDE_CONFIG_DIR,
      process.env.CODEX_HOME,
      stubDir,
    ])
      fs.mkdirSync(d!, { recursive: true });
    // Codex's own check of the generated prefix rules, stubbed to accept.
    const bin = path.join(stubDir, "codex-stub");
    fs.writeFileSync(
      bin,
      `#!/bin/sh\nprintf '{"matchedRules":[{}],"decision":"forbidden"}\\n'\n`,
      { mode: 0o755 },
    );
    process.env.HERKOS_CODEX_BIN = bin;
  });
  afterEach(() => {
    for (const k of keys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k]!;
    }
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(stubDir, { recursive: true, force: true });
  });

  /** Cut the installed script off right after the line that carries its stamp. */
  const truncateAfterStamp = (): void => {
    const f = hookPath();
    const lines = fs.readFileSync(f, "utf8").split("\n");
    const at = lines.findIndex((l) => /^#\s*herkos-stamp:/.test(l));
    expect(at).toBeGreaterThan(0);
    fs.writeFileSync(f, `${lines.slice(0, at + 1).join("\n")}\n`, {
      mode: 0o755,
    });
  };

  const withhold = (adapter: typeof claudeCodeAdapter, name: string): void => {
    const current = compile(loadEffectivePolicy());
    const cov = adapter.coverage!(current);
    expect(cov.length).toBeGreaterThan(0);
    for (const c of cov) expect(c.kinds, name).not.toContain("hook");
    expect(
      cov.every((c) => c.layers.join(" ").includes("STALE")),
      name,
    ).toBe(true);
  };

  it("Claude Code: verify and coverage see a script truncated after its stamp as stale", () => {
    const policy = compile(loadEffectivePolicy());
    claudeCodeAdapter.wire(policy);
    // Sanity: untouched, the installed script is the generated one.
    expect(claudeCodeAdapter.verify().ok).toBe(true);
    truncateAfterStamp();
    const v = claudeCodeAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.state).toBe("stale");
    expect(v.detail).toMatch(/truncated/);
    withhold(claudeCodeAdapter, "claude");
  });

  it("Codex: verify and coverage see a script truncated after its stamp as stale", () => {
    const policy = compile(loadEffectivePolicy());
    codexAdapter.wire(policy);
    expect(codexAdapter.verify().ok).toBe(true);
    truncateAfterStamp();
    const v = codexAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.state).toBe("stale");
    expect(v.detail).toMatch(/truncated/);
    withhold(codexAdapter, "codex");
  });
});
