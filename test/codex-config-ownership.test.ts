import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { isolateConfig } from "./helpers.js";

const cfg = isolateConfig();

const { compile, loadEffectivePolicy } = await import("../src/policy.js");
const { codexAdapter } = await import("../src/adapters/codex.js");

/**
 * Ownership of the Codex config surface: uninstall must remove exactly what
 * herkos put there — never a table the user wrote themselves just because it
 * SPELLS like hers, and never a config that would not parse after her append.
 * The cases come from an independent review of the repo (2026-12-19).
 */
describe("ownership of the Codex config surface", () => {
  let home = "";
  let stubDir = "";
  let prevHome: string | undefined;
  let prevBin: string | undefined;

  const stub = (body: string): string => {
    const f = path.join(
      stubDir,
      `codex-${Math.random().toString(36).slice(2)}`,
    );
    fs.writeFileSync(f, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    return f;
  };
  const ACCEPTS = `printf '{"matchedRules":[{}],"decision":"forbidden"}\\n'`;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-codexown-"));
    stubDir = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-stub-"));
    prevHome = process.env.CODEX_HOME;
    prevBin = process.env.HERKOS_CODEX_BIN;
    process.env.CODEX_HOME = home;
  });
  afterEach(() => {
    if (prevHome === undefined) delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = prevHome;
    if (prevBin === undefined) delete process.env.HERKOS_CODEX_BIN;
    else process.env.HERKOS_CODEX_BIN = prevBin;
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(stubDir, { recursive: true, force: true });
  });

  const configToml = (): string => path.join(home, "config.toml");

  it('uninstall leaves the user\'s own [permissions."herkos"] table alone when init refused the collision', () => {
    // init refuses (the table would be defined twice) and writes nothing;
    // uninstall once deleted the user's table anyway because the SHAPE alone
    // read as hers. No markers, no ownership record: not hers, it stays.
    const user = [
      'default_permissions = "my-profile"',
      "",
      "[permissions.my-profile]",
      'extends = ":workspace"',
      "",
      '[permissions."herkos"]',
      "description = \"the user's own table, not herkos's\"",
      'extends = ":workspace"',
      "",
    ].join("\n");
    fs.writeFileSync(configToml(), user);
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow();
    expect(fs.readFileSync(configToml(), "utf8")).toBe(user);
    const r = codexAdapter.unwire();
    const after = fs.readFileSync(configToml(), "utf8");
    expect(after).toContain('[permissions."herkos"]');
    expect(after).toContain('default_permissions = "my-profile"');
    expect(r.detail).toMatch(/no ownership evidence/);
  });

  it("uninstall still takes herkos's own table after a rewriting tool stripped her markers — the ownership record is the evidence", () => {
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    // A rewriting tool: comment lines (her markers) dropped — and the marker
    // comment stripped off the root line's tail, so no marker survives
    // anywhere — and the table re-quoted. Shape alone is ambiguous; the
    // record wire left says the config is hers, so the unmarked table and
    // selector still go.
    const stripped = fs
      .readFileSync(configToml(), "utf8")
      .split("\n")
      .filter((l) => !l.trim().startsWith("#"))
      .map((l) => l.replace(/\s*#.*$/, ""))
      .join("\n")
      .replace("[permissions.herkos]", '[permissions."herkos"]');
    fs.writeFileSync(configToml(), stripped);
    codexAdapter.unwire();
    const after = fs.readFileSync(configToml(), "utf8");
    expect(after).not.toContain("permissions");
    expect(after).not.toContain("default_permissions");
  });

  it("init refuses a dotted-key definition of the profile and writes nothing", () => {
    // `permissions.herkos.extends = …` in the root section defines the same
    // table herkos appends; the structural duplicate check does not model
    // dotted keys, and the written file was TOML Codex refuses to load. The
    // whole proposed document is PARSED before a byte is written now.
    const user = 'permissions.herkos.extends = ":workspace"\n';
    fs.writeFileSync(configToml(), user);
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      /would not parse as TOML/,
    );
    expect(fs.readFileSync(configToml(), "utf8")).toBe(user);
  });

  it("init refuses an inline root permissions table and writes nothing", () => {
    const user = 'permissions = { herkos = { extends = ":workspace" } }\n';
    fs.writeFileSync(configToml(), user);
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      /would not parse as TOML/,
    );
    expect(fs.readFileSync(configToml(), "utf8")).toBe(user);
  });

  it("verify() demands the profile as structure — a marker inside developer_instructions prose is not a profile", () => {
    // The BEGIN marker read as plain text once proved "present": an example
    // config quoted in the user's prose passed verification and drew
    // OS-sandbox credit while no real table (and no deny entries) existed.
    const prose = [
      'default_permissions = "herkos"',
      "",
      'developer_instructions = """',
      "# >>> herkos managed (do not edit between markers) >>>",
      "[permissions.herkos]",
      'description = "an example, in a string"',
      "# <<< herkos managed <<<",
      '"""',
      "",
    ].join("\n");
    fs.writeFileSync(configToml(), prose);
    const v = codexAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.detail).toMatch(/not present/);
    const cov = codexAdapter.coverage!(compile(loadEffectivePolicy()));
    expect(cov.find((c) => c.rule === "ssh-private-keys")!.kinds).not.toContain(
      "os-sandbox",
    );
  });

  it("verify() reports a thinned profile as stale and coverage withholds the OS-deny credit", () => {
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const thinned = fs
      .readFileSync(configToml(), "utf8")
      .replace('"~/.ssh" = "deny"\n', "");
    fs.writeFileSync(configToml(), thinned);
    const v = codexAdapter.verify();
    expect(v.ok).toBe(false);
    expect(v.state).toBe("stale");
    expect(v.detail).toMatch(/deny entr/);
    expect(v.detail).toContain("~/.ssh");
    const cov = codexAdapter.coverage!(compile(loadEffectivePolicy()));
    const rule = cov.find((c) => c.rule === "ssh-private-keys")!;
    expect(rule.kinds).not.toContain("os-sandbox");
    expect(rule.layers.join(" ")).toMatch(/INCOMPLETE/);
  });
});
