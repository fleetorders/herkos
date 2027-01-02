import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { isolateConfig } from "./helpers.js";

isolateConfig();

const { compile, loadEffectivePolicy } = await import("../src/policy.js");
const { codexAdapter } = await import("../src/adapters/codex.js");
const { hookPath } = await import("../src/adapters/claude-code.js");

/**
 * What may count as EVIDENCE that a Codex config surface is herkos's, and
 * what a refusal may say about the user's file. The cases come from an
 * independent review of the repo (2027-01-02).
 */
describe("evidence behind herkos's claims on a Codex home", () => {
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
    home = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-codexev-"));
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

  it("uninstall reads a BEGIN marker quoted inside prose as the user's text, not as ownership evidence", () => {
    // No markers of herkos's, no ownership record: a herkos-shaped table and
    // selector are the user's. An example block quoted in a string made
    // `includes(BEGIN)` true, and uninstall then deleted the table.
    const user = [
      'default_permissions = "herkos"',
      "",
      'developer_instructions = """',
      "# >>> herkos managed (do not edit between markers) >>>",
      "[permissions.herkos]",
      "# <<< herkos managed <<<",
      '"""',
      "",
      '[permissions."herkos"]',
      'description = "the user\'s own table"',
      'extends = ":workspace"',
      "",
    ].join("\n");
    fs.writeFileSync(configToml(), user);
    const r = codexAdapter.unwire();
    expect(fs.readFileSync(configToml(), "utf8")).toBe(user);
    expect(r.detail).toMatch(/no ownership evidence/);
  });

  it("the ownership record speaks only for the Codex home whose config herkos wrote", () => {
    // Wiring one CODEX_HOME left `wroteConfig: true` in a record both homes
    // share; an uninstall run against a SECOND home then took that home's
    // independently written profile for hers.
    const other = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-codexev2-"));
    try {
      process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
      codexAdapter.wire(compile(loadEffectivePolicy()));
      const wiredHome = home;
      process.env.CODEX_HOME = other;
      const user = [
        'default_permissions = "herkos"',
        "",
        '[permissions."herkos"]',
        'description = "written by the user, in another Codex home"',
        'extends = ":workspace"',
        "",
      ].join("\n");
      fs.writeFileSync(path.join(other, "config.toml"), user);
      const r = codexAdapter.unwire();
      expect(fs.readFileSync(path.join(other, "config.toml"), "utf8")).toBe(
        user,
      );
      expect(r.detail).toMatch(/no ownership evidence/);
      // The home that WAS wired keeps its record-backed ownership.
      process.env.CODEX_HOME = wiredHome;
      codexAdapter.wire(compile(loadEffectivePolicy()));
    } finally {
      fs.rmSync(other, { recursive: true, force: true });
    }
  });

  it("the duplicate-profile refusal names the table and its lines, never the file's own words", () => {
    // The detector kept the whole inline assignment — its value and its
    // trailing comment — and printed it in the refusal.
    const user = [
      'default_permissions = "my-profile"',
      "",
      "[permissions]",
      'herkos = { extends = ":workspace" } # private-note-never-print-me',
      "",
      '[permissions."herkos"]',
      'extends = ":workspace"',
      "",
    ].join("\n");
    fs.writeFileSync(configToml(), user);
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    let message = "";
    try {
      codexAdapter.wire(compile(loadEffectivePolicy()));
    } catch (e) {
      message = String((e as Error).message);
    }
    expect(message).toMatch(/more than once/);
    expect(message).not.toMatch(/private-note-never-print-me/);
    expect(message).not.toMatch(/extends = /);
    expect(fs.readFileSync(configToml(), "utf8")).toBe(user);
  });

  it("verify() does not report the hook as wired while the registered script is gone", () => {
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    fs.rmSync(hookPath());
    try {
      const v = codexAdapter.verify();
      expect(v.ok).toBe(false);
      expect(v.detail).not.toMatch(/hook wired/);
      expect(v.detail).toMatch(/hook script/);
    } finally {
      // Put the shared script back for whatever runs after this file's case.
      codexAdapter.wire(compile(loadEffectivePolicy()));
    }
  });

  it("init says so when it replaces an unmarked [permissions.herkos] table it has no record of writing", () => {
    // A herkos-shaped table with no markers is ambiguous — a rewriting tool
    // strips her markers from a live install, and a user can write the same
    // heading — so init reclaims it; but the canonical spelling vanished
    // without a word where the quoted spelling is refused as a duplicate.
    const user = [
      'default_permissions = "my-profile"',
      "",
      "[permissions.herkos]",
      "description = \"the user's own table, not herkos's\"",
      'extends = ":workspace"',
      "",
    ].join("\n");
    fs.writeFileSync(configToml(), user);
    process.env.HERKOS_CODEX_BIN = stub(ACCEPTS);
    const r = codexAdapter.wire(compile(loadEffectivePolicy()));
    expect(r.detail).toMatch(/REPLACED/);
    expect(r.detail).toMatch(/at line 3/);
    expect(r.detail).toMatch(/no record of writing it/);
    const after = fs.readFileSync(configToml(), "utf8");
    expect(after.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    // The user's bytes are not gone: the backup taken before the rewrite.
    expect(fs.readFileSync(`${configToml()}.herkos-bak`, "utf8")).toBe(user);
  });
});
