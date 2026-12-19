import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { isolateConfig } from "./helpers.js";

isolateConfig();

const { compile, loadEffectivePolicy } = await import("../src/policy.js");
const { claudeCodeAdapter, commandRuns, pathSpellings } = await import(
  "../src/adapters/claude-code.js"
);
const { codexAdapter, hookWiredInHooksJson } = await import(
  "../src/adapters/codex.js"
);

/**
 * Re-running `init` over an install made by an earlier release, on a machine
 * where other tools have since touched the harness files. Both cases below
 * were seen on a live upgrade: the hook ended up registered twice, and Codex
 * refused its config.toml because herkos appended a second profile table.
 */
describe("re-running init over an earlier install", () => {
  const keys = ["HOME", "HERKOS_CONFIG", "CLAUDE_CONFIG_DIR", "CODEX_HOME"];
  const prev: Record<string, string | undefined> = {};
  let home: string;

  beforeEach(() => {
    for (const k of keys) prev[k] = process.env[k];
    home = fs.mkdtempSync(path.join(os.tmpdir(), "herkos-upgrade-"));
    // The herkos dir sits under HOME, as it does on a real machine, so the
    // $HOME spelling an earlier release wrote can name it.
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
  });

  const OLD_CMD = 'sh "$HOME/.config/herkos/hook-claude-code.sh"';

  it("spells a path under HOME every way a command can name it", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    expect(pathSpellings(abs)).toEqual([
      abs,
      "$HOME/.config/herkos/hook-claude-code.sh",
      "${HOME}/.config/herkos/hook-claude-code.sh",
      "~/.config/herkos/hook-claude-code.sh",
    ]);
    expect(pathSpellings("/opt/elsewhere/hook.sh")).toEqual([
      "/opt/elsewhere/hook.sh",
    ]);
  });

  it("Claude Code: replaces an entry registered as $HOME/... instead of adding a second", () => {
    const sp = path.join(process.env.CLAUDE_CONFIG_DIR!, "settings.json");
    fs.writeFileSync(
      sp,
      JSON.stringify({
        hooks: {
          PreToolUse: [
            { matcher: "*", hooks: [{ type: "command", command: OLD_CMD }] },
            {
              matcher: "Bash",
              hooks: [{ type: "command", command: "sh other-guard.sh" }],
            },
          ],
        },
      }),
    );
    claudeCodeAdapter.wire(compile(loadEffectivePolicy()));
    const s = JSON.parse(fs.readFileSync(sp, "utf8")) as {
      hooks: { PreToolUse: { hooks: { command: string }[] }[] };
    };
    const cmds = s.hooks.PreToolUse.flatMap((e) =>
      e.hooks.map((h) => h.command),
    );
    expect(cmds.filter((c) => c.includes("hook-claude-code.sh"))).toHaveLength(
      1,
    );
    expect(cmds).toContain("sh other-guard.sh"); // someone else's entry stays
  });

  it("Codex: replaces a hooks.json entry registered as $HOME/... instead of adding a second", () => {
    const hp = path.join(process.env.CODEX_HOME!, "hooks.json");
    fs.writeFileSync(
      hp,
      JSON.stringify({
        hooks: {
          PreToolUse: [
            {
              matcher: "^Bash$",
              hooks: [{ type: "command", command: OLD_CMD }],
            },
          ],
        },
      }),
    );
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const text = fs.readFileSync(hp, "utf8");
    expect(text.match(/hook-claude-code\.sh/g)).toHaveLength(1);
  });

  // The shape found on disk: a tool that rewrote config.toml dropped the
  // opening marker and its comments, and new tables landed after the block.
  const ORPHANED =
    'default_permissions = "herkos" # >>> herkos managed root key (see the herkos block at the end) <<<\n' +
    'model = "x"\n\n' +
    '[projects."/work/a"]\ntrust_level = "trusted"\n\n' +
    "[permissions.herkos]\n" +
    'description = "herkos never-list: credential reads denied"\n' +
    'extends = ":workspace"\n' +
    "[permissions.herkos.filesystem]\n" +
    '"~/.ssh" = "deny"\n' +
    '[permissions.herkos.filesystem.":workspace_roots"]\n' +
    "# <<< herkos managed <<<\n\n" +
    "# my own note about the next project\n" +
    '[projects."/work/b"]\ntrust_level = "trusted"\n';

  it("Codex: finds a herkos table whose opening marker is gone, and writes the profile once", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, ORPHANED);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    expect(out.match(/^\[permissions\.herkos\.filesystem\]$/gm)).toHaveLength(
      1,
    );
    expect(out.match(/^default_permissions = "herkos"/gm)).toHaveLength(1);
    // Everything that was not herkos's survives, the user's comment included.
    expect(out).toContain('[projects."/work/a"]');
    expect(out).toContain('[projects."/work/b"]');
    expect(out).toContain("# my own note about the next project");
    expect(out).toContain('model = "x"');
  });

  it("Codex: unwire removes a herkos table whose opening marker is gone", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, ORPHANED);
    codexAdapter.unwire();
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).not.toMatch(/permissions\.herkos/);
    expect(out).not.toContain("herkos managed");
    expect(out).toContain('[projects."/work/b"]');
    expect(out).toContain("# my own note about the next project");
  });

  // The comment-stripped shape: a formatter took every marker and comment
  // with it, leaving the selector bare and a blank line inside the orphaned
  // table. A TOML table runs to the next header, never to a blank line.
  const STRIPPED =
    'default_permissions = "herkos"\n' +
    'model = "x"\n\n' +
    '[projects."/work/a"]\ntrust_level = "trusted"\n\n' +
    "[permissions.herkos]\n\n" +
    'extends = ":workspace"\n' +
    "[permissions.herkos.filesystem]\n" +
    '"~/.ssh" = "deny"\n\n' +
    '[projects."/work/b"]\ntrust_level = "trusted"\n';

  it("Codex: an orphaned table does not end at a blank line — its keys go with it", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRIPPED);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    // One extends: the fresh block's. The orphan's copy used to survive the
    // blank line and land inside [projects."/work/a"], the user's table.
    expect(out.match(/^extends = ":workspace"$/gm)).toHaveLength(1);
    expect(out.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    expect(out.match(/^default_permissions = "herkos"/gm)).toHaveLength(1);
    expect(out).toContain('[projects."/work/a"]');
    expect(out).toContain('[projects."/work/b"]');
    expect(out).toContain('model = "x"');
  });

  it("Codex: uninstall takes the bare selector too, not just the marked one", () => {
    // herkos INSTALLED first — that is what makes the unmarked spellings
    // hers to take (the ownership record wire leaves behind; a shape alone
    // proved nothing and once deleted a table the user wrote themselves).
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRIPPED);
    codexAdapter.unwire();
    const out = fs.readFileSync(cfg, "utf8");
    // The profile table is gone, so a surviving selector would name a profile
    // that no longer exists — a config Codex refuses to load.
    expect(out).not.toMatch(/default_permissions/);
    expect(out).not.toMatch(/permissions\.herkos/);
    expect(out).toContain('[projects."/work/b"]');
    expect(out).toContain('model = "x"');
  });

  it("Codex: still sees the profile as selected when the selector's marker was stripped", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRIPPED);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    // Rewrite the root line as a comment-stripper would: same key, no marker.
    const stripped = fs
      .readFileSync(cfg, "utf8")
      .replace(
        " # >>> herkos managed root key (see the herkos block at the end) <<<",
        "",
      );
    fs.writeFileSync(cfg, stripped);
    expect(codexAdapter.verify().ok).toBe(true);
  });

  // A `[permissions.herkos]` example inside a triple-quoted string is text,
  // not a table header.
  const STRING_EXAMPLE =
    'model = "x"\n' +
    'developer_instructions = """\n' +
    "[permissions.herkos]  # an example, inside a string\n" +
    'extends = ":workspace"\n' +
    '"""\n\n' +
    '[projects."/work/a"]\ntrust_level = "trusted"\n';

  it("Codex: a herkos table inside a multiline string is an example, not a table", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRING_EXAMPLE);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain(
      "[permissions.herkos]  # an example, inside a string",
    );
    // The closing quotes survived: cleanup used to eat them and leave an
    // unterminated string.
    expect(out.match(/"""/g)).toHaveLength(2);
    expect(out.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    expect(out).toContain('[projects."/work/a"]');
  });

  it("Codex: the root selector goes after a multiline string, never into it", () => {
    // The selector used to land before the first `[` line, string or not: it
    // was written inside developer_instructions, Codex never selected the
    // profile, and verify still said ok.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRING_EXAMPLE);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    const stringBody =
      'developer_instructions = """\n' +
      "[permissions.herkos]  # an example, inside a string\n" +
      'extends = ":workspace"\n' +
      '"""\n';
    // The string is byte-for-byte the user's, and the selector follows it.
    expect(out).toContain(stringBody);
    expect(out.indexOf(stringBody)).toBeLessThan(
      out.indexOf('default_permissions = "herkos"'),
    );
    expect(out.indexOf('default_permissions = "herkos"')).toBeLessThan(
      out.indexOf('[projects."/work/a"]'),
    );
    expect(codexAdapter.verify().ok).toBe(true);
    codexAdapter.unwire();
    expect(fs.readFileSync(cfg, "utf8")).toContain(stringBody);
    expect(fs.readFileSync(cfg, "utf8")).not.toMatch(/default_permissions/);
  });

  it("Codex: a marked selector inside a string is the user's text — kept, and a structural one written beside it", () => {
    // A marked selector copied into a multiline example is byte-identical to
    // the remnant the string-blind wiring once left behind, and herkos
    // cannot tell them apart — deleting the line deleted the user's prose.
    // The string copy is inert either way (Codex never read it), so init
    // writes a structural selector beside it and leaves the string alone.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, STRING_EXAMPLE);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const marked =
      'default_permissions = "herkos" # >>> herkos managed root key (see the herkos block at the end) <<<\n';
    const polluted = fs
      .readFileSync(cfg, "utf8")
      .replace(marked, "")
      .replace(
        "[permissions.herkos]  # an example",
        `${marked}[permissions.herkos]  # an example`,
      );
    fs.writeFileSync(cfg, polluted);
    expect(codexAdapter.verify().ok).toBe(false);
    expect(codexAdapter.verify().detail).toContain("NOT selected");
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    // The string rides through untouched, marker and all…
    expect(out).toContain(`${marked}[permissions.herkos]  # an example`);
    // …and exactly one STRUCTURAL selector exists, at the root.
    expect(out.match(/^default_permissions = "herkos"/gm)).toHaveLength(2);
    expect(codexAdapter.verify().ok).toBe(true);
    // Uninstall leaves the string's copy as the user's text too: exactly the
    // in-string line remains (the structural one is gone, and they spell
    // identically — that is the indistinguishability being pinned).
    codexAdapter.unwire();
    const uninstalled = fs.readFileSync(cfg, "utf8");
    expect(uninstalled).toContain(
      `${marked}[permissions.herkos]  # an example`,
    );
    expect(uninstalled.match(/^default_permissions = "herkos"/gm)).toHaveLength(
      1,
    );
    expect(uninstalled).not.toMatch(/^# >>> herkos managed \(do not edit/);
  });

  it("Codex: a selector line inside the user's string is text — kept, and no conflict", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const doc =
      'notes = """\n' +
      "To pick the profile, set:\n" +
      'default_permissions = "herkos"\n' +
      '"""\n\n' +
      '[projects."/work/a"]\ntrust_level = "trusted"\n';
    fs.writeFileSync(cfg, doc);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain(
      'To pick the profile, set:\ndefault_permissions = "herkos"\n"""\n',
    );
    // The string's line is not the user's own selector: the real one is
    // written at the root and the profile is selected.
    expect(out).toMatch(/^default_permissions = "herkos" # >>> herkos/m);
    expect(codexAdapter.verify().ok).toBe(true);
    codexAdapter.unwire();
    expect(fs.readFileSync(cfg, "utf8")).toContain(
      'To pick the profile, set:\ndefault_permissions = "herkos"\n"""\n',
    );
  });

  it("Codex: a triple quote inside a comment or one-line string is content, not an opener", () => {
    // Read as an opener, the comment's `'''` marked every line below
    // unstructural: the orphaned [permissions.herkos] rode through cleanup
    // and wire wrote the table a second time, with no refusal — a config
    // Codex refuses to load.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(
      cfg,
      "# tip: ''' opens a literal multiline string\n" +
        's = \'a """ b\'\n' +
        "[permissions.herkos]\n" +
        'extends = ":workspace"\n' +
        "\n" +
        "[other]\n" +
        "x = 1\n",
    );
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    // The comment and the one-line string ride through untouched, and the
    // table after the orphan bounds it exactly.
    expect(out).toContain("# tip: ''' opens a literal multiline string");
    expect(out).toContain('s = \'a """ b\'');
    expect(out).toContain("[other]");
  });

  it("Codex: refuses a herkos table in a spelling it does not rewrite, writing nothing", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const before = '[permissions."herkos"]\nextends = ":workspace"\n';
    fs.writeFileSync(cfg, before);
    // Same table, different bytes: appending the managed block would define
    // [permissions.herkos] twice and Codex refuses the file.
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      "more than once",
    );
    expect(fs.readFileSync(cfg, "utf8")).toBe(before);
  });

  it('Codex: refuses the same-table spelling with dotted whitespace too — `[permissions . "herkos"]` decodes to ours', () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const before = '[permissions . "herkos"]\nextends = ":workspace"\n';
    fs.writeFileSync(cfg, before);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      "more than once",
    );
    expect(fs.readFileSync(cfg, "utf8")).toBe(before);
  });

  it("Codex: managed-block markers quoted inside a multiline string are the user's text", () => {
    // A quoted example carrying BOTH markers used to be deleted by the
    // block-stripping regex before string detection ever ran — the user's
    // string came back emptied of everything between the markers.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const doc =
      'model = "x"\n' +
      'notes = """\n' +
      "# >>> herkos managed (do not edit between markers) >>>\n" +
      "this example shows what a managed block looks like\n" +
      "# <<< herkos managed <<<\n" +
      '"""\n\n' +
      '[projects."/work/a"]\ntrust_level = "trusted"\n';
    fs.writeFileSync(cfg, doc);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain(
      "# >>> herkos managed (do not edit between markers) >>>\n" +
        "this example shows what a managed block looks like\n" +
        "# <<< herkos managed <<<\n",
    );
    // The REAL managed block is written exactly once, after the user's text.
    expect(
      out.match(/# >>> herkos managed \(do not edit between markers\) >>>/g),
    ).toHaveLength(2);
    expect(codexAdapter.verify().ok).toBe(true);
    // And unwire takes only the real block: the string rides through and the
    // file is the user's again, byte for byte.
    codexAdapter.unwire();
    expect(fs.readFileSync(cfg, "utf8")).toBe(doc);
  });

  it("Codex: an escaped quote inside the string does not close it early", () => {
    // `put ` + backslash + three quotes: the escaped quote is content, the
    // two after it are content, and the string stays OPEN past the line. A
    // plain indexOf for the closer found the three-quote run and "closed"
    // the string one quote early, so the example table below read as
    // structure — cleanup then deleted the user's text with the real
    // closing delimiter, leaving TOML Codex cannot load.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const stringLine = "put " + "\\" + '"""' + "\n";
    const doc =
      'model = "x"\n' +
      'notes = """\n' +
      stringLine +
      "[permissions.herkos]  # an example, still inside the string\n" +
      '"""\n\n' +
      '[projects."/work/a"]\ntrust_level = "trusted"\n';
    fs.writeFileSync(cfg, doc);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain(
      stringLine +
        "[permissions.herkos]  # an example, still inside the string\n",
    );
    // The real table exists exactly once — the string's example is not it.
    expect(out.match(/^\[permissions\.herkos\]$/gm)).toHaveLength(1);
    expect(codexAdapter.verify().ok).toBe(true);
  });

  it("Codex: a QUOTED root selector key is the user's own conflict, not a duplicate waiting to happen", () => {
    // `"default_permissions" = "workspace"` is the same TOML key as the bare
    // spelling: missing it read as "no conflict", init appended its own
    // selector, and Codex refused the file for a duplicate root key.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(
      cfg,
      '"default_permissions" = "workspace"\n\n[other]\nx = 1\n',
    );
    const r = codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    // Exactly the user's selector as a KEY — herkos added none. (The managed
    // block's comment names the key too; only assignment lines count.)
    expect(out.match(/^\s*["']?default_permissions["']?\s*=/gm)).toHaveLength(
      1,
    );
    expect(r.detail).toContain("you already set default_permissions");
  });

  it("recognises a quoted path containing an apostrophe, parenthesis or ampersand", () => {
    for (const home of ["/Users/Pat O'Brien", "/Users/A (b)", "/Users/R&D"]) {
      const p = `${home}/.config/herkos/hook-claude-code.sh`;
      expect(commandRuns(`sh "${p}" --harness claude-code`, p)).toBe(true);
      expect(commandRuns(`prepare && sh "${p}"`, p)).toBe(true);
      expect(commandRuns(`cat "${p}"`, p)).toBe(false);
    }
  });
  it("claims a command only when the path stands on its own", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    expect(commandRuns(OLD_CMD, abs)).toBe(true);
    expect(commandRuns(`sh '${abs}' --harness codex`, abs)).toBe(true);
    // Quote-split spellings expand to the same file: unmatched, init appended
    // a second entry — the 0.4.1 double registration, in its quoted form.
    expect(
      commandRuns('sh "$HOME"/.config/herkos/hook-claude-code.sh', abs),
    ).toBe(true);
    expect(
      commandRuns('sh "${HOME}"/.config/herkos/hook-claude-code.sh', abs),
    ).toBe(true);
    // A command that NAMES the path without running it is not a wiring.
    expect(commandRuns(`cat ${abs}`, abs)).toBe(false);
    expect(commandRuns(`grep -q x "${abs}" && echo found`, abs)).toBe(false);
    // Shell source DISPLAYED, not executed: the recursive -c branch once
    // claimed the program text wherever it appeared — `echo` runs nothing,
    // and this shape passed verification and got deleted by uninstall.
    expect(
      commandRuns(`echo sh -c "$HOME"/.config/herkos/hook-claude-code.sh`, abs),
    ).toBe(false);
    expect(commandRuns(`echo sh -c '${abs}'`, abs)).toBe(false);
    // The same source switch under a REAL runner still claims, recursively.
    expect(commandRuns(`sh -c '${abs} --flag'`, abs)).toBe(true);
    // Knowingly unclaimed: a genuine invocation the runner set cannot see
    // (the path feeds xargs, not a runner). A miss costs a duplicate
    // registration; a false claim costs silent enforcement loss.
    expect(commandRuns(`echo ${abs} | xargs`, abs)).toBe(false);
    // Someone else's file that merely starts or ends with our path.
    expect(commandRuns(`sh "${abs}.backup"`, abs)).toBe(false);
    expect(commandRuns(`sh "/mirror${abs}"`, abs)).toBe(false);
    expect(
      commandRuns('sh "$HOME/.config/herkos/hook-claude-code.sh-old"', abs),
    ).toBe(false);
    // The editor-backup suffix is a path character, not a boundary: claiming
    // it silently removed a registration that was never herkos's.
    expect(
      commandRuns('sh "$HOME/.config/herkos/hook-claude-code.sh~"', abs),
    ).toBe(false);
    expect(commandRuns(`sh "${abs}~"`, abs)).toBe(false);
    // The ~-spelling of our own path is still ours, marker or not.
    expect(commandRuns("sh ~/.config/herkos/hook-claude-code.sh", abs)).toBe(
      true,
    );
  });

  it("claims a quoted copy of the script's filename only when something runs it", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    // A DIFFERENT file whose name starts with our path, quoted with a space:
    // in command position that word is the program being executed — someone
    // else's registration. Claiming it made uninstall remove it silently.
    expect(commandRuns(`"${abs} copy"`, abs)).toBe(false);
    expect(commandRuns(`"${abs} copy" --flag`, abs)).toBe(false);
    // But the same quoted shape as a runner's argument is shell source
    // (`sh -c "…"`): our script plus arguments is exactly an invocation,
    // and missing it piled a duplicate registration on every init.
    expect(commandRuns(`sh -c "${abs} --harness codex"`, abs)).toBe(true);
  });

  it("a runner's script OPERAND is a filename, not source — only the exact match claims it", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    // Without a -c switch the quoted argument names the FILE sh is told to
    // run: `sh '<abs> copy'` runs a different file whose name starts with
    // ours. Claiming it credited a wiring that was never there and made
    // uninstall delete someone else's registration.
    expect(commandRuns(`sh "${abs} copy"`, abs)).toBe(false);
    expect(commandRuns(`/bin/sh "${abs} copy"`, abs)).toBe(false);
    expect(commandRuns(`exec "${abs} copy"`, abs)).toBe(false);
    expect(commandRuns(`timeout 5 "${abs} copy"`, abs)).toBe(false);
    // The exact filename operand is still ours, quoted or not.
    expect(commandRuns(`sh "${abs}"`, abs)).toBe(true);
    expect(commandRuns(`timeout 5 sh "${abs}"`, abs)).toBe(true);
    // Source position keeps the boundary rules on every runner spelling.
    expect(commandRuns(`sh -c "${abs} --harness codex"`, abs)).toBe(true);
    expect(commandRuns(`/bin/bash -c "${abs} --harness codex"`, abs)).toBe(
      true,
    );
    expect(commandRuns(`bash -lc "${abs} --flag"`, abs)).toBe(true);
    // A source string that merely ENDS at our path invokes it too.
    expect(commandRuns(`sh -c "source ${abs}"`, abs)).toBe(true);
  });

  it("a -c program that only names or displays the script is not an invocation", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    // The word after a shell's take-source switch is a PROGRAM, not a
    // filename: a wrapper whose program cats, echoes or greps the script
    // displays it and never runs it. Claiming such a wrapper made status
    // certify protection that was never there and uninstall delete the
    // user's registration — `sh -c 'cat <abs>'` is the canonical shape.
    expect(commandRuns(`sh -c "cat ${abs}"`, abs)).toBe(false);
    expect(commandRuns(`sh -c "cat ${abs} | head -5"`, abs)).toBe(false);
    expect(commandRuns(`sh -c "echo ${abs}"`, abs)).toBe(false);
    expect(commandRuns(`sh -c "grep hook ${abs}"`, abs)).toBe(false);
    expect(commandRuns(`sh -c "ls -l ${abs}"`, abs)).toBe(false);
    // A program that EXECUTES the path still claims, in every honest shape.
    expect(commandRuns(`sh -c "${abs} --harness codex"`, abs)).toBe(true);
    expect(commandRuns(`sh -c "source ${abs}"`, abs)).toBe(true);
    expect(commandRuns(`sh -c ". ${abs}"`, abs)).toBe(true);
    expect(commandRuns(`sh -c "exec ${abs}"`, abs)).toBe(true);
    expect(commandRuns(`sh -c "echo prepping && ${abs}"`, abs)).toBe(true);
    // And the display-only shapes hold on resolved interpreter paths too.
    expect(commandRuns(`/bin/bash -c "cat ${abs}"`, abs)).toBe(false);
  });

  it("claims an invocation through a resolved interpreter path", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    expect(commandRuns(`/bin/sh ${abs}`, abs)).toBe(true);
    expect(commandRuns(`/usr/bin/env sh ${abs}`, abs)).toBe(true);
    expect(commandRuns(`/bin/bash ${abs}`, abs)).toBe(true);
    // The no-execute switches hold for resolved paths too: `/bin/sh -n`
    // parses the script, it does not run it.
    expect(commandRuns(`/bin/sh -n ${abs}`, abs)).toBe(false);
    expect(commandRuns(`/bin/sh -o noexec ${abs}`, abs)).toBe(false);
    // Reading through a resolved path is still reading.
    expect(commandRuns(`/bin/cat ${abs}`, abs)).toBe(false);
  });

  it("recognises the registration wire itself writes when the path contains a space", () => {
    // `wire` registers `sh "<abs>" --harness claude-code`, quoted — and a
    // home directory like `/Users/John Doe` put a space inside the quotes.
    // Stripping the quotes BEFORE splitting tore the path in two, `status`
    // said NOT wired, and every later `init` added another registration.
    const spaced = "/Users/John Doe/.config/herkos/hook-claude-code.sh";
    expect(commandRuns(`sh "${spaced}" --harness claude-code`, spaced)).toBe(
      true,
    );
    // The boundary rules hold inside a quoted path: someone else's file is
    // still not ours.
    expect(commandRuns(`sh "${spaced}.backup"`, spaced)).toBe(false);
    expect(commandRuns(`sh "/mirror${spaced}"`, spaced)).toBe(false);
    // Unquoted, a spaced path is not even one word — nothing to claim.
    expect(commandRuns(`sh ${spaced} --harness claude-code`, spaced)).toBe(
      false,
    );
  });

  it("Codex: the wired-check parses the hooks file instead of matching text in it", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    const file = (command: string): string =>
      JSON.stringify(
        {
          hooks: {
            PreToolUse: [
              {
                matcher: "^Bash$",
                hooks: [{ type: "command", command }],
              },
            ],
          },
        },
        null,
        2,
      );
    // The registered command as the file serializes it: quotes escaped,
    // multi-line. Still a wiring.
    expect(hookWiredInHooksJson(file(`sh "${abs}" --harness codex`))).toBe(
      true,
    );
    // A wrapper that merely NAMES the script is not a wiring — the raw-text
    // match used to claim it, and status reported enforcement that was not
    // there.
    expect(hookWiredInHooksJson(file(`cat "${abs}" | wc -l`))).toBe(false);
    // A file that is not JSON says "not wired", never "maybe".
    expect(hookWiredInHooksJson("{not json")).toBe(false);
    // The right command under the wrong event, or behind a matcher that never
    // fires for Bash, blocks nothing — it must not read as wired.
    const cmd = `sh "${abs}" --harness codex`;
    const shaped = (event: string, matcher?: string): string =>
      JSON.stringify({
        hooks: {
          [event]: [
            {
              ...(matcher === undefined ? {} : { matcher }),
              hooks: [{ type: "command", command: cmd }],
            },
          ],
        },
      });
    expect(hookWiredInHooksJson(shaped("PostToolUse", "^Bash$"))).toBe(false);
    expect(hookWiredInHooksJson(shaped("PreToolUse", "^Read$"))).toBe(false);
    expect(hookWiredInHooksJson(shaped("PreToolUse", "*"))).toBe(true);
    expect(hookWiredInHooksJson(shaped("PreToolUse"))).toBe(true);
  });

  it("commandRuns: sh -n and assignment-only words are not invocations", () => {
    const abs = path.join(home, ".config", "herkos", "hook-claude-code.sh");
    expect(commandRuns(`sh -n "${abs}"`, abs)).toBe(false);
    expect(commandRuns(`bash -nx "${abs}"`, abs)).toBe(false);
    expect(commandRuns(`nice -n 10 sh "${abs}"`, abs)).toBe(true);
    expect(commandRuns(`HOOK="${abs}" echo hi`, abs)).toBe(false);
    expect(commandRuns(`FOO=1 sh "${abs}"`, abs)).toBe(true);
    expect(commandRuns(`sh "${abs}"`, abs)).toBe(true);
  });

  const SHARED = {
    matcher: "*",
    hooks: [
      { type: "command", command: OLD_CMD },
      { type: "command", command: "sh my-own-check.sh" },
    ],
  };

  it("Claude Code: keeps a user command that shares an entry with herkos, on wire and unwire", () => {
    const sp = path.join(process.env.CLAUDE_CONFIG_DIR!, "settings.json");
    fs.writeFileSync(sp, JSON.stringify({ hooks: { PreToolUse: [SHARED] } }));
    const commands = (): string[] =>
      (
        JSON.parse(fs.readFileSync(sp, "utf8")) as {
          hooks?: { PreToolUse?: { hooks: { command: string }[] }[] };
        }
      ).hooks?.PreToolUse?.flatMap((e) => e.hooks.map((h) => h.command)) ?? [];
    claudeCodeAdapter.wire(compile(loadEffectivePolicy()));
    expect(commands()).toContain("sh my-own-check.sh");
    expect(
      commands().filter((c) => c.includes("hook-claude-code.sh")),
    ).toHaveLength(1);
    claudeCodeAdapter.unwire();
    expect(commands()).toEqual(["sh my-own-check.sh"]);
  });

  it("Codex: keeps a user command that shares an entry with herkos, on wire and unwire", () => {
    const hp = path.join(process.env.CODEX_HOME!, "hooks.json");
    fs.writeFileSync(hp, JSON.stringify({ hooks: { PreToolUse: [SHARED] } }));
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const wired = fs.readFileSync(hp, "utf8");
    expect(wired).toContain("sh my-own-check.sh");
    expect(wired.match(/hook-claude-code\.sh/g)).toHaveLength(1);
    codexAdapter.unwire();
    const left = fs.readFileSync(hp, "utf8");
    expect(left).toContain("sh my-own-check.sh");
    expect(left).not.toContain("hook-claude-code.sh");
  });

  it("Codex: always writes its block after a blank line, idempotently", () => {
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, '[projects."/work/a"]\ntrust_level = "trusted"\n');
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain('trust_level = "trusted"\n\n# >>> herkos managed');
    codexAdapter.wire(compile(loadEffectivePolicy()));
    expect(fs.readFileSync(cfg, "utf8")).toBe(out); // idempotent
  });

  it("Codex: an orphaned opener does not pair with a LATER block's closer across the user's tables", () => {
    // A truncating tool left the opening marker with no END; the first init
    // kept it and appended a complete block. The next init (or uninstall)
    // paired that orphan with the appended block's END and deleted every user
    // table between them.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(
      cfg,
      'model = "x"\n' +
        "# >>> herkos managed (do not edit between markers) >>>\n" +
        '[projects."/work/a"]\ntrust_level = "trusted"\n',
    );
    codexAdapter.wire(compile(loadEffectivePolicy()));
    codexAdapter.wire(compile(loadEffectivePolicy())); // the next init
    let out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain('[projects."/work/a"]');
    expect(out).toContain('trust_level = "trusted"');
    codexAdapter.unwire();
    out = fs.readFileSync(cfg, "utf8");
    expect(out).toContain('[projects."/work/a"]');
    expect(out).toContain('trust_level = "trusted"');
    // The appended block is gone; the orphaned opener itself stays by design
    // (a truncated block keeps its marker line — it is not paired with
    // anything, so nothing between it and the user's tables is touched).
    expect(out).not.toContain("[permissions.herkos]");
    expect(out).not.toContain("# <<< herkos managed");
  });

  it("Codex: a developer_instructions assignment quoting the root-key marker is the user's line", () => {
    // The cleanup used to drop every line CONTAINING the marker; an
    // assignment that quoted it went wholesale during init. Only the
    // complete managed assignment goes, wherever it sits.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const quoted =
      'developer_instructions = "mind the line default_permissions = \\"herkos\\" ' +
      '# >>> herkos managed root key (see the herkos block at the end) <<<" \n';
    const inner =
      'notes = """\n' +
      'default_permissions = "herkos" # >>> herkos managed root key (see the herkos block at the end) <<<\n' +
      '"""\n';
    fs.writeFileSync(cfg, 'model = "x"\n' + quoted + inner);
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    // The user's assignment quoting the marker survives whole…
    expect(out).toContain("mind the line default_permissions");
    // …and so does the marked line inside the string: it is byte-identical
    // to a string-blind remnant, herkos cannot prove which it is, and
    // deleting it deleted the user's prose. It selects nothing (Codex never
    // read it); the structural root line does the selecting.
    expect(out).toContain(inner);
    expect(
      out.match(/^default_permissions = "herkos" # >>> herkos/gm) ?? [],
    ).toHaveLength(2);
    expect(codexAdapter.verify().ok).toBe(true);
    codexAdapter.unwire();
    expect(fs.readFileSync(cfg, "utf8")).toContain(
      "mind the line default_permissions",
    );
  });

  it("Codex: refuses a profile defined inline under [permissions], writing nothing", () => {
    // `herkos = { extends = ":workspace" }` under [permissions] and the
    // appended [permissions.herkos] define the same table twice — a file
    // the TOML parser rejects. The duplicate check used to count headings
    // only and waved the inline definition through.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const before =
      '[permissions]\nherkos = { extends = ":workspace" }\n\n[other]\nx = 1\n';
    fs.writeFileSync(cfg, before);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      "more than once",
    );
    expect(fs.readFileSync(cfg, "utf8")).toBe(before);
  });

  it("Codex: an orphaned opening marker does not end the root section — a user key after it is the conflict it always was", () => {
    // A truncating tool can leave our opening marker with no closing one;
    // it is then a plain comment in the root section, and a user's
    // default_permissions may legally follow it before the first table.
    // Reading the marker as the section end missed the key, init wrote a
    // second one, and the file stopped parsing.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const before =
      "# >>> herkos managed (do not edit between markers) >>>\n" +
      'default_permissions = "workspace"\n' +
      'model = "x"\n\n' +
      '[projects."/work/a"]\ntrust_level = "trusted"\n';
    fs.writeFileSync(cfg, before);
    const r = codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    // The user's selector is seen THROUGH the orphaned marker: herkos added
    // none, and exactly one root key exists.
    expect(
      out.match(/^\s*["']?default_permissions["']?\s*=/gm) ?? [],
    ).toHaveLength(1);
    expect(r.detail).toContain("you already set default_permissions");
    expect(out).toContain('default_permissions = "workspace"');
  });

  it("Codex: uninstall takes a re-quoted herkos table together with its selector", () => {
    // A rewriting tool re-quoted the heading to [permissions."herkos"];
    // uninstall used to take the bare selector and leave the table — an
    // orphan profile nothing selects. Ownership is established by the
    // DECODED table together with the selector that names it — EVIDENCED by
    // the record a real install leaves (herkos wired first; the shape alone
    // no longer authorizes removal).
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(
      cfg,
      'model = "x"\n' +
        'default_permissions = "herkos"\n' +
        '[permissions."herkos"]\n' +
        'extends = ":workspace"\n',
    );
    codexAdapter.unwire();
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).not.toMatch(/default_permissions/);
    expect(out).not.toMatch(/herkos/);
    expect(out).toContain('model = "x"');
  });

  it('Codex: refuses the same-table spelling with whitespace after the quoted key — `[permissions . "herkos" ]` decodes to ours', () => {
    // The trailing space rode along in the decoded key, the duplicate check
    // saw two DIFFERENT tables, and init appended a second copy of one Codex
    // refuses to load.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    const before = '[permissions . "herkos" ]\nextends = ":workspace"\n';
    fs.writeFileSync(cfg, before);
    expect(() => codexAdapter.wire(compile(loadEffectivePolicy()))).toThrow(
      "more than once",
    );
    expect(fs.readFileSync(cfg, "utf8")).toBe(before);
  });

  it("Codex: a default_permissions inside a table selects nothing, so it is not a conflict", () => {
    // Codex binds the key to the current table: a quoted key inside
    // [mcp_servers.demo.env] is an ordinary key, and reading it as the user's
    // own root selector suppressed herkos's during init — the profile sat
    // defined but never selected.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(
      cfg,
      '[mcp_servers.demo.env]\n"default_permissions" = "ask"\n',
    );
    const r = codexAdapter.wire(compile(loadEffectivePolicy()));
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).toMatch(/^default_permissions = "herkos" /m);
    expect(r.detail).not.toContain("you already set default_permissions");
    expect(codexAdapter.verify().ok).toBe(true);
  });

  it("Codex: uninstall removes the root selector in every quoting of the key", () => {
    // A quoted key (and a literal-string value) is the same selector to TOML;
    // surviving uninstall it pointed at the profile table that went with it.
    const cfg = path.join(process.env.CODEX_HOME!, "config.toml");
    fs.writeFileSync(cfg, 'model = "x"\n');
    codexAdapter.wire(compile(loadEffectivePolicy()));
    fs.writeFileSync(
      cfg,
      fs
        .readFileSync(cfg, "utf8")
        .replace(
          /^default_permissions = "herkos" # >>>.*$/m,
          "\"default_permissions\" = 'herkos'",
        ),
    );
    codexAdapter.unwire();
    const out = fs.readFileSync(cfg, "utf8");
    expect(out).not.toMatch(/default_permissions/);
    expect(out).toContain('model = "x"');
  });

  it("Codex: uninstall over an unparseable hooks.json is incomplete, not success", () => {
    // The warning was already printed; without `incomplete` a Codex-only
    // install exited 0 with the registration possibly still armed.
    codexAdapter.wire(compile(loadEffectivePolicy()));
    const hp = path.join(process.env.CODEX_HOME!, "hooks.json");
    fs.writeFileSync(hp, "{not json");
    const r = codexAdapter.unwire();
    expect(r.incomplete).toBe(true);
    expect(r.detail).toMatch(/could not be parsed/);
    expect(r.detail).toMatch(/re-run 'herkos uninstall'/);
  });
});
