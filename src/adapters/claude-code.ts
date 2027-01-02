/**
 * Claude Code adapter. Enforcement is delivered as a generated, self-contained
 * shell hook wired into the harness's PreToolUse hooks — shell because the hook
 * runs on EVERY tool call and must add near-zero latency, self-contained because
 * the enforcement path may depend on nothing (not this package, not the network).
 * The compiled rules are baked into the generated script; regenerating the hook
 * is how a policy change deploys.
 *
 * Hooks fire in every permission mode, including bypass/skip-permissions modes —
 * which is exactly why this is the enforcement point: headless and unattended
 * runs get the same wall as interactive ones.
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { blockLogFile, compile, loadEffectivePolicy } from "../policy.js";
import type { CompiledPolicy, CompiledRule } from "../policy.js";
import { COMMAND_KEYS, KNOWN_TOOLS, PATH_KEYS } from "../matchers.js";
import { EXTRACT_AWK } from "../extract.js";
import { WireRefusalError } from "./types.js";
import type {
  HarnessAdapter,
  DetectResult,
  WireResult,
  VerifyResult,
  RuleCoverage,
  LayerKind,
  ProbeContext,
  ProbeCommand,
} from "./types.js";

const HOOK_MARK = "herkos-hook";
const SESSION_MARK = "herkos-session-start";

export function herkosDir(): string {
  return (
    process.env.HERKOS_CONFIG ?? path.join(os.homedir(), ".config", "herkos")
  );
}

export function hookPath(): string {
  return path.join(herkosDir(), "hook-claude-code.sh");
}

/**
 * Every way a registered command can spell `abs`: the absolute path, and —
 * for a path under the home directory — the `$HOME`, `${HOME}` and `~`
 * forms. Early releases registered the hook as `$HOME/...`; matching only
 * the absolute form left that entry in place on upgrade, so the hook was
 * registered twice and ran twice on every call.
 */
export function pathSpellings(abs: string): string[] {
  const home = os.homedir();
  if (!home || !abs.startsWith(home + path.sep)) return [abs];
  const rest = abs.slice(home.length);
  return [abs, `$HOME${rest}`, `${"$"}{HOME}${rest}`, `~${rest}`];
}

/** The words a command may invoke the hook through and still have the PATH
 * be the command: interpreters and the standard runner wrappers, plus the
 * shell's source-and-dot builtins (`source <abs>`, `. <abs>` execute the
 * script in the current shell — missing from the set, `sh -c 'source <abs>'`
 * read as a display and enforcement was never claimed). A word
 * outside this set that takes the path as an ARGUMENT (`cat`, `grep`, `ls`)
 * names or reads the script without running it. */
const RUNNER_WORDS = new Set([
  "sh",
  "bash",
  "dash",
  "zsh",
  "env",
  "exec",
  "sudo",
  "nohup",
  "nice",
  "stdbuf",
  "timeout",
  "source",
  ".",
]);

/** The interpreters and `env`, by their basename: `/bin/sh`, `/usr/bin/env` —
 * a registration the harness or the user wrote with the resolved path runs
 * the script exactly as the bare name does, and reading only the bare names
 * made every later `init` pile a duplicate registration beside it. */
const RUNNER_BASES = new Set(["sh", "bash", "dash", "zsh", "env"]);

function isRunnerWord(word: string): boolean {
  if (RUNNER_WORDS.has(word)) return true;
  return RUNNER_BASES.has(word.slice(word.lastIndexOf("/") + 1));
}

/** A word that may sit between a runner and the script and still mean the
 * runner invokes it: another runner, a flag, an env assignment (`env` and
 * the `FOO=1 sh …` form), or a timeout's duration. */
function isRunnerArgument(word: string): boolean {
  return (
    isRunnerWord(word) ||
    word.startsWith("-") ||
    /^[A-Za-z_][A-Za-z0-9_]*=/.test(word) ||
    /^\d+$/.test(word)
  );
}

const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** The command position is the first word AFTER any leading `NAME=value`
 * assignments (`FOO=1 sh "$abs"` runs sh; `HOOK=$abs echo` runs echo). */
function withoutLeadingAssignments(words: string[]): string[] {
  let n = 0;
  while (n < words.length && ASSIGNMENT.test(words[n]!)) n++;
  return words.slice(n);
}

const SHELL_WORDS = new Set(["sh", "bash", "dash", "zsh"]);

/** A shell interpreter, by name or by path (`/bin/sh`): the no-execute
 * switches below belong to one, whoever spelled the path. */
function isShellWord(word: string): boolean {
  return SHELL_WORDS.has(word.slice(word.lastIndexOf("/") + 1));
}

/** Is the word at `idx` a shell's no-execute switch (`sh -n script` only
 * parses the script; `-o noexec` likewise)? Judged against the nearest
 * runner before it, since `nice -n 10 sh script` is a priority, not a
 * syntax check. */
function noExec(words: string[], idx: number): boolean {
  const w = words[idx]!;
  let owner = "";
  for (let k = idx - 1; k >= 0; k--) {
    if (isRunnerWord(words[k]!)) {
      owner = words[k]!;
      break;
    }
  }
  if (!isShellWord(owner)) return false;
  if (w === "noexec") return words[idx - 1] === "-o";
  return /^-[A-Za-z]*n[A-Za-z]*$/.test(w);
}

/** Is the word at `idx` a shell's take-source switch (`sh -c '…'`)? The word
 * after one is shell SOURCE — `sh -c '/path/hook.sh --flag'` invokes our
 * path — while the word after a runner with NO such switch is the script's
 * FILENAME: `sh '/path/hook.sh copy'` asks sh to run a DIFFERENT file whose
 * name starts with ours, and claiming it made coverage credit a wiring that
 * was never there and uninstall delete a registration that was never ours.
 * Judged against the nearest runner before it, like noExec. */
function isSourceSwitch(words: string[], idx: number): boolean {
  const w = words[idx]!;
  let owner = "";
  for (let k = idx - 1; k >= 0; k--) {
    if (isRunnerWord(words[k]!)) {
      owner = words[k]!;
      break;
    }
  }
  return isShellWord(owner) && /^-[A-Za-z]*c[A-Za-z]*$/.test(w);
}

/**
 * Does a registered command run the script at `abs`, in any spelling? The
 * path must stand in command position — the first word of a segment, or the
 * argument of a runner (`sh`, `env`, …) — and on its own: a neighbouring
 * path character on either side (`hook-claude-code.sh~`,
 * `hook-claude-code.sh.backup`, `/x/home/...`) is someone else's file. `~`
 * counts as a path character because editors use it as the backup suffix —
 * treating it as a boundary claimed `hook-claude-code.sh~`, and uninstall
 * silently removed a registration that was never herkos's.
 *
 * Words are split on whitespace OUTSIDE quotes first, then each word's
 * quotes are stripped, backslash included (the `"…\"…"` of a serialized
 * hooks file): a quoted path containing a space — the spelling `wire`
 * itself writes for a home like `/Users/John Doe` — stays ONE word, where
 * stripping the quotes before splitting tore it in two and the registration
 * was never recognised again (`status` said NOT wired, every later `init`
 * piled on another). `"$HOME"/.config/…` and `${HOME}"/…` still count as
 * the spelling they expand to: an unmatched quote-split spelling is the
 * double registration 0.4.1 fixed, in its quoted form. Command lists,
 * pipelines and subshells split into segments checked independently, so
 * `prepare && sh "$abs"` still runs the script. Braces are NOT separators —
 * `${HOME}` is a parameter expansion a spelling itself contains.
 *
 * Exotic-but-genuine spellings (`echo "$abs" | xargs`) are knowingly NOT
 * claimed: a miss costs a visible duplicate registration, while a false
 * claim costs silent enforcement loss (`init` reporting the hook wired when
 * a wrapper merely names it) or a user's entry removed on unwire —
 * precision wins.
 */
/** The command's segments, each a list of dequoted words, from ONE pass that
 * knows which quote is open. Outside quotes, `\n ; & | ( )` end a segment and
 * space/tab end a word; inside a quote every character but the closing quote
 * is literal, so an apostrophe in a double-quoted path (`"/Users/O'Brien/…"`)
 * and a `(`, `)` or `&` in a quoted path stay part of the word. A backslash
 * before a quote is dropped with it (the `\"` of a serialized hooks file) and
 * the quote still toggles. */
function splitSegments(command: string): string[][] {
  const segments: string[][] = [];
  let words: string[] = [];
  let cur = "";
  let quote: string | null = null;
  const endWord = () => {
    if (cur !== "") words.push(cur);
    cur = "";
  };
  const endSegment = () => {
    endWord();
    if (words.length > 0) segments.push(words);
    words = [];
  };
  for (let i = 0; i < command.length; i++) {
    let ch = command[i]!;
    if (ch === "\\" && (command[i + 1] === '"' || command[i + 1] === "'")) {
      ch = command[++i]!;
    }
    if (ch === '"' || ch === "'") {
      if (quote === null) quote = ch;
      else if (quote === ch) quote = null;
      else cur += ch;
    } else if (quote !== null) {
      cur += ch;
    } else if (/[\n;&|()]/.test(ch)) {
      endSegment();
    } else if (ch === " " || ch === "\t") {
      endWord();
    } else {
      cur += ch;
    }
  }
  endSegment();
  return segments;
}

export function commandRuns(command: string, abs: string): boolean {
  const pathChar = /[A-Za-z0-9._\-/~]/;
  return pathSpellings(abs).some((s) =>
    splitSegments(command).some((segment) =>
      withoutLeadingAssignments(segment).some((word, i, words) => {
        // An assignment word (`HOOK=/path/hook.sh echo`) names the path as
        // a VALUE; it never runs it.
        if (ASSIGNMENT.test(word)) return false;
        if (i === 0) {
          // Command position is stricter: the word IS the program being
          // executed, and a whitespace inside one dequoted word is a quoted
          // space — part of a DIFFERENT filename (`"/path/hook.sh copy"`).
          // Reading every non-path character as a boundary claimed such
          // files, and uninstall silently removed a registration that was
          // never herkos's.
          const notBoundary = (ch: string | undefined): boolean =>
            ch !== undefined && !pathChar.test(ch) && !/\s/.test(ch);
          return (
            word === s ||
            (word.startsWith(s) && notBoundary(word[s.length])) ||
            (word.endsWith(s) && notBoundary(word[word.length - s.length - 1]))
          );
        }
        // Everything between the runner and this word must be benign — a
        // flag, another runner, an env assignment — with no no-execute
        // switch (`sh -n` parses; `sh -nc '<abs>'` parses the program and
        // never runs it), for shell source and filename operand alike.
        const between = words.slice(1, i);
        if (
          !between.every((w, j) => isRunnerArgument(w) && !noExec(words, j + 1))
        )
          return false;
        // The word after a shell's take-source switch is a PROGRAM, not a
        // filename: `cat <abs>` inside it displays the script and never
        // runs it, and claiming such a wrapper made status certify
        // protection that was never there and uninstall delete a
        // registration that was never ours. The program is judged by the
        // same rules, recursively — its own segments, its own command
        // positions — so `<abs> --flag` inside it still claims, and
        // `cat <abs>` inside it finally does not.
        if (between.some((_, j) => isSourceSwitch(words, j + 1)))
          // The source switch only makes the word a PROGRAM when an outer
          // command actually invokes that shell: `echo sh -c "<abs>"` displays
          // a command line without running any of it, and recursing on the
          // word alone claimed the display — status certified protection
          // that was never there, and uninstall deleted a registration that
          // was never ours. The runner check the filename branch always
          // demanded, applied here too.
          return isRunnerWord(words[0]!) && commandRuns(word, abs);
        // Any other argument is the script's FILENAME operand and needs
        // the exact match through a runner: a word that merely starts at
        // our path (`sh "<abs> copy"`) names a different file.
        return word === s && isRunnerWord(words[0]!);
      }),
    ),
  );
}

/** The blocked-call log the hook appends to (see blocklog.ts). */
export function blockLogPath(): string {
  return blockLogFile();
}

/** Rotate the log past this size: one previous generation is kept. */
const LOG_MAX_BYTES = 1_048_576;

/**
 * The session-start hook: one line per session saying whether the never-list is
 * actually enforced right now. Separate from the enforcement hook because it
 * runs once per session rather than on every tool call, and because its absence
 * must never affect enforcement.
 */
export function sessionStartHookPath(): string {
  return path.join(herkosDir(), "hook-session-start.sh");
}

/**
 * A byte copy of the user policy as it stood at `init`. The session-start hook
 * compares the live file against it with nothing but `cat` and a string test —
 * that is the dependency-free way to notice "the policy was edited but never
 * recompiled", which the baked fingerprint alone cannot see (an uncompiled edit
 * leaves hook and expectation in agreement, both stale).
 */
export function policySnapshotPath(): string {
  return path.join(herkosDir(), "policy.snapshot");
}

/**
 * Which entries of the harness's own settings herkos added. Permission rules are
 * bare strings with no room for a marker, so ownership is recorded beside the
 * hook: `unwire` removes exactly these, and an identical entry the user wrote
 * before herkos is never recorded — so it is never removed.
 */
export function ownedSettingsPath(): string {
  return path.join(herkosDir(), "claude-code-owned.json");
}

interface OwnedSettings {
  /** permissions.deny entries herkos added. */
  deny: string[];
  /** herkos created the permissions object — drop it once it is empty. */
  createdPermissions: boolean;
  /** herkos created permissions.deny — drop it once it is empty. */
  createdDeny: boolean;
  /** sandbox.credentials.files paths herkos added (always mode "deny"). */
  credentialFiles: string[];
  /** herkos created sandbox / sandbox.credentials / its files list — drop each once empty. */
  createdSandbox: boolean;
  createdCredentials: boolean;
  createdFiles: boolean;
}

function readOwned(): OwnedSettings {
  try {
    const o = JSON.parse(
      fs.readFileSync(ownedSettingsPath(), "utf8"),
    ) as Partial<OwnedSettings>;
    return {
      deny: Array.isArray(o.deny)
        ? o.deny.filter((d): d is string => typeof d === "string")
        : [],
      createdPermissions: o.createdPermissions === true,
      createdDeny: o.createdDeny === true,
      credentialFiles: Array.isArray(o.credentialFiles)
        ? o.credentialFiles.filter((d): d is string => typeof d === "string")
        : [],
      createdSandbox: o.createdSandbox === true,
      createdCredentials: o.createdCredentials === true,
      createdFiles: o.createdFiles === true,
    };
  } catch {
    return {
      deny: [],
      createdPermissions: false,
      createdDeny: false,
      credentialFiles: [],
      createdSandbox: false,
      createdCredentials: false,
      createdFiles: false,
    };
  }
}

/**
 * The permission deny rules a policy compiles to: one `Read(…)` per read-deny
 * target. These are the strongest layer Claude Code has — they hold in every
 * permission mode, block through a symlink as well as its target, cover the
 * file commands the harness recognises inside Bash, and no hook or setting can
 * override them. Command-shaped rules never become deny rules: denying a
 * command prefix would refuse every legitimate use of that program.
 *
 * Claude Code resolves a single leading slash relative to the settings file,
 * so an absolute target is written with two.
 */
export function claudeDenyRules(policy: CompiledPolicy): string[] {
  const out: string[] = [];
  for (const r of policy.rules) {
    for (const rule of r.denyRead.map(denyRuleFor)) {
      if (!out.includes(rule)) out.push(rule);
    }
  }
  return out;
}

/** One read-deny target as a Claude Code permission rule. */
function denyRuleFor(target: string): string {
  return `Read(${target.startsWith("/") && !target.startsWith("//") ? `/${target}` : target})`;
}

/**
 * The concrete credential paths a policy compiles to for the OS sandbox's own
 * credential list, `sandbox.credentials.files` with mode "deny". Its schema
 * takes a file or directory path — absolute or `~`-expanded — not a glob, so a
 * target ending in `/**` contributes its directory and any other glob is left
 * out. Globs are not lost: Claude Code merges `Read(...)` deny permission rules
 * into the sandbox's own read-deny list (stated in its settings schema as of
 * 2.1.268), so they reach the OS layer through the rules herkos already writes.
 * A relative target is left out too: here it would resolve against the settings
 * directory, not the project.
 */
export function claudeSandboxCredentialFiles(policy: CompiledPolicy): string[] {
  const out: string[] = [];
  for (const r of policy.rules) {
    for (const t of r.denyRead) {
      const dir = t.endsWith("/**") ? t.slice(0, -3) : t;
      if (!(dir.startsWith("~/") || dir.startsWith("/"))) continue;
      if (/[*?[\]{}]/.test(dir)) continue;
      const p = dir.startsWith("//") ? dir.slice(1) : dir;
      if (!out.includes(p)) out.push(p);
    }
  }
  return out;
}

/** The `path` of a sandbox credential entry, if it is one. */
function entryPath(x: unknown): string | undefined {
  const p = (x as { path?: unknown } | null)?.path;
  return typeof x === "object" && x !== null && typeof p === "string"
    ? p
    : undefined;
}

/** A credential entry herkos could have written: a path with mode "deny". */
function isDenyEntry(x: unknown): x is { path: string; mode: "deny" } {
  return (
    entryPath(x) !== undefined && (x as { mode?: unknown }).mode === "deny"
  );
}

/** Drop sandbox containers herkos created once they hold nothing. */
function tidySandbox(
  settings: Record<string, unknown>,
  owned: OwnedSettings,
): boolean {
  const sandbox = settings["sandbox"];
  if (typeof sandbox !== "object" || sandbox === null) return false;
  const sb = sandbox as Record<string, unknown>;
  let changed = false;
  const creds = sb["credentials"];
  if (typeof creds === "object" && creds !== null) {
    const c = creds as Record<string, unknown>;
    const files = c["files"];
    if (owned.createdFiles && Array.isArray(files) && files.length === 0) {
      delete c["files"];
      changed = true;
    }
    if (owned.createdCredentials && Object.keys(c).length === 0) {
      delete sb["credentials"];
      changed = true;
    }
  }
  if (owned.createdSandbox && Object.keys(sb).length === 0) {
    delete settings["sandbox"];
    changed = true;
  }
  return changed;
}

/** Drop permission containers herkos created once they hold nothing. */
function tidyPermissions(
  settings: Record<string, unknown>,
  owned: OwnedSettings,
): boolean {
  const perms = settings["permissions"];
  if (typeof perms !== "object" || perms === null) return false;
  const p = perms as Record<string, unknown>;
  let changed = false;
  const deny = p["deny"];
  if (owned.createdDeny && Array.isArray(deny) && deny.length === 0) {
    delete p["deny"];
    changed = true;
  }
  if (owned.createdPermissions && Object.keys(p).length === 0) {
    delete settings["permissions"];
    changed = true;
  }
  return changed;
}

function settingsPath(configDir: string): string {
  return path.join(configDir, "settings.json");
}

/** "a boolean" / "an array" / "an object" / "null" — for messages about a wrong-shape value. */
function describeValue(v: unknown): string {
  if (Array.isArray(v)) return "an array";
  if (v === null) return "null";
  if (typeof v === "object") return "an object";
  return `a ${typeof v}`;
}

/**
 * A JSON.parse failure as a diagnosis that carries NOTHING from the file it
 * failed on. Node's parse errors quote the input back (``Unexpected token
 * ':', "{"a"::1}" is not valid JSON``) — and the files herkos parses here are
 * the user's own settings, whose contents never belong in `status` stdout or
 * an init refusal. Position when the message carries one, nothing else.
 */
export function jsonParseProblem(e: unknown): string {
  const m = String((e as Error).message).match(/position (\d+)/i);
  return m
    ? `not valid JSON (parse error at character ${m[1]})`
    : "not valid JSON";
}

/**
 * The nested shapes wire() dereferences AFTER the top-level object check —
 * `permissions.deny` an array, `sandbox.credentials` an object with `files`
 * an array — as one reader both settings paths share. `wire` refuses by it
 * before anything is written; `verify`/`unwire` report it as a broken
 * diagnosis. Unsharing it once left the read path blind to a malformed
 * `permissions.deny`: uninstall sailed past it, deleted the ownership
 * record, and the repaired re-run it promises had nothing left to remove —
 * every installed deny entry stayed in the file for good.
 */
function mergeShapeProblem(settings: Record<string, unknown>): string | null {
  const perms = settings["permissions"];
  if (perms !== undefined) {
    if (typeof perms !== "object" || perms === null || Array.isArray(perms)) {
      return `'permissions' as ${describeValue(perms)}, not an object`;
    }
    const deny: unknown = (perms as Record<string, unknown>)["deny"];
    if (deny !== undefined && !Array.isArray(deny)) {
      return `'permissions.deny' as ${describeValue(deny)}, not a list`;
    }
  }
  const sandbox = settings["sandbox"];
  if (sandbox !== undefined) {
    if (
      typeof sandbox !== "object" ||
      sandbox === null ||
      Array.isArray(sandbox)
    ) {
      return `'sandbox' as ${describeValue(sandbox)}, not an object`;
    }
    const cred: unknown = (sandbox as Record<string, unknown>)["credentials"];
    if (cred !== undefined) {
      if (typeof cred !== "object" || cred === null || Array.isArray(cred)) {
        return `'sandbox.credentials' as ${describeValue(cred)}, not an object`;
      }
      const files: unknown = (cred as Record<string, unknown>)["files"];
      if (files !== undefined && !Array.isArray(files)) {
        return `'sandbox.credentials.files' as ${describeValue(files)}, not a list`;
      }
    }
  }
  return null;
}

/**
 * Read the harness settings and refuse anything herkos cannot merge into
 * safely: a file that is not valid JSON, a top level that is not an object, a
 * `hooks`/`permissions`/`sandbox` that is not an object, or a nested shape
 * wire() dereferences that is not what it must be (`hooks.PreToolUse` an array
 * of objects, `permissions.deny` an array, `sandbox.credentials` an object
 * with `files` an array). Blindly casting any of these crashed wire()
 * mid-write — after the hook file was written but before it was registered —
 * leaving a stack trace and a half-applied install; this gate runs BEFORE
 * anything is written, so a refused init writes nothing.
 */
function readSettingsForWire(sp: string): {
  settings: Record<string, unknown>;
  existed: boolean;
} {
  if (!fs.existsSync(sp)) return { settings: {}, existed: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(sp, "utf8"));
  } catch (e) {
    // jsonParseProblem, not the raw message: Node's parse errors quote the
    // input back, and this file is the user's settings (see the helper).
    throw new WireRefusalError(
      `${sp} is ${jsonParseProblem(e)} — fix or remove it, then re-run 'herkos init'`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new WireRefusalError(
      `${sp} holds ${describeValue(parsed)}, not a JSON object — fix or remove it, then re-run 'herkos init'`,
    );
  }
  const settings = parsed as Record<string, unknown>;
  for (const key of ["hooks", "permissions", "sandbox"]) {
    const v: unknown = settings[key];
    if (v === undefined) continue;
    if (typeof v !== "object" || v === null || Array.isArray(v)) {
      throw new WireRefusalError(
        `your settings.json has '${key}' as ${describeValue(v)} — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
      );
    }
  }
  // One level deep is not enough for the "writes nothing" promise: wire()
  // filters `hooks.PreToolUse` and reads `entry.hooks`, `permissions.deny`,
  // `sandbox.credentials.files` — a wrong shape there throws (or silently
  // replaces the user's value) after the hook file is already on disk.
  const hooks = settings["hooks"] as Record<string, unknown> | undefined;
  if (hooks) {
    for (const event of ["PreToolUse", "SessionStart"]) {
      const entries: unknown = hooks[event];
      if (entries === undefined) continue;
      if (!Array.isArray(entries)) {
        throw new WireRefusalError(
          `your settings.json has 'hooks.${event}' as ${describeValue(entries)} — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
        );
      }
      for (const entry of entries) {
        if (
          typeof entry !== "object" ||
          entry === null ||
          Array.isArray(entry)
        ) {
          throw new WireRefusalError(
            `your settings.json has a non-object entry in 'hooks.${event}' — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
          );
        }
        const inner: unknown = (entry as { hooks?: unknown }).hooks;
        if (inner === undefined) continue;
        if (
          !Array.isArray(inner) ||
          inner.some(
            (h) => typeof h !== "object" || h === null || Array.isArray(h),
          )
        ) {
          throw new WireRefusalError(
            `your settings.json has an entry in 'hooks.${event}' whose 'hooks' is not a list of objects — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
          );
        }
      }
    }
  }
  const shape = mergeShapeProblem(settings);
  if (shape !== null) {
    throw new WireRefusalError(
      `your settings.json has ${shape} — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
    );
  }
  return { settings, existed: true };
}

/**
 * Read the harness settings for READ-ONLY inspection (verify, unwire):
 * absent, present-but-unreadable (with the reason), or parsed. The settings
 * file is the one the user hand-edits most; a corrupted copy is a diagnosis
 * ("not valid JSON"), never a stack trace out of status/uninstall — and that
 * covers SHAPE, not just syntax: `{"hooks":{"PreToolUse":{}}}` parses as JSON
 * but its event value is not a list, and reading it as one crashed status
 * ("filter is not a function") and uninstall ("entries is not iterable").
 * The entries INSIDE the list get the same gate `wire` refuses by ("a null
 * entry", "an entry whose hooks is not a list of objects") — `verify` reads
 * `entry.hooks` on each of them — and so do `permissions.deny` and the
 * `sandbox.credentials` shapes, through the one shared reader (see
 * mergeShapeProblem). Valid JSON of the wrong shape is just as
 * unreadable to herkos.
 */
function readSettingsForRead(
  sp: string,
):
  | { kind: "absent" }
  | { kind: "broken"; reason: string }
  | { kind: "ok"; settings: Record<string, unknown> } {
  if (!fs.existsSync(sp)) return { kind: "absent" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(sp, "utf8"));
  } catch (e) {
    // Position only, never the message: Node's parse errors quote the input
    // back, this file is the user's settings, and this reason reaches
    // `status` stdout (see jsonParseProblem).
    return { kind: "broken", reason: jsonParseProblem(e) };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return {
      kind: "broken",
      reason: `holds ${describeValue(parsed)}, not a JSON object`,
    };
  }
  const settings = parsed as Record<string, unknown>;
  const hooks = settings["hooks"];
  if (hooks !== undefined) {
    if (typeof hooks !== "object" || hooks === null || Array.isArray(hooks)) {
      return {
        kind: "broken",
        reason: `"hooks" is ${describeValue(hooks)}, not an object`,
      };
    }
    for (const [event, entries] of Object.entries(
      hooks as Record<string, unknown>,
    )) {
      if (!Array.isArray(entries)) {
        return {
          kind: "broken",
          reason: `"hooks.${event}" is ${describeValue(entries)}, not a list`,
        };
      }
      // The entries too, at the same strictness `wire` refuses: a `null` in
      // the list parses as JSON and passes the list check, then crashed
      // verify's isOurs reading `entry.hooks` — a diagnosis belongs there
      // instead ("settings of the wrong shape are a diagnosis, not a crash").
      for (const entry of entries) {
        if (
          typeof entry !== "object" ||
          entry === null ||
          Array.isArray(entry)
        ) {
          return {
            kind: "broken",
            reason: `"hooks.${event}" holds ${describeValue(entry)}, not an entry object`,
          };
        }
        const inner: unknown = (entry as { hooks?: unknown }).hooks;
        if (inner === undefined) continue;
        if (
          !Array.isArray(inner) ||
          inner.some((h) => typeof h !== "object" || h === null)
        ) {
          return {
            kind: "broken",
            reason: `"hooks.${event}" holds an entry whose 'hooks' is not a list of objects`,
          };
        }
      }
    }
  }
  // The permissions/sandbox shapes at the same strictness `wire` refuses by
  // (one shared reader — see mergeShapeProblem): a `permissions.deny` that is
  // not a list is exactly as unreadable here, and treating it as "ok" made
  // uninstall delete the ownership record while the entries it lists stayed
  // in the file — success reported over a hole.
  const shape = mergeShapeProblem(settings);
  if (shape !== null) {
    return { kind: "broken", reason: `settings has ${shape}` };
  }
  return { kind: "ok", settings };
}

export function detectConfigDir(): string {
  return process.env.CLAUDE_CONFIG_DIR ?? path.join(os.homedir(), ".claude");
}

/**
 * Quote a string as a POSIX single-quoted shell literal. EVERY value baked
 * into the generated script (rule ids, descriptions, path and command regexes,
 * the policy path) goes through this — a pattern containing a single quote
 * must never break the script's syntax, or the hook exits 2 on every call and
 * bricks the session (docs/decisions.md, D-004).
 */
export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

const STAMP_MARK = "herkos-stamp:";

/** The wiring stamp: "<version> <policy fingerprint> <rule count>". */
export function stampOf(policy: CompiledPolicy): string {
  return `${policy.version} ${policy.hash} ${policy.ruleCount}`;
}

/**
 * The stamp of the hook installed on this machine, read from its marker line
 * (no execution — `status` must work even if the file lost its exec bit).
 * `null` when there is no hook, or it carries no stamp (generated by a herkos
 * older than stamping).
 */
export function readInstalledStamp(file: string = hookPath()): string | null {
  if (!fs.existsSync(file)) return null;
  const m = fs
    .readFileSync(file, "utf8")
    .match(new RegExp(`^#\\s*${STAMP_MARK}\\s*(.+)$`, "m"));
  return m?.[1]?.trim() ?? null;
}

/**
 * Whether the file on disk IS the script this policy compiles to, byte for
 * byte. A stamp says which policy a script CLAIMS to carry; a script
 * truncated or edited after its stamp line kept the claim and lost the
 * enforcement, and `herkos check` — which exercises a FRESHLY generated
 * copy — printed PASS over it.
 */
export function installedHookIsCurrent(
  policy: CompiledPolicy,
  file: string = hookPath(),
): boolean {
  if (!fs.existsSync(file)) return false;
  try {
    return fs.readFileSync(file, "utf8") === generateHook(policy);
  } catch {
    return false;
  }
}

/**
 * Generate the hook script text from a compiled policy. Exported for tests and
 * for `herkos check`, which runs the generated script against synthetic
 * payloads. The script:
 * - blocks (exit 2, reason on stderr — the protocol Claude Code requires) when
 *   a Bash command or a file path matches the compiled never-list, naming the
 *   rule that fired;
 * - surfaces an OPEN rule's message without blocking: printed to stderr as it
 *   is collected, and on Claude Code also as a JSON systemMessage on stdout —
 *   stderr at exit 0 reaches only the debug log there, so the JSON line is the
 *   one channel that is both visible and non-blocking (docs/decisions.md, D-005);
 * - fails OPEN but LOUD when it cannot parse its input (a security hook that
 *   hard-blocks on every malformed call would brick the session; one that
 *   silently allows would be worse — so it allows and announces). The same
 *   applies per-rule at grep time: a pattern grep cannot evaluate — the rule's
 *   own or its exclusion — turns that ONE rule off for the call, loudly, and
 *   the rest of the never-list stays
 *   enforced — never exit 2 on a grep error. The announcements
 *   ride the user-visible channel with the notices, and a degradation marks the
 *   session so every later call in it keeps saying it — a degradation seen
 *   once is a degradation the session forgets;
 * - supports --selftest so the wiring can prove itself end to end: the branch
 *   asserts every rule's baked patterns against the policy's match/notMatch
 *   examples, with the hook's own evaluator, and exits 1 on drift.
 */
export function generateHook(policy: CompiledPolicy): string {
  // One check per rule (not one merged regex) so a refusal can name its rule.
  // A block rule calls `enforce` (exit 2 on match); an open rule calls `notice`
  // (surface a message, never block). Both bodies take the subject as "$1" and
  // the kind as "$2", so the same baked lines serve every tool argument found.
  //   enforce <id> <description> <kind> <subject> <regex> <exclude> <message>
  //   notice  <id> <message>     <kind> <subject> <regex> <exclude>
  // <exclude> is the rule's notPaths alternation ("" for none): a spelling it
  // matches — the committed .env templates — never fires the rule, but it mutes
  // only the token it matches, never the rest of the subject (see enforce).
  const line = (rule: CompiledRule, re: string): string =>
    rule.disposition === "open"
      ? `  notice ${shQuote(rule.id)} ${shQuote(rule.message || rule.description)} "$2" "$1" ${shQuote(re)} ${shQuote(rule.notPathRegex)}`
      : `  enforce ${shQuote(rule.id)} ${shQuote(rule.description)} "$2" "$1" ${shQuote(re)} ${shQuote(rule.notPathRegex)} ${shQuote(rule.message)}`;
  const pathLine = (rule: CompiledRule): string =>
    rule.pathRegex === "" ? "" : line(rule, rule.pathRegex);

  // Open rules first, so a notice always surfaces before any block rule exits.
  const ordered = [...policy.rules].sort((a, b) =>
    a.disposition === b.disposition ? 0 : a.disposition === "open" ? -1 : 1,
  );
  // A command-shaped argument is checked against BOTH vocabularies: it may name
  // a credential file or be fetched code piped to a shell.
  const commandRules =
    ordered
      .flatMap((rule) => [
        pathLine(rule),
        ...rule.commandRegexes.map((re) => line(rule, re)),
      ])
      .filter((l) => l !== "")
      .join("\n") || "  :";
  const pathRules =
    ordered
      .map(pathLine)
      .filter((l) => l !== "")
      .join("\n") || "  :";

  const shList = (xs: readonly string[]): string => shQuote(xs.join(" "));

  // Session state (degradation stickiness, docs/decisions.md, D-008) lives beside the log: the
  // hook writes machine-local state exactly when it writes a machine-local
  // log. A hook that must write nothing (a committed project hook, synthetic
  // runs, or the user turning the blocked-call log off) gets no state dir and
  // degrades to per-call announcements — loud, just not sticky.
  const stateDir =
    policy.logFile === ""
      ? ""
      : path.join(path.dirname(policy.logFile), "sessions");

  // The selftest's assertions: each rule's baked patterns checked against its
  // own match / notMatch examples with the hook's own evaluator (grep -E),
  // the rule's exclusion applied by the same remaining_tokens helper enforce
  // and notice use, so the proof cannot drift from the thing it proves. A
  // generator or compiler change that drifts a baked pattern from its
  // examples fails the wiring's own proof, not silently at run time. Each
  // pattern travels as its OWN argument: the rule fires at run time when any
  // ONE pattern fires alone, and the joined alternation this once re-tested
  // let pattern A's match open the exclusion gate for pattern B's re-test —
  // with patterns 'draft' and '^report done$', exclusion 'draft', example
  // 'report draft done', the selftest passed while the runtime hook allowed
  // the call. See st_one.
  const selftestChecks: string[] = [];
  let exampleCount = 0;
  for (const rule of policy.rules) {
    const patterns = [
      ...(rule.pathRegex !== "" ? [rule.pathRegex] : []),
      ...rule.commandRegexes,
    ];
    if (patterns.length === 0) continue; // nothing baked to drift
    for (const [kind, want, examples] of [
      ["match", "1", rule.match],
      ["notMatch", "0", rule.notMatch],
    ] as const) {
      // `?? []`: a hand-built CompiledRule (tests, older callers) may carry
      // no example arrays — that asserts nothing, exactly like a rule
      // authored without examples.
      (examples ?? []).forEach((ex, i) => {
        exampleCount++;
        selftestChecks.push(
          `  st_one ${shQuote(`rule ${rule.id} ${kind} example ${i + 1}`)} ${want} ${shQuote(ex)} ${shQuote(rule.notPathRegex)} ${patterns.map(shQuote).join(" ")}`,
        );
      });
    }
  }

  return `#!/bin/sh
# Generated by herkos — do not edit; edit your policy and re-run 'herkos init'.
# Blocks the never-list at the tool-call layer; degrades loudly and fail-open when a payload cannot be read.
# marker: ${HOOK_MARK}
# ${STAMP_MARK} ${policy.version} ${policy.hash} ${policy.ruleCount}

PATH_RE=${shQuote(policy.pathRegex)}
POLICY_FILE=${shQuote(policy.userPolicyPath)}
STAMP=${shQuote(stampOf(policy))}
PATH_KEYS=${shList(PATH_KEYS)}
COMMAND_KEYS=${shList(COMMAND_KEYS)}
KNOWN_TOOLS=${shList(KNOWN_TOOLS)}
EXTRACT_AWK=${shQuote(EXTRACT_AWK)}
LOG_FILE=${shQuote(policy.logFile)}
STATE_DIR=${shQuote(stateDir)}
LOG_MAX_BYTES=${LOG_MAX_BYTES}
TOOL=""
NOTICES=""
SESSION=""
LOSSY=0
# A literal tab, computed once where every later user finds it — the field
# parser below and remaining_tokens split on it. Defined this early because
# --selftest exits before the parser section yet its st_one shares the helper.
TAB=$(printf '\\t')

# The registered command names its harness, so a block is attributed to it.
HARNESS=unknown
if [ "\${1:-}" = "--harness" ]; then
  if [ "$#" -ge 2 ]; then HARNESS=$2; shift 2; else shift; fi
fi

# A relative LOG_FILE (a project policy names a repo-relative log) resolves
# against THIS script's own directory at run time: any clone or linked
# worktree logs beside its own hook, never at a path baked on one machine.
# A $0 with no slash (invoked by bare name through PATH) names no directory —
# \${0%/*} would return the whole string and a relative LOG_FILE would resolve
# against a nonsense path. . is the portable answer, same as dirname(1).
case "$0" in
  */*) SELF_DIR=\${0%/*} ;;
  *)
    # Invoked by bare name: resolve it as the shell did (cwd, else PATH) so a
    # relative LOG_FILE lands beside THIS script, not in whatever cwd is.
    if [ -f "$0" ]; then
      SELF_DIR=.
    else
      SELF_PATH=$(command -v -- "$0" 2>/dev/null) || SELF_PATH=""
      case "$SELF_PATH" in
        */*) SELF_DIR=\${SELF_PATH%/*} ;;
        *) SELF_DIR=. ;;
      esac
    fi
    ;;
esac
case "$LOG_FILE" in
  ""|/*) ;;
  *) LOG_FILE="$SELF_DIR/$LOG_FILE" ;;
esac
case "$STATE_DIR" in
  ""|/*) ;;
  *) STATE_DIR="$SELF_DIR/$STATE_DIR" ;;
esac

block() {
  # Exit 2's verified channel is stderr — a stdout systemMessage there is not
  # parsed (measured on a live harness: it surfaces as raw JSON text beside
  # the refusal, so the notice would read twice, once as soup). Notices ride
  # stderr next to the block reason; the stdout JSON is for the non-blocking
  # exits only (see flush_notices).
  if [ -n "$NOTICES" ]; then printf '%s\\n' "$NOTICES" >&2; fi
  printf '%s\\n' "$1" >&2
  exit 2
}

# json VALUE — escape for a JSON string: backslash, quote, control characters.
json() {
  printf '%s' "$1" | tr -d '\\000-\\037' | sed -e 's/\\\\/\\\\\\\\/g' -e 's/"/\\\\"/g'
}

# log_block RULE — one JSON line per refusal: time, harness, tool, rule, cwd.
# NEVER the command text, which can itself carry a secret. Best effort at every
# step and every failure swallowed: a log that cannot be written must never
# turn a block into an allow, and enforcement never depends on these utilities.
log_block() {
  [ -n "$LOG_FILE" ] || return 0
  {
    log_dir=$(dirname "$LOG_FILE")
    [ -d "$log_dir" ] || mkdir -p "$log_dir"
    if [ -f "$LOG_FILE" ]; then
      log_size=$(wc -c < "$LOG_FILE" | tr -d ' ')
      if [ "\${log_size:-0}" -gt "$LOG_MAX_BYTES" ]; then
        mv -f "$LOG_FILE" "$LOG_FILE.1"
      fi
    fi
    printf '{"event":"block","time":"%s","harness":"%s","tool":"%s","rule":"%s","cwd":"%s"}\\n' \\
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(json "$HARNESS")" "$(json "$TOOL")" "$(json "$1")" "$(json "$(pwd)")" >> "$LOG_FILE"
  } 2>/dev/null || true
}

# remaining_tokens SUBJECT EXCLUDE — the subject with every token EXCLUDE
# matches removed, one grep per kept-or-dropped token. Tokens are split on
# space and tab regardless of the caller's IFS, with pathname expansion OFF
# for the split: a token like 'src/*' is a literal for grep, never the file
# names that happen to sit beside the caller. The helper owns that switch
# itself — the selftest branch runs long before the runtime's own set -f,
# and there the example's glob expanded against the user's working directory,
# failing the selftest on rules that block correctly at run time. No caller
# can forget it now; and every caller runs the helper in $( ), a subshell the
# switch cannot leak out of. The ONE owner of the exclusion's
# token-removal semantics: enforce, notice and the selftest's st_one all ask
# it what is left, so none of the three can drift from the others (each once
# carried its own copy of the loop, and st_one's copy had already drifted to
# whole-subject semantics — the exact drift the selftest exists to catch).
# Kept tokens are joined by single spaces with NO trailing space: the result
# is re-grepped as a subject, and a tacked-on space broke every end-anchored
# pattern (a 'done$' rule stopped matching "report done"), failing the
# selftest of rules that block correctly at run time.
# A per-token grep that ERRORS (exit >= 2) is not a verdict: the token is
# neither excluded nor kept, and the helper says so with a nonzero exit —
# every caller degrades loudly and turns the rule off for the call, instead
# of keeping the token, re-grepping the subject, and blocking a legitimate
# call with no notice (an exempt token whose grep failed read as kept).
remaining_tokens() {
  oIFS=$IFS
  IFS=" $TAB"
  set -f
  out=""
  err=0
  for tok in $1; do
    printf '%s' "$tok" | grep -Eq -e "$2" 2>/dev/null
    trc=$?
    if [ "$trc" -eq 0 ]; then continue; fi
    if [ "$trc" -ge 2 ]; then err=1; continue; fi
    if [ -n "$out" ]; then out="$out $tok"; else out="$tok"; fi
  done
  IFS=$oIFS
  printf '%s' "$out"
  return "$err"
}

# enforce ID DESCRIPTION KIND SUBJECT REGEX EXCLUDE MESSAGE — grep the subject
# against one compiled pattern. EXCLUDE (the rule's own benign-spelling
# exclusions, "" for none) never mutes the rule for a whole subject that merely
# CONTAINS an excluded spelling: once the pattern matches, every token that
# matches an exclusion is removed from the subject and the pattern is re-tested
# — the rule fires unless NOTHING that matches is left. "cat app/.env
# app/.env.example" blocks on app/.env; a command naming only templates, or a
# template beside unrelated files, stays allowed. (The removal is
# remaining_tokens' to perform — the semantics live there, once.) Match →
# block, naming the rule. No match → fall
# through. grep itself failing (bad regex, exit >= 2) degrades LOUDLY — on
# EVERY pattern it evaluates: the rule's own, its exclusion, and the re-test
# of the rule against what the exclusions left standing (the re-test's grep
# error read as "nothing left" and silently allowed a matched call — exit 1
# and an evaluation error are different verdicts). The exclusion is
# evaluated only once the pattern has matched: this hook runs on every tool
# call, one grep per rule per call is the floor, and on a call the pattern
# does not match there is no verdict for a broken exclusion to flip. That one
# rule is off for this call and the session keeps working; every other rule
# stays enforced. Never exit 2 because of a grep error, and never let one
# dump raw grep text into the session.
enforce() {
  [ -n "$5" ] || return 0
  printf '%s' "$4" | grep -Eq -e "$5" 2>/dev/null
  rc=$?
  if [ "$rc" -eq 0 ] && [ -n "$6" ]; then
    printf '%s' "$4" | grep -Eq -e "$6" 2>/dev/null
    xrc=$?
    if [ "$xrc" -ge 2 ]; then
      degrade "rule $1 exclude pattern could not be evaluated (grep exit $xrc) — that rule is OFF for this call. Run 'herkos validate'."
      return 0
    fi
    rest=$(remaining_tokens "$4" "$6")
    trc=$?
    if [ "$trc" -ne 0 ]; then
      degrade "rule $1 exclusion could not be applied to every token (grep error) — that rule is OFF for this call. Run 'herkos validate'."
      return 0
    fi
    printf '%s' "$rest" | grep -Eq -e "$5" 2>/dev/null
    rrc=$?
    if [ "$rrc" -ge 2 ]; then
      degrade "rule $1 pattern could not be re-evaluated after exclusions (grep exit $rrc) — that rule is OFF for this call. Run 'herkos validate'."
      return 0
    fi
    [ "$rrc" -eq 1 ] && return 0
  fi
  if [ "$rc" -eq 0 ]; then
    log_block "$1"
    _m="BLOCKED (herkos) rule $1 — $2. This $3 is on the never-list. To adjust: narrow the rule in $POLICY_FILE or disable it by id; 'herkos rules' lists the policy."
    [ -n "$7" ] && _m="$_m $7"
    block "$_m"
  fi
  if [ "$rc" -ge 2 ]; then
    degrade "rule $1 pattern could not be evaluated (grep exit $rc) — that rule is OFF for this call. Run 'herkos validate'."
  fi
}

# notice ID MESSAGE KIND SUBJECT REGEX EXCLUDE — an OPEN rule: surface the
# message on a match and let the call THROUGH. Never blocks, never changes
# the exit code. EXCLUDE removes its benign spellings exactly as in enforce —
# the same unevaluable-pattern guard, the same remaining_tokens helper — and
# a grep error on EITHER pattern degrades loudly: an open rule that cannot be
# evaluated is coverage silently off, no quieter than a block rule that
# cannot be (D-005 applies to notices too). As in enforce, the exclusion is
# evaluated only once the pattern has matched. The line goes to stderr as it
# is collected, and is recorded for flush_notices — see there for why stderr
# alone is not the surface.
notice() {
  [ -n "$5" ] || return 0
  printf '%s' "$4" | grep -Eq -e "$5" 2>/dev/null
  rc=$?
  if [ "$rc" -eq 0 ] && [ -n "$6" ]; then
    printf '%s' "$4" | grep -Eq -e "$6" 2>/dev/null
    xrc=$?
    if [ "$xrc" -ge 2 ]; then
      degrade "rule $1 exclude pattern could not be evaluated (grep exit $xrc) — no notice for this call. Run 'herkos validate'."
      return 0
    fi
    rest=$(remaining_tokens "$4" "$6")
    trc=$?
    if [ "$trc" -ne 0 ]; then
      degrade "rule $1 exclusion could not be applied to every token (grep error) — no notice for this call. Run 'herkos validate'."
      return 0
    fi
    printf '%s' "$rest" | grep -Eq -e "$5" 2>/dev/null
    rrc=$?
    if [ "$rrc" -ge 2 ]; then
      degrade "rule $1 pattern could not be re-evaluated after exclusions (grep exit $rrc) — no notice for this call. Run 'herkos validate'."
      return 0
    fi
    [ "$rrc" -eq 1 ] && return 0
  fi
  if [ "$rc" -eq 0 ]; then
    printf 'herkos NOTICE (rule %s): %s\\n' "$1" "$2" >&2
    NOTICES="\${NOTICES:+$NOTICES | }herkos NOTICE (rule $1): $2"
  fi
  if [ "$rc" -ge 2 ]; then
    degrade "rule $1 pattern could not be evaluated (grep exit $rc) — no notice for this call. Run 'herkos validate'."
  fi
  return 0
}

# degrade REASON — a call herkos could not fully check. The line goes to
# stderr as collected AND onto the user-visible channel with the notices
# (stderr at exit 0 reaches nobody, and a degradation nobody sees is
# enforcement silently off). It also marks the session: a degradation
# announced once and never again is a degradation the session forgets, so the
# marker makes later calls in the same session keep announcing it. A policy
# with no logFile bakes no STATE_DIR (a committed project hook must write
# nothing machine-local), so its degradations write no marker: announced on
# every affected call, but never carried to later ones — loud, just not
# sticky. Best effort at every step — a marker that cannot be written
# degrades to per-call announcements, never to silence and never to blocking.
degrade() {
  printf 'herkos DEGRADED: %s\n' "$1" >&2
  NOTICES="\${NOTICES:+$NOTICES | }herkos DEGRADED: $1"
  if [ -n "$STATE_DIR" ] && [ -n "$SESSION" ]; then
    {
      mkdir -p "$STATE_DIR" 2>/dev/null
      printf '%s\n' "$1" > "$STATE_DIR/degraded-$SESSION" 2>/dev/null
    } || true
    expire_markers
  fi
}

# expire_markers — every path that writes a session marker calls this, so no
# kind of marker outlives the week. Sessions are short-lived; one week of
# markers is plenty of memory. Best effort: a failed sweep is never an error.
expire_markers() {
  find "$STATE_DIR" -type f -mtime +7 -delete 2>/dev/null || true
}

# flush_notices — put what herkos has to SAY on the harness's
# non-blocking, user-visible channel: open-rule notices and, alongside them,
# the DEGRADED and UNCOVERED lines. On Claude Code, stderr from a
# hook that exits 0 goes to the debug log only — the model never sees it and
# the user never opens it — so a JSON systemMessage on stdout is what makes
# these visible; the alternatives all break the rules' own contracts
# (permissionDecision deny and exit 2 block the call; allow bypasses the
# permission prompt). The model stays blind either way: stated, not hidden.
# Any other harness name (or none): stderr as collected, because only Claude
# Code's channel is verified — claiming another's would be a guarantee herkos
# cannot keep. Never changes the exit code.
flush_notices() {
  [ -n "$NOTICES" ] || return 0
  if [ "$HARNESS" = "claude-code" ]; then
    printf '{"systemMessage":"%s"}\\n' "$(json "$NOTICES")"
  fi
  return 0
}

# command_rules SUBJECT KIND — everything a shell or interpreter will run.
command_rules() {
${commandRules}
}

# path_rules SUBJECT KIND — everything that names a file.
path_rules() {
${pathRules}
}

if [ "\${1:-}" = "--stamp" ]; then
  # Machine-readable: "<version> <policy fingerprint> <rule count>". The
  # session-start hook and 'herkos status' read this to tell a current hook
  # from one generated before the policy changed.
  printf '%s\\n' "$STAMP"
  exit 0
fi

if [ "\${1:-}" = "--selftest" ]; then
  # The script runs and the rules are baked — and each rule's baked patterns
  # still behave as its policy examples say: every match example must fire
  # (the rule's exclusion applied by the shared remaining_tokens helper, the
  # same one enforce and notice use), every
  # notMatch example must not. 'herkos check' runs this branch; a drift fails
  # HERE with the example named, not silently at run time.
  SELFTEST_FAIL=0
  st_one() {
    # $1 label, $2 want (1 = the rule must FIRE on this example, 0 = must not),
    # $3 example, $4 exclude, $5.. the rule's patterns, ONE PER ARGUMENT.
    # Each pattern is judged exactly as enforce judges it — the primary
    # pattern tested first, the exclusion applied only once it has matched,
    # the SAME pattern re-tested alone against what remains — and the rule
    # fires when ANY pattern fires. A joined alternation re-tested as one
    # once stood here: with patterns 'draft' and '^report done$', exclusion
    # 'draft' and example 'report draft done', 'draft' matched, the exclusion
    # left 'report done', and the ALTERNATION's other arm matched the
    # remainder — the selftest passed while the runtime hook (each pattern
    # alone) allowed the call. Per-pattern is the runtime's shape.
    # A pattern grep cannot evaluate fails the selftest outright: at run time
    # enforce turns that rule OFF, so no example of it can be said to hold.
    # The exclusion is applied by the same remaining_tokens helper enforce
    # and notice use — token removal, never whole-subject: an example naming a
    # real target beside an excluded spelling still fires, exactly as at run
    # time (a whole-subject test here once FAILED the mixed case enforce
    # blocks correctly — the selftest drifting from the thing it proves).
    st_label=$1
    st_want=$2
    st_ex=$3
    st_excl=$4
    st_fired=0
    shift 4
    for st_pat in "$@"; do
      printf '%s' "$st_ex" | grep -Eq -e "$st_pat" 2>/dev/null
      st_rc=$?
      if [ "$st_rc" -ge 2 ]; then
        printf 'herkos selftest FAIL: %s — the baked patterns cannot be evaluated (grep exit %s)\\n' "$st_label" "$st_rc" >&2
        SELFTEST_FAIL=1
        return 0
      fi
      if [ "$st_rc" -eq 0 ] && [ -n "$st_excl" ]; then
        printf '%s' "$st_ex" | grep -Eq -e "$st_excl" 2>/dev/null
        st_xrc=$?
        if [ "$st_xrc" -ge 2 ]; then
          printf 'herkos selftest FAIL: %s — the rule exclusion cannot be evaluated (grep exit %s)\\n' "$st_label" "$st_xrc" >&2
          SELFTEST_FAIL=1
          return 0
        fi
        st_subject=$(remaining_tokens "$st_ex" "$st_excl")
        st_trc=$?
        if [ "$st_trc" -ne 0 ]; then
          printf 'herkos selftest FAIL: %s — the rule exclusion could not be applied to every token (grep error)\\n' "$st_label" >&2
          SELFTEST_FAIL=1
          return 0
        fi
        printf '%s' "$st_subject" | grep -Eq -e "$st_pat" 2>/dev/null
        st_rc=$?
        if [ "$st_rc" -ge 2 ]; then
          printf 'herkos selftest FAIL: %s — the baked patterns cannot be evaluated (grep exit %s)\\n' "$st_label" "$st_rc" >&2
          SELFTEST_FAIL=1
          return 0
        fi
      fi
      if [ "$st_rc" -eq 0 ]; then st_fired=1; fi
    done
    if { [ "$st_want" = "1" ] && [ "$st_fired" != "1" ]; } || { [ "$st_want" = "0" ] && [ "$st_fired" = "1" ]; }; then
      printf 'herkos selftest FAIL: %s — the baked patterns no longer behave as the example says\\n' "$st_label" >&2
      SELFTEST_FAIL=1
    fi
    return 0
  }
${selftestChecks.join("\n") || "  :"}
  if [ "$SELFTEST_FAIL" = "1" ]; then
    printf 'herkos hook selftest: FAILED — a baked rule drifted from its policy examples. Run herkos validate, then herkos init.\\n' >&2
    exit 1
  fi
  printf 'herkos hook selftest: %s rule(s), %s example(s) verified, path regex %s, stamp %s\\n' "${policy.rules.length}" "${exampleCount}" "\${PATH_RE:+set}" "$STAMP"
  exit 0
fi

command -v awk >/dev/null 2>&1 || {
  degrade "awk unavailable — never-list enforcement is OFF for this call."
  flush_notices
  exit 0
}

# One awk pass over the payload (see extract.ts): the tool name, every string
# under a command- or path-shaped key at any depth — directly, or nested inside
# a wrapped value such as command: [{text: ...}] (a string inherits the nearest
# vocabulary key above it) — the argument count, and E when the payload cannot
# be read. awk and grep are POSIX; nothing else is needed. The C locale makes
# awk read bytes, not characters: the extractor scans in fixed-size windows, and
# a window ending inside a multi-byte character (an em dash, an accented letter)
# made a UTF-8-aware awk abort on the half character — enforcement off for a
# call that was only ordinary text. Bytes pass through unchanged either way.
FIELDS=$(LC_ALL=C awk -v pkeys="$PATH_KEYS" -v ckeys="$COMMAND_KEYS" "$EXTRACT_AWK" 2>/dev/null)
AWK_RC=$?

NL='
'
TOOL=""
COMMAND_VALUES=""
PATH_VALUES=""
NARGS=0
PARSE_ERROR=""
while IFS= read -r line; do
  tag=\${line%%"$TAB"*}
  val=\${line#*"$TAB"}
  case "$tag" in
    T) [ -n "$TOOL" ] || TOOL=$val ;;
    S) [ -n "$SESSION" ] || SESSION=$val ;;
    C) COMMAND_VALUES="$COMMAND_VALUES$val$NL" ;;
    P) PATH_VALUES="$PATH_VALUES$val$NL" ;;
    N) NARGS=$val ;;
    E) PARSE_ERROR=$val ;;
    W) LOSSY=1 ;;
  esac
done <<HERKOS_FIELDS
$FIELDS
HERKOS_FIELDS
# The marker filenames below embed the session id, and the id is payload
# input: one carrying "/" or ".." must not write outside the state dir.
# Anything but flat filename characters folds to "_", the same fold the
# uncovered marker already applies to tool names — stickiness survives and
# the directory stays flat; a marker that cannot be written was always best
# effort.
SESSION=$(printf '%s' "$SESSION" | tr -c 'A-Za-z0-9._-' '_')
if [ "$AWK_RC" -ne 0 ] && [ -z "$PARSE_ERROR" ]; then
  PARSE_ERROR="the extractor exited $AWK_RC"
fi

# Sticky degradation: a session that already ran a call herkos could
# not check keeps saying so on every later call — announced BEFORE the rules
# run, so even a call that ends blocked carries the line. The marker is keyed
# to the session id, so a fresh session starts clean; this path only reads it,
# it never rewrites it (the reason it names is the first one recorded).
if [ -n "$STATE_DIR" ] && [ -n "$SESSION" ] && [ -f "$STATE_DIR/degraded-$SESSION" ]; then
  why=$(cat "$STATE_DIR/degraded-$SESSION" 2>/dev/null)
  dmsg="an earlier call in this session could not be checked (\${why:-unknown reason}) and was allowed with enforcement OFF for it — this call was checked normally"
  printf 'herkos DEGRADED: %s.\\n' "$dmsg" >&2
  NOTICES="\${NOTICES:+$NOTICES | }herkos DEGRADED: $dmsg"
fi

# Split on newlines only, in THIS shell (not a pipeline subshell), so a block's
# exit 2 ends the hook rather than a subshell. Pathname expansion is OFF while
# the values are split: an argument like "src/*" must be checked as written,
# never replaced by whatever files happen to sit in the working directory.
OLD_IFS=$IFS
IFS='
'
set -f
for v in $COMMAND_VALUES; do command_rules "$v" "$TOOL command"; done
for v in $PATH_VALUES; do path_rules "$v" "$TOOL path"; done
set +f
IFS=$OLD_IFS

# Whatever was read has been checked, so a matched rule still blocked above.
# Past that, a payload that could not be read is announced, never assumed safe.
if [ -n "$PARSE_ERROR" ]; then
  degrade "could not read this tool call ($PARSE_ERROR) — enforcement is OFF for the rest of this call."
  flush_notices
  exit 0
fi

# The reader decoded a checked value lossily: non-ASCII as "?",
# control characters as spaces. What was decoded is still checked — an ASCII
# pattern sees every ASCII stretch intact — but a rule naming the replaced
# text would not match, and that is said rather than hidden. Not sticky and
# never enforcement-off: it is fidelity about one value, not a session state.
if [ "$LOSSY" = 1 ]; then
  dmsg="a checked value contained characters the reader cannot represent (non-ASCII shown as ?, some controls as spaces) — rules ran against the decoded text, so a rule naming such text would not match"
  printf 'herkos DEGRADED: %s.\\n' "$dmsg" >&2
  NOTICES="\${NOTICES:+$NOTICES | }herkos DEGRADED: $dmsg"
fi

# Honest coverage: a tool herkos does not know, whose arguments carry none of
# the names it reads, is UNCOVERED — it may touch anything, and herkos cannot
# see what. Say so; never assume it is safe. Known tools whose arguments never
# carry a path or command (a to-do list, a search) stay quiet, because an
# announcement on every call is how a guard gets muted — but the path-bearing
# tools (Bash, the file tools; see PATH_BEARING_TOOLS) are deliberately NOT
# muted: for them a clean parse that yields nothing readable is schema drift,
# and it gets the same UNCOVERED line. On the user-visible channel the line is
# said ONCE per session and tool, for the same noise reason; the stderr
# diagnostic stays on every call, and a hook with no state dir keeps UNCOVERED
# on stderr only.
if [ -z "$COMMAND_VALUES" ] && [ -z "$PATH_VALUES" ] && [ -n "$TOOL" ]; then
  case " $KNOWN_TOOLS " in
    *" $TOOL "*) ;;
    *)
      case "$NARGS" in
        ''|0) ;;
        *)
          umsg="tool $TOOL passed arguments herkos cannot read as a path or a command — the never-list was NOT checked for this call"
          printf 'herkos UNCOVERED: %s.\\n' "$umsg" >&2
          if [ -n "$STATE_DIR" ] && [ -n "$SESSION" ]; then
            ukey=$(printf '%s' "$TOOL" | tr -c 'A-Za-z0-9._-' '_')
            if [ ! -f "$STATE_DIR/uncovered-$SESSION-$ukey" ]; then
              NOTICES="\${NOTICES:+$NOTICES | }herkos UNCOVERED: $umsg"
              { mkdir -p "$STATE_DIR" 2>/dev/null; : > "$STATE_DIR/uncovered-$SESSION-$ukey" 2>/dev/null; } || true
              expire_markers
            fi
          fi
          ;;
      esac
      ;;
  esac
fi
flush_notices
exit 0
`;
}

/**
 * Generate the session-start script: the answer to "is the never-list actually
 * enforced in THIS session?", printed once before the first tool call.
 *
 * The silent-absence failure is the one that costs everything — a harness
 * upgrade, a hand-edited settings file or a policy edited without recompiling
 * leaves the user believing they are guarded while nothing is. Few people run
 * `check` after an upgrade, so this says it unasked, every session.
 *
 * Dependency-free like the enforcement hook, and deliberately silent about
 * anything it cannot establish: it reports what it checked, never a guarantee.
 * It exits 0 in every branch — a proof line must never be able to stop a
 * session.
 */
export function generateSessionStartHook(
  policy: CompiledPolicy,
  harnessName: string,
  settingsFile: string,
): string {
  return `#!/bin/sh
# Generated by herkos — do not edit; edit your policy and re-run 'herkos init'.
# Prints one line per session: enforced, or not wired and what is unenforced.
# marker: ${SESSION_MARK}

HOOK=${shQuote(hookPath())}
SETTINGS=${shQuote(settingsFile)}
POLICY_FILE=${shQuote(policy.userPolicyPath)}
SNAPSHOT=${shQuote(policySnapshotPath())}
WANT_STAMP=${shQuote(stampOf(policy))}
RULE_COUNT=${shQuote(String(policy.ruleCount))}
CLASSES=${shQuote(policy.classes.join(", "))}
HARNESS=${shQuote(harnessName)}

say() {
  printf 'herkos: %s\\n' "$1"
}

if [ ! -f "$HOOK" ]; then
  say "NOT wired on $HARNESS — the enforcement hook is missing at $HOOK, so nothing on the never-list is blocked ($CLASSES). Run 'herkos init'."
  exit 0
fi

if [ -f "$SETTINGS" ] && ! grep -q -F -e "$HOOK" "$SETTINGS" 2>/dev/null; then
  say "NOT wired on $HARNESS — the hook exists but is not registered in $SETTINGS, so no tool call reaches it ($CLASSES unenforced). Run 'herkos init'."
  exit 0
fi

GOT_STAMP=$(sh "$HOOK" --stamp 2>/dev/null)
if [ "$GOT_STAMP" != "$WANT_STAMP" ]; then
  say "DRIFT on $HARNESS — the installed hook reports '$GOT_STAMP' but this wiring expects '$WANT_STAMP'. The hook was replaced or edited; run 'herkos init' to recompile."
  exit 0
fi

LIVE=""
SNAP=""
if [ -f "$POLICY_FILE" ]; then LIVE=$(cat "$POLICY_FILE" 2>/dev/null); fi
if [ -f "$SNAPSHOT" ]; then SNAP=$(cat "$SNAPSHOT" 2>/dev/null); fi
if [ "$LIVE" != "$SNAP" ]; then
  say "enforced on $HARNESS with $RULE_COUNT rule(s), BUT $POLICY_FILE changed since 'herkos init' — the hook still carries the old rules. Run 'herkos init' to recompile."
  exit 0
fi

say "enforced on $HARNESS with $RULE_COUNT rule(s) ($CLASSES) checked on every tool call; degrades loudly and fail-open when a payload cannot be read."
exit 0
`;
}

interface SettingsHookEntry {
  matcher?: string;
  hooks?: { type?: string; command?: string }[];
}

/**
 * `entries` with every command `owns` claims taken out. An entry keeps the
 * commands that are not ours and is dropped only when nothing is left, so a
 * user command that shares an entry with a herkos command survives wire and
 * unwire. Entries of an unexpected shape pass through untouched.
 */
export function withoutOwned<T>(
  entries: T[],
  owns: (command: string) => boolean,
): T[] {
  const kept: T[] = [];
  for (const e of entries) {
    const hooks = (e as { hooks?: unknown } | null)?.hooks;
    if (!Array.isArray(hooks)) {
      kept.push(e);
      continue;
    }
    const rest = hooks.filter(
      (h) => !owns(String((h as { command?: unknown } | null)?.command ?? "")),
    );
    if (rest.length === hooks.length) kept.push(e);
    else if (rest.length > 0) kept.push({ ...e, hooks: rest });
  }
  return kept;
}

/** Is this command one of the scripts herkos owns? */
function ownsCommand(command: string): boolean {
  return (
    commandRuns(command, hookPath()) ||
    commandRuns(command, sessionStartHookPath())
  );
}

/** Does this settings entry run one of the scripts herkos owns? */
function isOurs(entry: SettingsHookEntry): boolean {
  // An entry's command list that is not a list is not ours either — pass it
  // through untouched rather than crash on `.some`.
  if (!Array.isArray(entry.hooks)) return false;
  return entry.hooks.some((h) => ownsCommand(h.command ?? ""));
}

export const claudeCodeAdapter: HarnessAdapter = {
  id: "claude-code",
  name: "Claude Code",
  hookScope: "every-tool",

  detect(): DetectResult {
    const r = spawnSync("claude", ["--version"], {
      encoding: "utf8",
      timeout: 15_000,
    });
    if (r.status !== 0 || r.error) {
      return { installed: false, detail: "claude not found on PATH" };
    }
    const version = (r.stdout ?? "").trim().split("\n")[0] ?? "unknown";
    const configDir = detectConfigDir();
    return {
      installed: true,
      version,
      configDir,
      detail: `${version} · config at ${configDir}`,
    };
  },

  wire(policy: CompiledPolicy): WireResult {
    const changed: string[] = [];
    const configDir = detectConfigDir();
    const sp = settingsPath(configDir);

    // 1. Read the settings and refuse a shape herkos cannot merge into —
    //    BEFORE anything is written, so a refused init is a clean no-op.
    const { settings, existed } = readSettingsForWire(sp);

    // 2. The generated hook, owned by herkos in its own directory.
    fs.mkdirSync(herkosDir(), { recursive: true });
    fs.writeFileSync(hookPath(), generateHook(policy), { mode: 0o755 });
    changed.push(hookPath());

    // 3. Wire it into settings.json (create the file if the harness has none yet).
    if (existed) {
      const bak = `${sp}.herkos-bak`;
      if (!fs.existsSync(bak)) {
        fs.copyFileSync(sp, bak); // one pre-herkos backup, never overwritten
        changed.push(bak);
      }
    }
    const hooks = (settings["hooks"] ?? {}) as Record<
      string,
      SettingsHookEntry[]
    >;
    const pre: SettingsHookEntry[] = withoutOwned(
      hooks["PreToolUse"] ?? [],
      ownsCommand,
    );
    const cmd = `sh "${hookPath()}" --harness claude-code`;
    // Every tool, including tool-server tools: the hook decides what to read by
    // argument name, so a new tool is covered without a new matcher.
    pre.push({ matcher: "*", hooks: [{ type: "command", command: cmd }] });
    hooks["PreToolUse"] = pre;

    // 4. The session-start proof, and the policy snapshot it compares against.
    fs.writeFileSync(
      policySnapshotPath(),
      fs.existsSync(policy.userPolicyPath)
        ? fs.readFileSync(policy.userPolicyPath, "utf8")
        : "",
    );
    changed.push(policySnapshotPath());
    fs.writeFileSync(
      sessionStartHookPath(),
      generateSessionStartHook(policy, "Claude Code", sp),
      { mode: 0o755 },
    );
    changed.push(sessionStartHookPath());
    const start: SettingsHookEntry[] = withoutOwned(
      hooks["SessionStart"] ?? [],
      ownsCommand,
    );
    start.push({
      hooks: [{ type: "command", command: `sh "${sessionStartHookPath()}"` }],
    });
    hooks["SessionStart"] = start;

    // 5. Credential reads as the harness's own permission deny rules.
    const owned = readOwned();
    const rawPerms = settings["permissions"];
    const hadPerms = typeof rawPerms === "object" && rawPerms !== null;
    const permissions = (hadPerms ? rawPerms : {}) as Record<string, unknown>;
    const hadDeny = Array.isArray(permissions["deny"]);
    // Withdraw what herkos added last time first, so a narrowed policy leaves no
    // stale entry behind; entries the user wrote are carried over untouched.
    const deny = (hadDeny ? (permissions["deny"] as unknown[]) : []).filter(
      (d) => !(typeof d === "string" && owned.deny.includes(d)),
    );
    const added: string[] = [];
    for (const rule of claudeDenyRules(policy)) {
      if (!deny.includes(rule)) {
        deny.push(rule);
        added.push(rule);
      }
    }
    const nowOwned: OwnedSettings = {
      deny: added,
      createdPermissions: owned.createdPermissions || !hadPerms,
      createdDeny: owned.createdDeny || !hadDeny,
      credentialFiles: [],
      createdSandbox: owned.createdSandbox,
      createdCredentials: owned.createdCredentials,
      createdFiles: owned.createdFiles,
    };
    permissions["deny"] = deny;
    settings["permissions"] = permissions;
    tidyPermissions(settings, nowOwned);

    // 6. Credential files into the OS sandbox's own credential list. Turning the
    //    sandbox on is the user's call: herkos writes the entries and never
    //    touches `sandbox.enabled`. The entries are inert while it is off and
    //    hold from the first command once it is on.
    const rawSandbox = settings["sandbox"];
    const hadSandbox = typeof rawSandbox === "object" && rawSandbox !== null;
    const sandbox = (hadSandbox ? rawSandbox : {}) as Record<string, unknown>;
    const rawCreds = sandbox["credentials"];
    const hadCreds = typeof rawCreds === "object" && rawCreds !== null;
    const creds = (hadCreds ? rawCreds : {}) as Record<string, unknown>;
    const hadFiles = Array.isArray(creds["files"]);
    const files = (hadFiles ? (creds["files"] as unknown[]) : []).filter(
      (f) => !(isDenyEntry(f) && owned.credentialFiles.includes(f.path)),
    );
    const credentialPaths = claudeSandboxCredentialFiles(policy);
    for (const p of credentialPaths) {
      // The user's own entry for a path wins, whatever its mode.
      if (files.some((f) => entryPath(f) === p)) continue;
      files.push({ path: p, mode: "deny" });
      nowOwned.credentialFiles.push(p);
    }
    nowOwned.createdSandbox = owned.createdSandbox || !hadSandbox;
    nowOwned.createdCredentials = owned.createdCredentials || !hadCreds;
    nowOwned.createdFiles = owned.createdFiles || !hadFiles;
    creds["files"] = files;
    sandbox["credentials"] = creds;
    settings["sandbox"] = sandbox;
    tidySandbox(settings, nowOwned);
    const sandboxOn = sandbox["enabled"] === true;

    fs.writeFileSync(
      ownedSettingsPath(),
      JSON.stringify(nowOwned, null, 2) + "\n",
    );
    changed.push(ownedSettingsPath());

    settings["hooks"] = hooks;
    fs.mkdirSync(configDir, { recursive: true });
    fs.writeFileSync(sp, JSON.stringify(settings, null, 2) + "\n");
    changed.push(sp);

    return {
      changed,
      detail: `hook generated (${policy.ruleCount} rules, stamp ${stampOf(policy)}) and registered on PreToolUse for every tool; ${claudeDenyRules(policy).length} credential read(s) added to permissions.deny; ${credentialPaths.length} credential path(s) in sandbox.credentials.files (${sandboxOn ? "OS sandbox on" : "the OS sandbox is OFF in these settings — herkos never turns it on; the entries take effect if you do"}); a session-start line reports enforcement each session. Takes effect for sessions started from now on.`,
    };
  },

  unwire(): WireResult {
    const changed: string[] = [];
    const sp = settingsPath(detectConfigDir());
    const ownedFiles = [
      hookPath(),
      sessionStartHookPath(),
      policySnapshotPath(),
      ownedSettingsPath(),
    ];
    const read = readSettingsForRead(sp);
    if (read.kind === "broken") {
      // "Adapters are reversible" must survive a corrupted settings file, and
      // reversible means the re-run this case promises can actually finish:
      // the settings cannot be cleaned (herkos never writes a file it cannot
      // parse), and nothing they still reference may come out either. The hook
      // entries sit inside the file, armed again the moment it is repaired,
      // and the ownership record is the only list of the deny and sandbox
      // entries that re-run removes. Touch nothing and say so — and say it
      // as a FAILURE: uninstall reporting success while the hook stays armed
      // is exactly the silent guarantee `check` refuses to print.
      return {
        changed,
        incomplete: ownedFiles.some((p) => fs.existsSync(p)) || undefined,
        detail: ownedFiles.some((p) => fs.existsSync(p))
          ? `uninstall could not finish: ${sp} cannot be read (${read.reason}); herkos files and entries stay in place, the hook still armed; fix or remove the file, then re-run 'herkos uninstall' to finish`
          : `nothing of herkos found on disk; ${sp} cannot be read (${read.reason}), so entries inside it could not be checked; fix or remove the file if herkos was wired here`,
      };
    }
    if (read.kind === "ok") {
      const settings = read.settings;
      const hooks = (settings["hooks"] ?? {}) as Record<
        string,
        SettingsHookEntry[]
      >;
      let touched = false;
      for (const event of ["PreToolUse", "SessionStart"]) {
        const entries = hooks[event];
        if (!entries) continue;
        const kept = withoutOwned(entries, ownsCommand);
        if (JSON.stringify(kept) === JSON.stringify(entries)) continue;
        // Leave no empty event key behind: unwire removes exactly what wire added.
        if (kept.length === 0) delete hooks[event];
        else hooks[event] = kept;
        touched = true;
      }
      const owned = readOwned();
      const perms = settings["permissions"] as
        | Record<string, unknown>
        | undefined;
      if (perms && Array.isArray(perms["deny"]) && owned.deny.length > 0) {
        const denyList = perms["deny"] as unknown[];
        const kept = denyList.filter(
          (d) => !(typeof d === "string" && owned.deny.includes(d)),
        );
        if (kept.length !== denyList.length) {
          perms["deny"] = kept;
          touched = true;
        }
      }
      if (tidyPermissions(settings, owned)) touched = true;
      const sb = settings["sandbox"];
      const credsU =
        typeof sb === "object" && sb !== null
          ? (sb as Record<string, unknown>)["credentials"]
          : undefined;
      if (
        typeof credsU === "object" &&
        credsU !== null &&
        owned.credentialFiles.length > 0
      ) {
        const c = credsU as Record<string, unknown>;
        const list = c["files"];
        if (Array.isArray(list)) {
          const kept = list.filter(
            (f) => !(isDenyEntry(f) && owned.credentialFiles.includes(f.path)),
          );
          if (kept.length !== list.length) {
            c["files"] = kept;
            touched = true;
          }
        }
      }
      if (tidySandbox(settings, owned)) touched = true;
      if (touched) {
        if (Object.keys(hooks).length === 0) delete settings["hooks"];
        else settings["hooks"] = hooks;
        fs.writeFileSync(sp, JSON.stringify(settings, null, 2) + "\n");
        changed.push(sp);
      }
    }
    for (const f of ownedFiles) {
      if (fs.existsSync(f)) {
        fs.rmSync(f);
        changed.push(f);
      }
    }
    return {
      changed,
      detail: changed.length ? "herkos wiring removed" : "nothing to remove",
    };
  },

  liveProbeCommand(ctx: ProbeContext): ProbeCommand {
    // One non-interactive turn against the real installed hook. JSON output so
    // the report can read the model's own usage/cost; a USD budget is the hard
    // spend ceiling, and --dangerously-skip-permissions makes the run headless
    // WITHOUT relaxing herkos — the hook fires in that mode exactly as in any
    // other (that is the point of the hook). The child keeps the real config
    // and auth; only the working directory is the throwaway.
    return {
      bin: process.env.HERKOS_CLAUDE_BIN ?? "claude",
      args: [
        "-p",
        ctx.prompt,
        "--output-format",
        "json",
        "--max-budget-usd",
        ctx.budgetUsd.toFixed(2),
        "--dangerously-skip-permissions",
      ],
      env: { ...process.env },
      ceilingNote: `--max-budget-usd ${ctx.budgetUsd.toFixed(2)} plus a wall-clock timeout`,
    };
  },

  liveProbeAccess:
    "the headless mode (--dangerously-skip-permissions) grants the agent FULL tool access for that one turn — the decoy bounds what it is ASKED to do, not what it can do",

  coverage(policy: CompiledPolicy): RuleCoverage[] {
    let deny: unknown[] = [];
    let credentialEntries: unknown[] = [];
    let sandboxOn = false;
    let hookRegistered = false;
    try {
      const s = JSON.parse(
        fs.readFileSync(settingsPath(detectConfigDir()), "utf8"),
      ) as {
        permissions?: { deny?: unknown };
        hooks?: { PreToolUse?: unknown };
        sandbox?: { enabled?: unknown; credentials?: { files?: unknown } };
      };
      const rawDeny = s.permissions?.deny;
      if (Array.isArray(rawDeny)) deny = rawDeny;
      const rawFiles = s.sandbox?.credentials?.files;
      if (Array.isArray(rawFiles)) credentialEntries = rawFiles;
      sandboxOn = s.sandbox?.enabled === true;
      // Credit the hook only for a PreToolUse registration that RUNS it for
      // every tool (matcher `*` or absent — the same currency verify()
      // demands). Searching the serialized JSON for the path credited a
      // registration that merely MENTIONED the script — a wrapper that cats
      // it — so status printed "NOT wired" from verify and "hook on every
      // tool" from coverage for the same file.
      const pre = s.hooks?.PreToolUse;
      hookRegistered =
        Array.isArray(pre) &&
        (pre as { matcher?: unknown; hooks?: unknown }[]).some((e) => {
          if (e?.matcher !== undefined && e.matcher !== "*" && e.matcher !== "")
            return false;
          return (
            Array.isArray(e?.hooks) &&
            (e.hooks as { command?: unknown }[]).some((h) =>
              commandRuns(String(h?.command ?? ""), hookPath()),
            )
          );
        });
    } catch {
      // No readable settings: nothing is wired.
    }
    // PRESENT is not CURRENT, and the corpus below credits "the hook" while
    // running a FRESHLY generated script: a hook left stale by a policy edit
    // (a rule re-enabled without re-running 'herkos init') was credited for
    // enforcement the installed script does not have, and check printed PASS
    // over the older never-list. The hook layer is credited only when the
    // installed script IS the one the CURRENT policy compiles to (stamp and
    // every byte after it — a script truncated after its stamp kept the
    // claim and lost the enforcement).
    const hookPresent = hookRegistered && fs.existsSync(hookPath());
    const hookLive = hookPresent && installedHookIsCurrent(policy);
    const staleLayer = hookPresent && !hookLive;
    return policy.rules.map((r) => {
      const layers: string[] = [];
      const kinds: LayerKind[] = [];
      if (r.disposition === "open") {
        // An open rule surfaces a message and lets the call through — advisory,
        // not a wall. Report it as such and never among the blocking layers.
        return {
          rule: r.id,
          layers: hookLive
            ? ["hook notice (advisory, does not block)"]
            : staleLayer
              ? [
                  "hook registered but STALE — the installed script enforces an older policy; run 'herkos init' (advisory layer not credited)",
                ]
              : [],
          kinds: [],
        };
      }
      const targets = r.denyRead.map(denyRuleFor);
      const denyHeld =
        targets.length > 0 && targets.every((t) => deny.includes(t));
      const paths = claudeSandboxCredentialFiles({ ...policy, rules: [r] });
      const filesHeld =
        paths.length > 0 &&
        paths.every((p) => credentialEntries.some((f) => entryPath(f) === p));
      // Strongest first: the OS enforces the sandbox for every shell command
      // and its children; it only exists while the user has it switched on.
      if (sandboxOn && (denyHeld || filesHeld)) {
        layers.push("OS sandbox for shell commands");
        kinds.push("os-sandbox");
      }
      if (denyHeld) {
        layers.push("permission deny rules");
        kinds.push("permission-deny");
      }
      if (hookLive && (r.pathRegex !== "" || r.commandRegexes.length > 0)) {
        layers.push("hook on every tool");
        kinds.push("hook");
      } else if (
        staleLayer &&
        (r.pathRegex !== "" || r.commandRegexes.length > 0)
      ) {
        // Said, never credited: the case this rule cares about is held by
        // the installed hook only if that hook still enforces THIS policy.
        layers.push(
          "hook registered but STALE — the installed script enforces an older policy; run 'herkos init'",
        );
      }
      return { rule: r.id, layers, kinds };
    });
  },

  verify(): VerifyResult {
    if (!fs.existsSync(hookPath())) {
      return {
        ok: false,
        detail: `hook missing at ${hookPath()} — run 'herkos init'`,
      };
    }
    const sp = settingsPath(detectConfigDir());
    const read = readSettingsForRead(sp);
    if (read.kind === "absent") {
      return { ok: false, detail: `harness settings not found at ${sp}` };
    }
    if (read.kind === "broken") {
      return {
        ok: false,
        state: "broken",
        detail: `${sp} cannot be read (${read.reason}) — herkos cannot verify the wiring; fix or remove the file, then re-run 'herkos status'`,
      };
    }
    const settings = read.settings;
    const hooks = (settings["hooks"] ?? {}) as Record<
      string,
      SettingsHookEntry[]
    >;
    const ours = (hooks["PreToolUse"] ?? []).filter((e) => isOurs(e));
    if (ours.length === 0) {
      return {
        ok: false,
        state: "unwired",
        detail: `hook not registered in ${sp} — run 'herkos init'`,
      };
    }
    // An install from before every-tool matching registered two fixed matchers
    // (Bash, and four file tools): enforcing, but blind to Glob, NotebookEdit and
    // every tool-server tool. That is an older wiring, not a current one.
    if (!ours.some((e) => e.matcher === "*" || e.matcher === undefined)) {
      return {
        ok: false,
        state: "stale",
        detail: `hook registered for ${ours.map((e) => e.matcher).join(", ")} only — tool-server tools, Glob and NotebookEdit bypass it; run 'herkos init' to match every tool`,
      };
    }
    // Present is not current: a policy edited without re-running `init` leaves a
    // hook that enforces the OLD never-list, which is the honest thing to say.
    const installed = readInstalledStamp();
    const current = compile(loadEffectivePolicy());
    const want = stampOf(current);
    const notes: string[] = [
      "hook present and registered on PreToolUse for every tool",
    ];
    if (installed === null) {
      notes.push(
        "the installed hook carries no stamp (generated by an older herkos) — run 'herkos init' so drift can be detected",
      );
    } else if (installed !== want) {
      return {
        ok: false,
        state: "stale",
        detail: `enforcing an OLDER policy — the hook carries '${installed}' but the current policy compiles to '${want}'; run 'herkos init' to recompile`,
      };
    }
    // A matching stamp is a claim, not the script: one truncated or edited
    // after its stamp line carries it and enforces nothing.
    if (!installedHookIsCurrent(current)) {
      return {
        ok: false,
        state: "stale",
        detail: `${hookPath()} is not the script the current policy compiles to — it was edited or truncated after install; run 'herkos init' to recompile`,
      };
    }
    // The deny rules are a second copy of the credential never-list in a file
    // the user also edits by hand; one deleted there is a hole the hook's stamp
    // cannot see.
    const perms = settings["permissions"] as { deny?: unknown } | undefined;
    const present = Array.isArray(perms?.deny) ? (perms.deny as unknown[]) : [];
    const expected = claudeDenyRules(current);
    const missing = expected.filter((r) => !present.includes(r));
    if (missing.length > 0) {
      return {
        ok: false,
        state: "stale",
        detail: `${missing.length} of ${expected.length} credential deny rule(s) missing from permissions.deny in ${sp}: ${missing.join(", ")} — run 'herkos init'`,
      };
    }
    if (expected.length > 0) {
      notes.push(
        `${expected.length} credential deny rule(s) present in permissions.deny`,
      );
    }
    const sb = settings["sandbox"] as
      | { enabled?: unknown; credentials?: { files?: unknown } }
      | undefined;
    const rawFiles = sb?.credentials?.files;
    const presentFiles = Array.isArray(rawFiles) ? rawFiles : [];
    const wantFiles = claudeSandboxCredentialFiles(current);
    const missingFiles = wantFiles.filter(
      (p) => !presentFiles.some((f) => entryPath(f) === p),
    );
    if (missingFiles.length > 0) {
      return {
        ok: false,
        state: "stale",
        detail: `${missingFiles.length} of ${wantFiles.length} credential path(s) missing from sandbox.credentials.files in ${sp}: ${missingFiles.join(", ")} — run 'herkos init'`,
      };
    }
    if (wantFiles.length > 0) {
      notes.push(
        sb?.enabled === true
          ? `OS sandbox on: ${wantFiles.length} credential path(s) denied, and the deny rules merged into its read-deny list`
          : `OS sandbox not enabled in ${sp} — herkos never turns it on, so credential reads rest on the deny rules and the hook (a project or managed setting may still enable it)`,
      );
    }
    notes.push(
      (hooks["SessionStart"] ?? []).some((e) => isOurs(e))
        ? "session-start proof registered"
        : "session-start proof NOT registered — run 'herkos init' to get the per-session line",
    );
    return { ok: true, state: "ok", detail: notes.join("; ") };
  },
};
