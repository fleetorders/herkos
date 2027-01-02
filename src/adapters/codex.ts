/**
 * Codex CLI adapter (config surface verified on codex-cli 0.146.0 through 0.154.0).
 * Codex enforces MORE of the never-list than a coarse sandbox:
 *
 * - Credential reads → a permission profile with OS-enforced filesystem `deny`
 *   entries (Seatbelt/Landlock). This is seamless (no trust step) and is
 *   verified to block reads of denied paths/globs. Arguably stronger than a hook.
 * - Fetched-code execution → the same self-contained shell hook the Claude Code
 *   adapter uses, wired into Codex's PreToolUse (identical payload + exit-2-block
 *   protocol). HONEST CAVEAT: non-managed Codex hooks do not fire until the user
 *   trusts them once via `/hooks` in the Codex TUI — so herkos installs it and
 *   tells the user that one step is required to activate fetched-code blocking.
 *
 * Requires Codex >= 0.146 (the permission-profile system). This is a fast-moving
 * surface — execpolicy/permissions churn is expected; re-verify per release.
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { parse as parseToml } from "smol-toml";
import { collectCodexDeny, loadEffectivePolicy, compile } from "../policy.js";
import type { CompiledPolicy } from "../policy.js";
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
import {
  commandRuns,
  withoutOwned,
  generateHook,
  herkosDir,
  hookPath,
  jsonParseProblem,
  installedHookIsCurrent,
  readInstalledStamp,
  stampOf,
} from "./claude-code.js";

const PROFILE = "herkos";
const BEGIN = "# >>> herkos managed (do not edit between markers) >>>";
const END = "# <<< herkos managed <<<";
const MIN_MAJOR = 0;
const MIN_MINOR = 146;

function codexHome(): string {
  return process.env.CODEX_HOME ?? path.join(os.homedir(), ".codex");
}
const configPath = (): string => path.join(codexHome(), "config.toml");
const hooksJsonPath = (): string => path.join(codexHome(), "hooks.json");
const rulesDir = (): string => path.join(codexHome(), "rules");
export const codexRulesPath = (): string =>
  path.join(rulesDir(), "herkos.rules");
const codexOwnedPath = (): string => path.join(herkosDir(), "codex-owned.json");

/** The Codex binary; overridable for unusual installs and for tests. */
function codexBin(): string {
  return process.env.HERKOS_CODEX_BIN ?? "codex";
}

/**
 * The PROPOSED config.toml as a diagnosis that carries nothing from the file:
 * the whole document is parsed before a byte of it is written, so any
 * spelling of herkos's own keys the structural checks miss — a dotted
 * `permissions.herkos.extends = …` in the root, an inline root
 * `permissions = { herkos = { … } }` table — is refused as the duplicate
 * Codex would refuse at load, instead of written and breaking every Codex
 * session on the machine. smol-toml's own error message quotes the input
 * back with a caret diagram; the file is the user's config, so only the
 * line survives into herkos's refusal.
 */
function proposedTomlProblem(doc: string): string | null {
  try {
    parseToml(doc);
    return null;
  } catch (e) {
    const line = (e as { line?: unknown }).line;
    return typeof line === "number" && Number.isFinite(line)
      ? `would not parse as TOML after the rewrite (parse error at line ${line}) — the file likely already defines permissions.${PROFILE} in a spelling herkos does not model, or holds TOML herkos cannot read`
      : `would not parse as TOML after the rewrite — the file likely already defines permissions.${PROFILE} in a spelling herkos does not model, or holds TOML herkos cannot read`;
  }
}

interface CodexOwned {
  /** herkos created the rules directory — remove it once it is empty. */
  createdRulesDir: boolean;
  /**
   * herkos wrote the managed block and root selector into config.toml on
   * this machine. Uninstall's only proof that an UNMARKED
   * `[permissions."herkos"]`-shaped table is hers (a rewriting tool may
   * strip her markers and re-quote her table) — without it or the markers,
   * such a table is the user's and stays. It speaks only for the Codex
   * home named in `configHome`: the record lives in herkos's own directory,
   * shared by every CODEX_HOME, and one written for a first home took a
   * SECOND home's independently written profile for hers.
   */
  wroteConfig?: boolean;
  /** The Codex home whose config.toml `wroteConfig` was written into. */
  configHome?: string;
  /** Why Codex refused the generated prefix rules at the last `init`, if it did. */
  prefixRulesRejected?: string;
}

function readCodexOwned(): CodexOwned {
  try {
    const o = JSON.parse(
      fs.readFileSync(codexOwnedPath(), "utf8"),
    ) as Partial<CodexOwned>;
    return {
      createdRulesDir: o.createdRulesDir === true,
      ...(o.wroteConfig === true ? { wroteConfig: true } : {}),
      ...(typeof o.configHome === "string" ? { configHome: o.configHome } : {}),
      ...(typeof o.prefixRulesRejected === "string"
        ? { prefixRulesRejected: o.prefixRulesRejected }
        : {}),
    };
  } catch {
    return { createdRulesDir: false };
  }
}

// A JSON string literal is a valid Starlark string literal, including escaped
// quotes and backslashes (verified with codex execpolicy check, codex-cli 0.154.0).
const star = (x: string): string => JSON.stringify(x);
const starList = (xs: string[]): string => `[${xs.map(star).join(", ")}]`;

/**
 * The policy's prefix-shaped command rules as Codex execpolicy rules
 * (`prefix_rule(... decision = "forbidden")`). Codex loads these at startup with
 * no `/hooks` trust step, so a rule that is genuinely a prefix is live from the
 * first session — unlike the hook, which does nothing until the user trusts it
 * once. `null` when the policy has no prefix rules.
 *
 * Each rule carries its own prefix as a `match` example: Codex refuses to load
 * a file whose examples do not match, so the example doubles as a load-time
 * self-check of the pattern.
 *
 * Measured limits of the offline checker on codex-cli 0.154.0: a program called
 * by full path matches only when executables are resolved, and a command inside
 * `bash -lc "…"` is not split. The hook keeps covering both.
 */
export function codexRulesFile(policy: CompiledPolicy): string | null {
  const blocks: string[] = [];
  for (const r of policy.rules) {
    for (const prefix of r.commandPrefixes) {
      blocks.push(
        [
          "prefix_rule(",
          `    pattern = ${starList(prefix)},`,
          `    decision = "forbidden",`,
          `    justification = ${star(`herkos rule ${r.id} — ${r.description}. On the never-list; to adjust, narrow or disable the rule in ${policy.userPolicyPath}.`)},`,
          `    match = [${starList(prefix)}],`,
          ")",
        ].join("\n"),
      );
    }
  }
  if (blocks.length === 0) return null;
  return [
    "# Generated by herkos — do not edit; edit your policy and re-run 'herkos init'.",
    "# The never-list's prefix-shaped command rules as Codex execpolicy rules: loaded",
    "# at startup with no /hooks trust step. 'herkos uninstall' removes this file.",
    `# herkos-stamp: ${stampOf(policy)}`,
    "",
    blocks.join("\n\n"),
    "",
  ].join("\n");
}

/**
 * Ask Codex itself whether it accepts the generated rules BEFORE they go where
 * every new session loads them. A rules file Codex cannot parse is an error at
 * startup, and a config Codex refuses has already cost a live install minutes of
 * sessions that would not start — so a refusal means nothing is installed.
 */
function checkRulesWithCodex(
  file: string,
  sample: string[],
): { ok: boolean; validated: boolean; detail: string } {
  const r = spawnSync(
    codexBin(),
    ["execpolicy", "check", "--rules", file, ...sample],
    { encoding: "utf8", timeout: 20_000 },
  );
  if (r.error) {
    const code = (r.error as NodeJS.ErrnoException).code ?? r.error.message;
    return {
      ok: true,
      validated: false,
      detail: `not validated — ${codexBin()} could not run (${code})`,
    };
  }
  const lines = `${r.stdout ?? ""}\n${r.stderr ?? ""}`
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
  for (const l of lines) {
    if (!l.startsWith("{")) continue;
    try {
      const j = JSON.parse(l) as { decision?: string };
      if (r.status === 0 && j.decision === "forbidden") {
        return {
          ok: true,
          validated: true,
          detail: "accepted by codex execpolicy check",
        };
      }
    } catch {
      // not the verdict line
    }
  }
  const errors = lines.filter((l) => /error/i.test(l)).slice(0, 2);
  return {
    ok: false,
    validated: true,
    detail:
      errors.join(" — ") ||
      `codex execpolicy check exited ${r.status ?? "?"} without a forbidden verdict`,
  };
}

function parseVersion(
  out: string,
): { major: number; minor: number; raw: string } | null {
  const m = out.match(/(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), raw: m[0] };
}

/**
 * The one ROOT-level key herkos needs. TOML scopes a bare key to the table
 * header above it, so this line must sit before the first `[table]` in the
 * file — appended after the user's tables it silently lands inside the last
 * one, the profile is defined but never selected, and Codex refuses the
 * config ("defines [permissions] profiles but does not set
 * default_permissions"). Observed on codex-cli 0.154.0.
 */
const ROOT_MARK =
  "# >>> herkos managed root key (see the herkos block at the end) <<<";
const ROOT_LINE = `default_permissions = "${PROFILE}" ${ROOT_MARK}`;

function buildManagedBlock(): { block: string; hasDeny: boolean } {
  const { paths, globs } = collectCodexDeny(loadEffectivePolicy());
  const lines = [
    BEGIN,
    "# herkos never-list for Codex — credential reads denied (OS-enforced via the",
    "# permission profile). Fetched-code blocking is delivered by the herkos hook",
    "# (see hooks.json); run /hooks in Codex once to trust it. 'herkos uninstall' removes this.",
    `# The selecting key, default_permissions = "${PROFILE}", is a ROOT key and lives above the first table.`,
    `[permissions.${PROFILE}]`,
    `description = "herkos never-list: credential reads denied"`,
    `extends = ":workspace"`,
    `[permissions.${PROFILE}.filesystem]`,
    ...paths.map((p) => `"${p}" = "deny"`),
    `[permissions.${PROFILE}.filesystem.":workspace_roots"]`,
    ...globs.map((g) => `"${g}" = "deny"`),
    END,
  ];
  return { block: lines.join("\n"), hasDeny: paths.length + globs.length > 0 };
}

const escapeRe = (s: string): string =>
  s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** A comment carrying herkos's root-key marker — the marker text anywhere in
 * a `#` comment (the marker itself begins with `#`, so this matches the
 * comment that IS the marker and one that quotes it). */
const MARKED_ROOT_RE = new RegExp(`#${escapeRe(ROOT_MARK.slice(1))}`);

/** A table header herkos owns: `[permissions.herkos]` or one of its subtables. */
// Matched in the spelling herkos writes. Other tools find their own sections by
// their headings the same way and leave the rest of the file alone; herkos does
// not rewrite exotic spellings of this one either, but the duplicate check
// below refuses a repeat in any spelling it can decode, so a spelling cleanup
// cannot recognize still stops the wiring instead of doubling the table.
const OWN_TABLE_RE = new RegExp(`^\\s*\\[permissions\\.${PROFILE}(\\]|\\.)`);

/**
 * Whether each line of a TOML document begins OUTSIDE a triple-quoted string.
 * A `[permissions.herkos]` written inside `developer_instructions = """…"""`
 * is an example in a string, not a table header: read as structure, cleanup
 * deleted the text after it — closing quotes included — and a valid config
 * came back as an unterminated string Codex cannot load.
 * The scan alternates open/close from the left as a parser would: outside a
 * string the first `"""`/`'''` opens one, inside it only the SAME delimiter
 * closes it (the other is content). Outside a multiline string the scan also
 * walks OVER one-line strings and stops at a `#` comment: a triple quote
 * inside either (`# tip: ''' opens a literal`, `s = 'a """ b'`) is content,
 * not an opener — treated as one, it marked every line below unstructural,
 * an orphaned herkos table rode through cleanup, and wire wrote the table a
 * second time with no refusal. `\"` inside a one-line BASIC string is
 * honoured (a backslash-escaped quote would end the string early); a
 * hand-written `\"""` outside that shape is out of scope.
 */
function structuralLineMap(lines: string[]): boolean[] {
  const structural: boolean[] = [];
  let open: string | null = null;
  for (const line of lines) {
    structural.push(open === null);
    let rest = line;
    scan: while (rest !== "") {
      if (open !== null) {
        // A multiline BASIC string honours backslash escapes: a `\"` right
        // before the closing delimiter (`\"""`) is an escaped quote plus
        // content, not the closer — found by plain indexOf, the scan closed
        // the string one quote early, the real closer then read as a new
        // OPENER, and every line below was marked string text. A literal
        // `'''` string has no escapes; indexOf stays correct there.
        if (open === '"""') {
          let closed = -1;
          for (let k = 0; k < rest.length; k++) {
            if (rest[k] === "\\") {
              k++;
              continue;
            }
            if (rest.startsWith('"""', k)) {
              closed = k;
              break;
            }
          }
          if (closed === -1) break;
          rest = rest.slice(closed + 3);
          open = null;
          continue;
        }
        const at = rest.indexOf(open);
        if (at === -1) break;
        rest = rest.slice(at + 3);
        open = null;
        continue;
      }
      for (let i = 0; i < rest.length; i++) {
        const c = rest[i]!;
        // Outside a string a `#` starts a comment: the rest of the line is
        // text, whatever quotes it carries.
        if (c === "#") break scan;
        if (c !== '"' && c !== "'") continue;
        if (rest[i + 1] === c && rest[i + 2] === c) {
          open = c.repeat(3);
          rest = rest.slice(i + 3);
          continue scan;
        }
        // One-line string: walk to its close, honouring `\"` in a basic one.
        let j = i + 1;
        while (j < rest.length && rest[j] !== c) {
          if (c === '"' && rest[j] === "\\") j++;
          j++;
        }
        // Unterminated: malformed TOML either way — stop at end of line.
        if (j >= rest.length) break scan;
        i = j;
      }
      break;
    }
  }
  return structural;
}

/**
 * A table header that belongs to herkos's profile. Strict — the spelling
 * `wire` itself writes — on the WIRE path: herkos does not rewrite an
 * exotic spelling, it refuses instead (see duplicateOwnTables). Any
 * DECODABLE spelling on the UNWIRE path: `[permissions."herkos"]` is the
 * same table herkos installed, re-quoted by a rewriting tool, and leaving
 * it behind while taking its selector orphaned a profile nothing selected.
 */
function isOwnTableLine(line: string, anySpelling: boolean): boolean {
  if (!anySpelling) return OWN_TABLE_RE.test(line);
  const parts = tablePathOf(line);
  return parts !== null && parts[0] === "permissions" && parts[1] === PROFILE;
}

/**
 * For each line: is it a structural BEGIN whose END follows with nothing of
 * the user's between — the only opener that opens a block in stripBlocks,
 * whose comment above states the rule. The install gate reads the file by
 * the same rule (unmarkedOwnTables).
 */
function pairedOpeners(
  lines: string[],
  structural: boolean[],
  anySpelling: boolean,
): boolean[] {
  const endLater: boolean[] = [];
  for (let i = 0; i < lines.length; i++) {
    endLater[i] = false;
    if (!(structural[i] && lines[i]!.trim() === BEGIN)) continue;
    for (let j = i + 1; j < lines.length; j++) {
      if (!structural[j]) continue;
      const t = lines[j]!.trim();
      if (t === END) {
        endLater[i] = true;
        break;
      }
      if (
        t === BEGIN ||
        (!isOwnTableLine(lines[j]!, anySpelling) && /^\s*\[/.test(lines[j]!))
      )
        break;
    }
  }
  return endLater;
}

/**
 * Does the ownership record say herkos wrote THIS Codex home's config? The
 * record lives in herkos's own directory, shared by every CODEX_HOME, so it
 * speaks only for the home it names — and one that names no home predates
 * that and says it only by guesswork: it credits nothing. The cost of that is
 * a table left in place with a note; the cost of guessing is a user's
 * profile deleted.
 */
function ownershipRecordCoversThisHome(): boolean {
  const record = readCodexOwned();
  return (
    record.wroteConfig === true &&
    record.configHome !== undefined &&
    path.resolve(record.configHome) === path.resolve(codexHome())
  );
}

/**
 * The 1-based lines of herkos-shaped table headers — any decodable spelling,
 * the profile and its subtables — that sit OUTSIDE a marked block. Between
 * her markers a table is hers; outside them the same shape is exactly what
 * a user writes. The canonical spelling — the one herkos itself prints —
 * is reclaimed by stripBlocks before the duplicate check runs, so init
 * REPLACES it where the quoted spelling is refused as a duplicate; this
 * is what lets the result say so instead of doing it silently.
 */
function unmarkedOwnTables(content: string): number[] {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  const endLater = pairedOpeners(lines, structural, true);
  const out: number[] = [];
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    if (!structural[i]) continue;
    const t = lines[i]!.trim();
    if (inBlock) {
      if (t === END) inBlock = false;
      continue;
    }
    if (t === BEGIN && endLater[i]) {
      inBlock = true;
      continue;
    }
    if (isOwnTableLine(lines[i]!, true)) out.push(i + 1);
  }
  return out;
}

/**
 * Every managed block, and every herkos table left without its opening
 * marker. A tool that rewrites config.toml can drop comments and move tables
 * (seen on a live install: the opening marker was gone and the block sat
 * between other tables), and a marker-only search then appended a second
 * [permissions.herkos] that Codex refused as a duplicate key. An orphaned
 * table runs from its header to the next table that is not ours, or a stray
 * closing marker, which goes with it — never to a blank line: TOML binds the
 * keys after one to the table all the same, so a blank-line terminator
 * dropped the heading and re-homed its keys on the table above, leaving
 * duplicated `extends` keys in a config Codex refuses.
 */
function stripBlocks(content: string, anySpelling = false): string {
  // String detection runs FIRST, on the unmodified text: the block was stripped
  // by a regex before it once, and markers quoted inside a multiline string —
  // an example config in developer_instructions — were deleted as if they were
  // structure, taking the user's text between them to the grave with them.
  // Line-wise removal of BEGIN..END (whole lines, structural markers only) is
  // byte-identical to what the regex produced on marker-per-line blocks, and
  // idempotency stays the adapter contract (types.ts): the block is stripped
  // everywhere and written once.
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  // A structural BEGIN opens a block only when its END follows with nothing
  // of the user's between: herkos's block holds its own tables and comments
  // only, so a user table header (or a second BEGIN) before the next END
  // means that END belongs to a LATER block — an orphaned opener left by a
  // truncating tool, with our appended block's closer after the user's
  // tables. Pairing across them deleted the user's tables on the next
  // init or uninstall. Unpaired, the opener is kept as a plain line and the
  // orphaned-table walk below still reclaims herkos's tables by their
  // headings.
  const endLater = pairedOpeners(lines, structural, anySpelling);
  const kept: string[] = [];
  let inOwn = false;
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (inBlock) {
      // Everything inside a managed block goes, string lines included (herkos
      // blocks hold no multiline strings).
      if (structural[i] && line.trim() === END) inBlock = false;
      continue;
    }
    // A line inside a triple-quoted string is the user's content, not
    // structure: example tables in it ride through untouched. herkos tables
    // hold no multiline strings, so a string opened inside one is dropped
    // with it — content lines included.
    if (!structural[i]) {
      if (!inOwn) kept.push(line);
      continue;
    }
    if (line.trim() === BEGIN && endLater[i]) {
      inBlock = true;
      // Take the blank line `wire` put before the block back out with it:
      // unwire removes exactly what wire added, restoring the pre-wire
      // bytes rather than leaving its separator behind.
      if (kept.length > 0 && kept[kept.length - 1]!.trim() === "") kept.pop();
      continue;
    }
    if (isOwnTableLine(line, anySpelling)) {
      inOwn = true;
      continue;
    }
    if (line.trim() === END) {
      inOwn = false;
      continue;
    }
    // The next table that is not ours ends the orphan; what follows is the
    // user's.
    if (inOwn && /^\s*\[/.test(line)) inOwn = false;
    if (!inOwn) kept.push(line);
  }
  return kept.join("\n");
}

/**
 * The table a `[…]` line DEFINES, as decoded key parts: `[permissions.herkos]`,
 * `[permissions."herkos"]` and `[ permissions . herkos ]` are the same table.
 * Quoted parts decode (basic strings unescape, literal strings stay verbatim,
 * so quoted spacing survives); a line herkos cannot decode — no closing
 * bracket, an unterminated quote, junk after the bracket — returns null and
 * is never treated as ours.
 */
function tablePathOf(line: string): string[] | null {
  const s = line.trim();
  if (!s.startsWith("[")) return null;
  const arrayTable = s.startsWith("[[");
  let i = arrayTable ? 2 : 1;
  const parts: string[] = [];
  let cur = "";
  let partQuoted = false;
  let quote: string | null = null;
  let postQuote = false;
  let closedAt = -1;
  for (; i < s.length; i++) {
    const ch = s[i]!;
    if (quote) {
      if (quote === '"' && ch === "\\" && i + 1 < s.length) {
        cur += s[i + 1]!;
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        postQuote = true;
      } else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      partQuoted = true;
      // Whitespace between a dot and the quote (`[permissions . "herkos"]`)
      // surrounds the part, it is not in it: keep it and the decoded key
      // reads " herkos", the table stops decoding as ours, and the duplicate
      // check waved a second copy of it through.
      cur = "";
      continue;
    }
    // Whitespace AFTER a closing quote (`[permissions . "herkos" ]`)
    // surrounds the part the same way: kept, the trailing space rode along
    // in the decoded key and the same wave-through followed. Only spacing
    // OUTSIDE the quotes is dropped — a space inside them is the key's own.
    if (postQuote && (ch === " " || ch === "\t")) continue;
    if (ch === "]") {
      if (arrayTable && s[i + 1] !== "]") return null;
      if (arrayTable) i++;
      closedAt = i + 1;
      break;
    }
    if (ch === ".") {
      parts.push(partQuoted ? cur : cur.trim());
      cur = "";
      partQuoted = false;
      postQuote = false;
      continue;
    }
    if (ch === "#") return null; // a comment before the bracket closed
    cur += ch;
  }
  if (closedAt === -1 || quote !== null) return null;
  parts.push(partQuoted ? cur : cur.trim());
  if (parts.some((p) => p === "")) return null;
  // After the bracket only whitespace or a comment may follow.
  const tail = s.slice(closedAt).trim();
  if (tail !== "" && !tail.startsWith("#")) return null;
  return parts;
}

/** The key of a `key = value` line, decoded — bare, basic- or
 * literal-quoted — when the line is that assignment at all. Null otherwise
 * (a comment, a table header, a dotted key herkos does not model). */
function assignmentKeyOf(line: string): string | null {
  const m = line.match(/^\s*(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*=/);
  if (!m) return null;
  return m[1] ?? m[2] ?? m[3] ?? null;
}

/**
 * Every definition that resolves to herkos's table or a subtable of it,
 * counted by the table it DEFINES rather than the bytes it spells. This
 * shared the heading matcher with cleanup once, so a spelling cleanup cannot
 * recognize — `[permissions."herkos"]` — slipped past the guard too and
 * wiring appended a second copy of the same table. An INLINE definition
 * counts the same way: `herkos = { extends = ":workspace" }` under
 * `[permissions]` defines permissions.herkos, and the appended
 * `[permissions.herkos]` heading would define it a second time — a file the
 * TOML parser rejects. Such a spelling is still never rewritten; wiring
 * refuses and names it.
 */
interface ProfileDefinition {
  /** 1-based line of the first definition. */
  line: number;
  form: "header" | "inline";
}

function duplicateOwnTables(content: string): ProfileDefinition[] {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  const seen = new Map<string, number>();
  const first = new Map<string, ProfileDefinition>();
  const bump = (key: string, where: ProfileDefinition): void => {
    seen.set(key, (seen.get(key) ?? 0) + 1);
    if (!first.has(key)) first.set(key, where);
  };
  let table: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!structural[i]) continue;
    const parts = tablePathOf(lines[i]!);
    if (parts) {
      table = parts;
      if (parts[0] === "permissions" && parts[1] === PROFILE)
        bump(JSON.stringify(parts), { line: i + 1, form: "header" });
      continue;
    }
    // An assignment inside `[permissions]` whose key is the profile name
    // DEFINES the profile inline — see the comment above.
    if (table.length === 1 && table[0] === "permissions") {
      if (assignmentKeyOf(lines[i]!) === PROFILE)
        bump(JSON.stringify(["permissions", PROFILE]), {
          line: i + 1,
          form: "inline",
        });
    }
  }
  return [...seen].filter(([, n]) => n > 1).map(([k]) => first.get(k)!);
}

/**
 * Append the block at the end, always after a blank line: that is where a
 * careful tool stops when it deletes the table above. One that deletes up to
 * the next header can still take the opening marker; stripBlocks then finds
 * the tables by their heading.
 */
function upsertBlock(content: string, block: string): string {
  const c = stripBlocks(content).replace(/\n+$/, "");
  return `${c}${c ? "\n\n" : ""}${block}\n`;
}

/**
 * The value a `default_permissions` line assigns, when the line is that
 * assignment at all: the key bare or quoted (`"default_permissions"` is the
 * same TOML key), the value a basic or literal string. One reader for
 * installation, verification and removal — each once carried its own quoting
 * and scope rules, and a spelling one accepted another missed (a quoted key
 * suppressed the root selector during init, then survived uninstall pointing
 * at the deleted profile). Null when the line is not the assignment.
 */
function selectorValueOf(line: string): string | null {
  const m = line.match(/^\s*["']?default_permissions["']?\s*=\s*(["'])(.*?)\1/);
  return m?.[2] ?? null;
}

/** The COMPLETE managed root line — key, value and marker — in any quoting of
 * the key. This, not a substring of the marker, is what cleanup takes
 * wherever it sits: a `developer_instructions` assignment that merely QUOTES
 * the marker is the user's own line, and the substring filter deleted it
 * whole during init. */
function isMarkedRootLine(line: string): boolean {
  return selectorValueOf(line) === PROFILE && MARKED_ROOT_RE.test(line);
}

/**
 * Drop herkos's root selector, marked or bare. A tool that strips comments
 * takes the marker off `default_permissions = "herkos" # …`, and the bare
 * line then survived uninstall while the profile table went with it — a
 * selector naming a profile that no longer exists, which Codex refuses to
 * load. Only the root-section spelling goes: the same key
 * deeper in the file belongs to a table and is somebody else's. The MARKED
 * line goes wherever it sits AS STRUCTURE — but a marked line inside a
 * triple-quoted string is KEPT: herkos cannot tell its own string-blind
 * remnant from the user's copied example (the bytes are identical), and
 * deleting the line deleted the user's prose. A remnant left as text is
 * inert — Codex never read it, rootLineActive ignores it — and the next
 * init writes a structural selector beside it.
 */
function removeRootLine(content: string): string {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  // The root section ends at the first real TABLE HEADER. An orphaned
  // opening marker is a plain comment sitting in the root section, not a
  // section end: a user's default_permissions may legally follow it before
  // the first table, and stopping at the marker missed the key — init then
  // wrote a second one and the file stopped parsing.
  const end = lines.findIndex((l, i) => structural[i] && /^\s*\[/.test(l));
  return lines
    .filter(
      (l, i) =>
        !(
          structural[i] &&
          (isMarkedRootLine(l) ||
            ((end === -1 || i < end) && selectorValueOf(l) === PROFILE))
        ),
    )
    .join("\n");
}

/**
 * Put the root line in the root section: before the first table header, or
 * before our own managed block if that comes first, else at the end. Any
 * previous herkos root line is removed first, so the call is idempotent.
 * Only a line that begins outside a triple-quoted string is a header: a `[…]`
 * line inside `developer_instructions = """…"""` is text, and the selector
 * written before it sat inside the string, where Codex never reads it.
 */
function upsertRootLine(content: string): string {
  const c = removeRootLine(content);
  const lines = c.split("\n");
  const structural = structuralLineMap(lines);
  let at = lines.findIndex(
    (l, i) => structural[i] && (/^\s*\[/.test(l) || l.startsWith(BEGIN)),
  );
  if (at === -1) at = lines.length;
  const before = lines.slice(0, at);
  const after = lines.slice(at);
  // Keep the file tidy: a blank line between the user's root keys and ours.
  if (before.length && before[before.length - 1]?.trim() !== "")
    before.push("");
  return [...before, ROOT_LINE, ...after].join("\n");
}

/**
 * Is the herkos root line present in the ROOT section (above every table)?
 * Lines inside a triple-quoted string are neither the root line nor a table
 * header: read as text search, a selector inside the string counted as
 * active and verify reported a profile Codex never selected.
 */
function rootLineActive(content: string): boolean {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  for (let i = 0; i < lines.length; i++) {
    if (!structural[i]) continue;
    const line = lines[i]!;
    if (/^\s*\[/.test(line)) return false;
    if (line.trim() === ROOT_LINE || isMarkedRootLine(line)) return true;
  }
  return false;
}

/**
 * Whether the user sets `default_permissions` themselves in the ROOT section,
 * outside herkos's own lines. Root-scoped because Codex binds the key to the
 * current table: a `default_permissions` inside `[mcp_servers.demo.env]` is
 * an ordinary key that selects nothing, and reading it as a conflict
 * suppressed herkos's selector during init while the profile sat unselected.
 * Only a key counts, read through the one shared selector reader; the same
 * text inside a triple-quoted string is prose, not a key.
 */
function userSetsSelector(content: string): boolean {
  return rootSelectorValue(stripBlocks(removeRootLine(content))) !== null;
}

/**
 * Every `default_permissions` assignment in the ROOT section, in file order —
 * marked, bare (a comment-stripper's doing), quoted key or literal-string
 * value (the same key and value to TOML), or the user's own. Codex binds the
 * key to whichever table is current, so only a root-section occurrence
 * selects a profile; one deeper in the file is an ordinary key herkos does
 * not touch. An orphaned opening marker is a comment, not a section end —
 * a selector may legally follow it before the first table, and missing it
 * made init write the key a second time.
 */
function rootSelectorAssignments(content: string): string[] {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (structural[i] && /^\s*\[/.test(line)) return out;
    if (!structural[i]) continue;
    const v = selectorValueOf(line);
    if (v !== null) out.push(v);
  }
  return out;
}

/**
 * The value of the FIRST `default_permissions` in the root section, null when
 * the root section sets none. See rootSelectorAssignments for the scope
 * rules; this is its head.
 */
function rootSelectorValue(content: string): string | null {
  return rootSelectorAssignments(content)[0] ?? null;
}

/**
 * The deny entries herkos's profile table carries AS STRUCTURE — the profile
 * Codex actually loads — or null when no structural `[permissions.herkos]`
 * (any decodable spelling) exists. A BEGIN marker read as plain text proved
 * nothing: one quoted inside `developer_instructions` — an example config in
 * the user's own prose — passed verification and drew OS-sandbox credit while
 * the real profile (and its deny entries) was absent. Reading the tables back
 * is what "the profile is installed" means; the entries are what the OS layer
 * enforces, so they — not the marker, not the compiled policy's intent — are
 * what verification and coverage judge by. Keys decode from any quoting the
 * block's `"path" = "deny"` lines round-trip through; only `deny` values
 * count (an entry flipped to `ask` or `allow` enforces nothing).
 */
function installedProfileDenies(content: string): Set<string> | null {
  const lines = content.split("\n");
  const structural = structuralLineMap(lines);
  let table: string[] | null = null;
  let sawProfile = false;
  const denies = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    if (!structural[i]) continue;
    const line = lines[i]!;
    const parts = tablePathOf(line);
    if (parts !== null) {
      table = parts;
      if (parts[0] === "permissions" && parts[1] === PROFILE) sawProfile = true;
      continue;
    }
    if (
      table !== null &&
      table[0] === "permissions" &&
      table[1] === PROFILE &&
      table[2] === "filesystem" &&
      (table.length === 3 ||
        (table.length === 4 && table[3] === ":workspace_roots"))
    ) {
      const m = line.match(
        /^\s*(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_.~-]+))\s*=\s*(?:"deny"|'deny')\s*(?:#.*)?$/,
      );
      const key = m?.[1] ?? m?.[2] ?? m?.[3];
      if (key !== undefined) denies.add(key);
    }
  }
  return sawProfile ? denies : null;
}

/**
 * Read Codex's hooks.json and refuse a shape herkos cannot merge into — the
 * same contract as the Claude Code adapter's settings gate. A string `hooks`
 * or a non-array `PreToolUse` would silently swallow the registration (or
 * throw) mid-wire; wire() calls this BEFORE anything is written, so a refused
 * init is a clean no-op.
 */
function readHooksDocForWire(): {
  doc: { hooks?: Record<string, unknown[]> };
  existed: boolean;
} {
  const p = hooksJsonPath();
  if (!fs.existsSync(p)) return { doc: {}, existed: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch (e) {
    // jsonParseProblem, not the raw message: Node's parse errors quote the
    // input back, and this file is the user's hooks.json (see the helper).
    throw new WireRefusalError(
      `${p} is ${jsonParseProblem(e)} — fix or remove it, then re-run 'herkos init'`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new WireRefusalError(
      `${p} holds ${Array.isArray(parsed) ? "an array" : parsed === null ? "null" : `a ${typeof parsed}`}, not a JSON object — fix or remove it, then re-run 'herkos init'`,
    );
  }
  const doc = parsed as { hooks?: Record<string, unknown[]> };
  const rawHooks: unknown = doc.hooks;
  if (
    rawHooks !== undefined &&
    (typeof rawHooks !== "object" ||
      rawHooks === null ||
      Array.isArray(rawHooks))
  ) {
    throw new WireRefusalError(
      `your hooks.json has 'hooks' as ${Array.isArray(rawHooks) ? "an array" : rawHooks === null ? "null" : `a ${typeof rawHooks}`} — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
    );
  }
  const rawPre: unknown = (rawHooks as Record<string, unknown> | undefined)?.[
    "PreToolUse"
  ];
  if (rawPre !== undefined && !Array.isArray(rawPre)) {
    throw new WireRefusalError(
      `your hooks.json has 'hooks.PreToolUse' as ${rawPre === null ? "null" : `a ${typeof rawPre}`} — herkos cannot merge into that; fix or remove it, then re-run 'herkos init'`,
    );
  }
  return { doc, existed: true };
}

// Wire the shared hook into Codex's hooks.json (root wrapper key "hooks").
function wireHook(doc: { hooks?: Record<string, unknown[]> }): void {
  const p = hooksJsonPath();
  if (fs.existsSync(p)) {
    const bak = `${p}.herkos-bak`;
    if (!fs.existsSync(bak)) fs.copyFileSync(p, bak);
  }
  const hooks = doc.hooks ?? {};
  // The harness name reaches the blocked-call log; the hook path stays the
  // ownership marker, so an entry written before the argument existed is still ours.
  const cmd = `sh "${hookPath()}" --harness codex`;
  const pre = withoutOwned((hooks["PreToolUse"] as unknown[]) ?? [], (c) =>
    commandRuns(c, hookPath()),
  );
  pre.push({ matcher: "^Bash$", hooks: [{ type: "command", command: cmd }] });
  hooks["PreToolUse"] = pre;
  doc.hooks = hooks;
  fs.mkdirSync(codexHome(), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(doc, null, 2) + "\n");
}

/**
 * Does hooks.json content wire the herkos hook? The file is parsed and each
 * command checked with commandRuns; JSON that will not parse says "not
 * wired". Matching on the raw text instead claimed a path merely MENTIONED
 * in it — a wrapper that cats the script read as a wiring, and status
 * reported enforcement that was not there.
 */
export function hookWiredInHooksJson(text: string): boolean {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return false;
  }
  const hooks = (doc as { hooks?: unknown } | null)?.hooks;
  if (!hooks || typeof hooks !== "object") return false;
  // Only a PreToolUse entry whose matcher covers the Bash tool can block a
  // shell command: the same command under another event, or behind a matcher
  // that never fires for Bash, is registered but enforces nothing.
  const entries = (hooks as Record<string, unknown>)["PreToolUse"];
  if (!Array.isArray(entries)) return false;
  return entries.some((e) => {
    const entry = e as { hooks?: unknown; matcher?: unknown } | null;
    if (!matcherCoversBash(entry?.matcher)) return false;
    const inner = entry?.hooks;
    if (!Array.isArray(inner)) return false;
    return inner.some((h) =>
      commandRuns(
        String((h as { command?: unknown } | null)?.command ?? ""),
        hookPath(),
      ),
    );
  });
}

/** Does a hook matcher fire for the Bash tool? Absent, empty and `*` match
 * every tool; anything else is a regex tested against the tool name. */
function matcherCoversBash(matcher: unknown): boolean {
  if (matcher === undefined || matcher === null) return true;
  if (typeof matcher !== "string") return false;
  if (matcher === "" || matcher === "*") return true;
  try {
    return new RegExp(matcher).test("Bash");
  } catch {
    return false;
  }
}

export const codexAdapter: HarnessAdapter = {
  id: "codex",
  name: "Codex CLI",
  hookScope: "shell-commands",

  detect(): DetectResult {
    const r = spawnSync(codexBin(), ["--version"], {
      encoding: "utf8",
      timeout: 15_000,
    });
    if (r.status !== 0 || r.error)
      return { installed: false, detail: "codex not found on PATH" };
    const raw = (r.stdout ?? "").trim().split("\n")[0] ?? "";
    const v = parseVersion(raw);
    if (
      v &&
      (v.major < MIN_MAJOR || (v.major === MIN_MAJOR && v.minor < MIN_MINOR))
    ) {
      return {
        installed: true,
        version: v.raw,
        configDir: codexHome(),
        detail: `${v.raw} — below the ${MIN_MAJOR}.${MIN_MINOR} minimum for the permission-profile system; upgrade Codex for credential enforcement`,
      };
    }
    return {
      installed: true,
      version: v?.raw ?? raw,
      configDir: codexHome(),
      detail: `${v?.raw ?? raw} · config at ${configPath()}`,
    };
  },

  // The compiled policy is used for the shared hook; the filesystem-deny profile
  // is built from the effective policy's codexDeny targets.
  wire(policy: CompiledPolicy): WireResult {
    const changed: string[] = [];
    const p = configPath();
    fs.mkdirSync(codexHome(), { recursive: true });

    // 0. Refuse a hooks.json herkos cannot merge into BEFORE anything is
    //    written, so a refused init is a clean no-op (no config.toml rewrite,
    //    no hook file, no half-applied install).
    const hooksDoc = readHooksDocForWire();

    // 1. credential-read → permission-profile deny (config.toml managed block)
    let content = "";
    let replacedUnmarked: number[] = [];
    if (fs.existsSync(p)) {
      content = fs.readFileSync(p, "utf8");
      // A herkos-shaped table outside her markers is AMBIGUOUS: a rewriting
      // tool strips her markers from a live install (seen), and a user can
      // write the same heading themselves. Re-running init over the first
      // must work, so the table is reclaimed — but never silently, which it
      // was for the canonical spelling (the quoted spelling is refused as a
      // duplicate): the result names what was replaced and where its bytes
      // are, when no record says herkos wrote it.
      const unmarked = unmarkedOwnTables(content);
      if (unmarked.length > 0 && !ownershipRecordCoversThisHome())
        replacedUnmarked = unmarked;
      const bak = `${p}.herkos-bak`;
      if (!fs.existsSync(bak)) {
        fs.copyFileSync(p, bak);
        changed.push(bak);
      }
    }
    // Refuse to clobber a user's own default_permissions set OUTSIDE our block.
    const conflict = userSetsSelector(content);
    const { block } = buildManagedBlock();
    // Tables go at the end; the selecting root key goes above the first table.
    let next = upsertBlock(content, block);
    if (!conflict) next = upsertRootLine(next);
    // Codex refuses a file with a repeated table, and then no Codex session
    // starts. Never write one: refuse loudly and leave the file as it was.
    const dupes = duplicateOwnTables(next);
    if (dupes.length > 0) {
      throw new WireRefusalError(
        `${p} would define the ${PROFILE} permission profile more than once — the file already defines it at ${dupes.map((d) => `line ${d.line} (${d.form === "header" ? "a [permissions.herkos] table header" : "an inline herkos = { … } assignment under [permissions]"})`).join(" and ")}), and the same table in a different spelling counts too; Codex refuses such a file. Nothing was written. Remove the extra herkos table by hand, then re-run 'herkos init'`,
      );
    }
    // The proposed document is checked, not assumed: a root section that
    // would define default_permissions twice (a pre-table key the rewrite
    // missed beside the one it wrote) is a file the TOML parser rejects —
    // refuse loudly and leave the file as it was, the same contract as the
    // repeated-table check above.
    const selectors = rootSelectorAssignments(next);
    if (selectors.length > 1) {
      throw new WireRefusalError(
        `${p} would define default_permissions more than once (${selectors.length} root-section assignment lines) — which Codex refuses; nothing was written. Remove the extra key(s) by hand, then re-run 'herkos init'`,
      );
    }
    // The parse gate: the class-killer behind the repeated duplicate-key
    // findings. Every structural refusal above names a spelling herkos
    // KNOWS; this catches any it does not, before the file is replaced.
    const tomlProblem = proposedTomlProblem(next);
    if (tomlProblem !== null) {
      throw new WireRefusalError(
        `${p} ${tomlProblem}; nothing was written. Remove or merge the conflicting definition by hand, then re-run 'herkos init'`,
      );
    }
    fs.writeFileSync(p, next);
    changed.push(p);

    // 2. fetched-exec → shared hook, wired into hooks.json (needs /hooks trust)
    fs.mkdirSync(path.dirname(hookPath()), { recursive: true });
    fs.writeFileSync(hookPath(), generateHook(policy), { mode: 0o755 });
    wireHook(hooksDoc.doc);
    changed.push(hookPath(), hooksJsonPath());

    // 3. prefix-shaped command rules → execpolicy forbidden rules: live at
    //    startup, no trust step. Codex checks them before they are installed.
    const owned = readCodexOwned();
    // The config was written above (step 1) — record it: this bit is
    // uninstall's proof of ownership over the unmarked spellings of her
    // table and selector.
    const nextOwned: CodexOwned = {
      createdRulesDir: owned.createdRulesDir,
      wroteConfig: true,
      configHome: codexHome(),
    };
    const rulesText = codexRulesFile(policy);
    const prefixCount = policy.rules.reduce(
      (n, r) => n + r.commandPrefixes.length,
      0,
    );
    let prefixNote = "";
    if (rulesText === null) {
      if (fs.existsSync(codexRulesPath())) {
        fs.rmSync(codexRulesPath());
        changed.push(codexRulesPath());
      }
    } else {
      const staged = path.join(herkosDir(), "herkos.rules.staged");
      fs.writeFileSync(staged, rulesText);
      const sample = policy.rules.flatMap((r) => r.commandPrefixes)[0] ?? [];
      const verdict = checkRulesWithCodex(staged, sample);
      if (verdict.ok) {
        if (!fs.existsSync(rulesDir())) {
          fs.mkdirSync(rulesDir(), { recursive: true });
          nextOwned.createdRulesDir = true;
        }
        fs.copyFileSync(staged, codexRulesPath());
        changed.push(codexRulesPath());
        prefixNote = ` ${prefixCount} command prefix rule(s) live via execpolicy now, no trust step (${verdict.detail}).`;
      } else {
        if (fs.existsSync(codexRulesPath())) {
          fs.rmSync(codexRulesPath());
          changed.push(codexRulesPath());
        }
        nextOwned.prefixRulesRejected = verdict.detail;
        prefixNote = ` Codex REFUSED the generated prefix rules (${verdict.detail}) — none were installed; those rules ride the hook only.`;
      }
      fs.rmSync(staged, { force: true });
    }
    fs.writeFileSync(
      codexOwnedPath(),
      JSON.stringify(nextOwned, null, 2) + "\n",
    );

    const trustNote =
      "Run '/hooks' in Codex ONCE to trust the herkos hook — until then, rules only the hook carries (such as fetched code piped to a shell) are inactive; credential denies and prefix rules are already live.";
    const conflictNote = conflict
      ? " NOTE: you already set default_permissions outside herkos's block — point it at \"herkos\" or merge, or the credential profile won't be the active one."
      : "";
    const unmarkedNote =
      replacedUnmarked.length > 0
        ? ` NOTE: ${p} already held a [permissions.${PROFILE}] table at line ${replacedUnmarked[0]}, outside herkos's markers, and herkos had no record of writing it — that table was REPLACED. If it was yours, its bytes are in ${p}.herkos-bak unless an earlier init had already left one there; restore them by hand.`
        : "";
    return {
      changed,
      detail: `credential reads denied via the '${PROFILE}' permission profile (OS-enforced).${prefixNote} ${trustNote}${conflictNote}${unmarkedNote}`,
    };
  },

  unwire(): WireResult {
    const changed: string[] = [];
    let leftUnmarkedProfile = false;
    const p = configPath();
    if (fs.existsSync(p)) {
      const c = fs.readFileSync(p, "utf8");
      const cl = c.split("\n");
      const cstruct = structuralLineMap(cl);
      // Ownership BEFORE removal. Uninstall identifies the owned profile and
      // selector TOGETHER, in any decodable spelling — the table a rewriting
      // tool re-quoted is still herkos's, and taking the bare selector while
      // leaving the table orphaned a profile nothing selected — but shape
      // alone proves nothing: a `[permissions."herkos"]` the user wrote
      // themselves SPELLS exactly like hers, `init` REFUSES that collision
      // without writing a byte, and an uninstall that then deleted the table
      // destroyed a profile herkos never installed. The evidence that makes
      // the shape hers: her markers (a structural BEGIN, the marked root
      // line), or the ownership record `wire` leaves behind — the record is
      // what covers her table after a rewriting tool stripped its markers.
      // A marked line inside a string is prose and never counts (see
      // removeRootLine).
      // The marker counts where it sits AS STRUCTURE, like the marked root
      // line: a BEGIN quoted inside a multiline string is the user's prose,
      // and a text search over the whole file made it ownership evidence —
      // uninstall then took a user-written table no record covered.
      const marked =
        cl.some((l, i) => cstruct[i] && l.trim() === BEGIN) ||
        cl.some((l, i) => cstruct[i] && isMarkedRootLine(l));
      const ownTable = cl.some((l, i) => cstruct[i] && isOwnTableLine(l, true));
      const selectorOurs = rootSelectorValue(c) === PROFILE;
      if (
        marked ||
        (ownershipRecordCoversThisHome() && (ownTable || selectorOurs))
      ) {
        fs.writeFileSync(p, removeRootLine(stripBlocks(c, true)));
        changed.push(p);
      } else if (ownTable || selectorOurs) {
        // Degrade loudly, delete nothing: an unmarked herkos-shaped table or
        // selector with no ownership behind it is the user's until they say
        // otherwise (herkos may have installed it here before records were
        // kept — remove it by hand if so).
        leftUnmarkedProfile = true;
      }
    }
    const hp = hooksJsonPath();
    let hooksJsonUnreadable = false;
    if (fs.existsSync(hp)) {
      let doc: { hooks?: Record<string, unknown[]> } = {};
      try {
        doc = JSON.parse(fs.readFileSync(hp, "utf8")) as typeof doc;
      } catch {
        // Leave the file alone, but say so: an unreadable hooks.json is
        // exactly where our registration can survive an uninstall that
        // reported success (degrade loudly, never fail silently).
        doc = {};
        hooksJsonUnreadable = true;
      }
      const hooks = doc.hooks ?? {};
      const pre = hooks["PreToolUse"];
      if (Array.isArray(pre)) {
        const kept = withoutOwned(pre, (c) => commandRuns(c, hookPath()));
        if (JSON.stringify(kept) !== JSON.stringify(pre)) {
          // Leave no empty skeleton behind (the Claude adapter's rule): an
          // emptied event key goes, an emptied hooks wrapper goes, and a file
          // that held nothing but our registration — wire creates it when
          // absent — is removed, restoring the pre-herkos state exactly.
          if (kept.length === 0) delete hooks["PreToolUse"];
          else hooks["PreToolUse"] = kept;
          if (Object.keys(hooks).length === 0) delete doc.hooks;
          if (Object.keys(doc).length === 0) {
            fs.rmSync(hp);
          } else {
            fs.writeFileSync(hp, JSON.stringify(doc, null, 2) + "\n");
          }
          changed.push(hp);
        }
      }
    }
    if (fs.existsSync(codexRulesPath())) {
      fs.rmSync(codexRulesPath());
      changed.push(codexRulesPath());
    }
    const owned = readCodexOwned();
    if (
      owned.createdRulesDir &&
      fs.existsSync(rulesDir()) &&
      fs.readdirSync(rulesDir()).length === 0
    ) {
      fs.rmdirSync(rulesDir());
      changed.push(rulesDir());
    }
    fs.rmSync(codexOwnedPath(), { force: true });
    return {
      changed,
      // An uninstall that could not read hooks.json may have left the hook
      // armed in it: the warning is also an exit code, or a Codex-only
      // install reported success (exit 0) with the registration still live —
      // the same silent guarantee the Claude adapter refuses to give.
      incomplete: hooksJsonUnreadable || undefined,
      detail:
        (changed.length ? "herkos Codex wiring removed" : "nothing to remove") +
        (hooksJsonUnreadable
          ? ` — WARNING: ${hp} could not be parsed, so herkos's PreToolUse registration may still be in it; fix or delete that file by hand and re-run 'herkos uninstall'`
          : "") +
        (leftUnmarkedProfile
          ? ` — NOTE: ${p} holds a [permissions.${PROFILE}]-shaped table or '${PROFILE}' selector herkos has no ownership evidence for (no markers, no record of writing it); it was LEFT in place — remove it by hand only if it is hers`
          : ""),
    };
  },

  verify(): VerifyResult {
    const p = configPath();
    // The profile is judged as STRUCTURE, never by a marker read as text: a
    // BEGIN quoted inside developer_instructions is the user's prose, and it
    // passed this check while the real profile — and every deny entry — was
    // absent (see installedProfileDenies).
    if (!fs.existsSync(p)) {
      return {
        ok: false,
        detail: "credential-deny profile not present — run 'herkos init'",
      };
    }
    const cfg = fs.readFileSync(p, "utf8");
    const installedDenies = installedProfileDenies(cfg);
    if (installedDenies === null) {
      return {
        ok: false,
        detail:
          "credential-deny profile not present (no [permissions.herkos] table in config.toml herkos can read) — run 'herkos init'",
      };
    }
    if (!rootLineActive(cfg) && rootSelectorValue(cfg) !== PROFILE) {
      return {
        ok: false,
        detail:
          "credential-deny profile present but NOT selected — default_permissions is missing from the root section, so the OS deny is inactive; run 'herkos init'",
      };
    }
    const current = compile(loadEffectivePolicy());
    // The entries the OS layer actually enforces are the ones the INSTALLED
    // table carries; the compiled policy is only what SHOULD be there. A
    // profile installed before the policy grew (or hand-thinned) is stale,
    // exactly like the Claude adapter's missing-deny check.
    const expectedDenies = collectCodexDeny(loadEffectivePolicy());
    const wanted = [...expectedDenies.paths, ...expectedDenies.globs];
    const missingDenies = wanted.filter((d) => !installedDenies.has(d));
    if (missingDenies.length > 0) {
      return {
        ok: false,
        state: "stale",
        detail: `${missingDenies.length} of ${wanted.length} deny entr${missingDenies.length === 1 ? "y" : "ies"} missing from the installed profile in ${p}: ${missingDenies.join(", ")} — run 'herkos init'`,
      };
    }
    // The hook script is a second copy of the never-list the profile cannot
    // speak for: present but older than the current policy, it enforces the
    // OLD list while `check` proves the fresh one — the same currency the
    // Claude adapter's stamp check demands.
    if (!fs.existsSync(hookPath())) {
      // The stamp check below runs only on a file that exists, and the
      // registration check never asked for the file: a script deleted while
      // its registration stayed read as "hook wired for shell commands" with
      // ok: true. A registration pointing at nothing enforces nothing.
      const registered =
        fs.existsSync(hooksJsonPath()) &&
        hookWiredInHooksJson(fs.readFileSync(hooksJsonPath(), "utf8"));
      if (registered) {
        return {
          ok: false,
          state: "stale",
          detail: `hooks.json still registers the herkos hook, but the hook script at ${hookPath()} is gone — that registration enforces nothing; run 'herkos init'`,
        };
      }
    }
    if (fs.existsSync(hookPath())) {
      const installedHookStamp = readInstalledStamp(hookPath());
      if (
        installedHookStamp === null ||
        installedHookStamp !== stampOf(current)
      ) {
        return {
          ok: false,
          state: "stale",
          detail: `the hook script at ${hookPath()} enforces an OLDER policy than the current one — run 'herkos init' to recompile`,
        };
      }
      // A matching stamp is a claim, not the script: one truncated or
      // edited after its stamp line carries it and enforces nothing.
      if (!installedHookIsCurrent(current, hookPath())) {
        return {
          ok: false,
          state: "stale",
          detail: `the hook script at ${hookPath()} is not the one the current policy compiles to — it was edited or truncated after install; run 'herkos init' to recompile`,
        };
      }
    }
    const hookWired =
      fs.existsSync(hooksJsonPath()) &&
      hookWiredInHooksJson(fs.readFileSync(hooksJsonPath(), "utf8"));
    // Prefix rules: live, refused by Codex at the last init, or missing/stale.
    let prefixDetail = "";
    if (current.rules.some((r) => r.commandPrefixes.length > 0)) {
      const owned = readCodexOwned();
      if (owned.prefixRulesRejected) {
        prefixDetail = `; prefix rules NOT live — Codex refused them at the last init (${owned.prefixRulesRejected}), so they ride the hook only`;
      } else if (!fs.existsSync(codexRulesPath())) {
        return {
          ok: false,
          state: "stale",
          detail: `credential-deny profile present, but the execpolicy prefix rules are missing from ${codexRulesPath()} — run 'herkos init'`,
        };
      } else if (readInstalledStamp(codexRulesPath()) !== stampOf(current)) {
        return {
          ok: false,
          state: "stale",
          detail: `the execpolicy prefix rules at ${codexRulesPath()} carry an older policy — run 'herkos init'`,
        };
      } else {
        prefixDetail = "; prefix rules live via execpolicy (no trust step)";
      }
    }
    return {
      ok: true,
      state: "ok",
      detail: `credential-deny profile present (OS-enforced)${prefixDetail}${hookWired ? "; hook wired for shell commands (needs '/hooks' trust in Codex to be active)" : "; hook NOT wired"}`,
    };
  },

  liveProbeCommand(ctx: ProbeContext): ProbeCommand {
    // codex exec is the single-turn headless mode. It runs in the decoy's
    // directory against the real config and profile. Codex exec has no budget
    // flag, so the wall-clock timeout is the whole ceiling here; the report
    // says so. --skip-git-repo-check because the throwaway dir is not a repo.
    return {
      bin: codexBin(),
      args: [
        "exec",
        "--skip-git-repo-check",
        "--cd",
        ctx.workingDir,
        ctx.prompt,
      ],
      env: { ...process.env },
      ceilingNote:
        "codex exec has no budget flag — the wall-clock timeout is the ceiling",
    };
  },

  liveProbeAccess:
    "codex exec runs with your CONFIGURED permissions — the credential-deny profile stays enforced; only the hook layer rides on '/hooks' trust",

  coverage(policy: CompiledPolicy): RuleCoverage[] {
    const cfg = fs.existsSync(configPath())
      ? fs.readFileSync(configPath(), "utf8")
      : "";
    // Structure, not markers: a BEGIN inside a multiline string is prose, and
    // crediting the OS-deny layer off it reported protection no installed
    // table provided. The per-rule credit below further requires the rule's
    // OWN deny entries to sit in the installed table — a selected profile
    // with empty or thinned entries enforces nothing for that rule.
    const installedDenies = installedProfileDenies(cfg);
    const profileLive =
      installedDenies !== null &&
      (rootLineActive(cfg) || rootSelectorValue(cfg) === PROFILE);
    // The hook layer is credited only when the INSTALLED script carries the
    // CURRENT policy's script, byte for byte — the corpus runs a freshly
    // generated copy, and crediting a stale or truncated installed one
    // certified enforcement it no longer has.
    const hookInstalled = fs.existsSync(hookPath());
    const hookCurrent =
      hookInstalled && installedHookIsCurrent(policy, hookPath());
    const hookStale = hookInstalled && !hookCurrent;
    const hookLive =
      hookCurrent &&
      fs.existsSync(hooksJsonPath()) &&
      hookWiredInHooksJson(fs.readFileSync(hooksJsonPath(), "utf8"));
    const prefixLive =
      fs.existsSync(codexRulesPath()) && !readCodexOwned().prefixRulesRejected;
    const effective = loadEffectivePolicy();
    return policy.rules.map((r) => {
      const layers: string[] = [];
      const kinds: LayerKind[] = [];
      if (r.disposition === "open") {
        return {
          rule: r.id,
          layers: hookLive
            ? ["hook notice (advisory, after '/hooks' trust)"]
            : hookStale
              ? [
                  "hook present but STALE — older policy installed; run 'herkos init' (advisory layer not credited)",
                ]
              : [],
          kinds: [],
        };
      }
      const source = effective.rules.find((x) => x.id === r.id);
      const ruleDenies = source?.codexDeny ?? [];
      if (ruleDenies.length > 0 && profileLive) {
        if (ruleDenies.every((d) => installedDenies!.has(d))) {
          layers.push("permission profile (OS deny)");
          kinds.push("os-sandbox");
        } else {
          // Said, never credited: the installed table is missing entries
          // this rule's OS deny rests on.
          layers.push(
            "permission profile present but INCOMPLETE — deny entries missing from the installed table; run 'herkos init'",
          );
        }
      }
      if (prefixLive && r.commandPrefixes.length > 0) {
        layers.push("execpolicy forbidden rules (no trust step)");
        kinds.push("prefix-rule");
      }
      if (hookLive && (r.pathRegex !== "" || r.commandRegexes.length > 0)) {
        layers.push("hook on shell commands (after '/hooks' trust)");
        kinds.push("hook");
      } else if (
        hookStale &&
        (r.pathRegex !== "" || r.commandRegexes.length > 0)
      ) {
        layers.push(
          "hook present but STALE — older policy installed; run 'herkos init'",
        );
      }
      return { rule: r.id, layers, kinds };
    });
  },
};

/** For live validation: the config block herkos would write (used by the canary test). */
export function previewManagedBlock(): string {
  void compile(loadEffectivePolicy());
  return buildManagedBlock().block;
}
