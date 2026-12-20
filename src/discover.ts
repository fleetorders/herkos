/**
 * Install-time discovery: name credential-shaped files that exist on THIS
 * machine and are not yet on the never-list, and offer to add each.
 *
 * This is the one thing herkos does that a harness default cannot: a baseline
 * of generic conventions cannot know that this machine has a `~/.pgpass` or a
 * `~/.config/gh/hosts.yml`. Discovery finds those and proposes a rule for each,
 * one keypress to add.
 *
 * Two hard rules:
 * - PATHS ONLY, NEVER CONTENTS. Discovery checks that a file exists and reports
 *   its path. It never opens a credential file — reading one to decide whether
 *   to protect it would be the exact exposure it exists to prevent.
 * - The catalogue is generic conventions (safe to ship); the RESULT is
 *   machine-specific and goes only into the user's own policy, never the
 *   baseline and never a tracked file.
 */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import pc from "picocolors";
import type { EffectivePolicy, Rule, UserPolicy } from "./policy.js";
import {
  loadEffectivePolicy,
  ruleHoldsPath,
  userPolicyPath,
} from "./policy.js";

/**
 * A credential-shaped location herkos knows by convention. `probe` is the path,
 * relative to home, whose existence makes this candidate real on a machine; the
 * rule it proposes protects it (and its siblings, where a directory holds more
 * than one secret file).
 */
export interface Candidate {
  /** Path under the home directory whose existence triggers the offer. */
  probe: string;
  /** One line naming what the file holds — shown to the user, no contents. */
  what: string;
  /** The rule added to the user policy when the candidate is accepted. */
  rule: Rule;
}

/**
 * The catalogue. Generic, credential-shaped locations that are NOT in the
 * baseline (the baseline already covers SSH keys, cloud credentials, kube
 * config, .env files, .netrc/.npmrc/.pypirc, GnuPG, Docker and the keychain).
 * Two candidates (`gcloud-adc`, `pypirc-home`) name files a baseline rule
 * already covers while it is enabled — they exist for the case where the user
 * disabled that rule, which is a sanctioned, per-id action; they are offered
 * exactly then, and never while the covering rule holds. Grown by convention,
 * never from any real machine's contents.
 */
export const CANDIDATES: Candidate[] = [
  {
    probe: ".git-credentials",
    what: "git stored credentials (HTTPS tokens in plain text)",
    rule: {
      id: "git-credentials",
      class: "credential-read",
      description: "git stored credentials file",
      paths: [".git-credentials"],
      codexDeny: ["~/.git-credentials"],
      denyRead: ["~/.git-credentials"],
    },
  },
  {
    probe: ".config/gh/hosts.yml",
    what: "GitHub CLI OAuth tokens",
    rule: {
      id: "gh-cli-hosts",
      class: "credential-read",
      description: "GitHub CLI host tokens",
      paths: [".config/gh/hosts.yml"],
      codexDeny: ["~/.config/gh/hosts.yml"],
      denyRead: ["~/.config/gh/hosts.yml"],
    },
  },
  {
    probe: ".pgpass",
    what: "PostgreSQL password file",
    rule: {
      id: "pgpass",
      class: "credential-read",
      description: "PostgreSQL password file",
      paths: [".pgpass"],
      codexDeny: ["~/.pgpass"],
      denyRead: ["~/.pgpass"],
    },
  },
  {
    probe: ".my.cnf",
    what: "MySQL client password file",
    rule: {
      id: "mysql-cnf",
      class: "credential-read",
      description: "MySQL client config (may hold a password)",
      paths: [".my.cnf"],
      codexDeny: ["~/.my.cnf"],
      denyRead: ["~/.my.cnf"],
    },
  },
  {
    probe: ".config/gcloud/application_default_credentials.json",
    what: "Google Cloud application-default credentials",
    rule: {
      id: "gcloud-adc",
      class: "credential-read",
      description: "Google Cloud application-default credentials",
      paths: [".config/gcloud/application_default_credentials"],
      codexDeny: ["~/.config/gcloud/application_default_credentials.json"],
      denyRead: ["~/.config/gcloud/application_default_credentials.json"],
    },
  },
  {
    probe: ".terraform.d/credentials.tfrc.json",
    what: "Terraform Cloud API token",
    rule: {
      id: "terraform-credentials",
      class: "credential-read",
      description: "Terraform Cloud credentials",
      paths: [".terraform.d/credentials"],
      codexDeny: ["~/.terraform.d/credentials.tfrc.json"],
      denyRead: ["~/.terraform.d/credentials.tfrc.json"],
    },
  },
  {
    probe: ".cargo/credentials.toml",
    what: "Cargo (crates.io) registry token",
    rule: {
      id: "cargo-credentials",
      class: "credential-read",
      description: "Cargo registry credentials",
      paths: [".cargo/credentials"],
      codexDeny: ["~/.cargo/credentials.toml", "~/.cargo/credentials"],
      denyRead: ["~/.cargo/credentials.toml", "~/.cargo/credentials"],
    },
  },
  {
    probe: ".gem/credentials",
    what: "RubyGems API key",
    rule: {
      id: "rubygems-credentials",
      class: "credential-read",
      description: "RubyGems credentials",
      paths: [".gem/credentials"],
      codexDeny: ["~/.gem/credentials"],
      denyRead: ["~/.gem/credentials"],
    },
  },
  {
    probe: ".pypirc",
    what: "PyPI upload token",
    rule: {
      id: "pypirc-home",
      class: "credential-read",
      description: "PyPI upload credentials",
      paths: [".pypirc"],
      codexDeny: ["~/.pypirc"],
      denyRead: ["~/.pypirc"],
    },
  },
  {
    probe: ".config/rclone/rclone.conf",
    what: "rclone remote tokens",
    rule: {
      id: "rclone-conf",
      class: "credential-read",
      description: "rclone remote credentials",
      paths: [".config/rclone/rclone.conf", ".rclone.conf"],
      codexDeny: ["~/.config/rclone/rclone.conf", "~/.rclone.conf"],
      denyRead: ["~/.config/rclone/rclone.conf", "~/.rclone.conf"],
    },
  },
  {
    probe: ".s3cfg",
    what: "s3cmd access keys",
    rule: {
      id: "s3cfg",
      class: "credential-read",
      description: "s3cmd credentials",
      paths: [".s3cfg"],
      codexDeny: ["~/.s3cfg"],
      denyRead: ["~/.s3cfg"],
    },
  },
  {
    probe: ".oci/config",
    what: "Oracle Cloud API config and key",
    rule: {
      id: "oci-config",
      class: "credential-read",
      description: "Oracle Cloud Infrastructure credentials",
      paths: [".oci/config", ".oci/oci_api_key"],
      codexDeny: ["~/.oci"],
      denyRead: ["~/.oci/config", "~/.oci/*_key.pem", "~/.oci/oci_api_key*"],
    },
  },
  {
    probe: ".databricks/token",
    what: "Databricks personal access token",
    rule: {
      id: "databricks-token",
      class: "credential-read",
      description: "Databricks token",
      paths: [".databrickscfg", ".databricks/token"],
      codexDeny: ["~/.databrickscfg", "~/.databricks/token"],
      denyRead: ["~/.databrickscfg", "~/.databricks/token"],
    },
  },
  {
    probe: ".config/doctl/config.yaml",
    what: "DigitalOcean API token",
    rule: {
      id: "doctl-config",
      class: "credential-read",
      description: "DigitalOcean CLI credentials",
      paths: [".config/doctl/config.yaml"],
      codexDeny: ["~/.config/doctl/config.yaml"],
      denyRead: ["~/.config/doctl/config.yaml"],
    },
  },
];

/**
 * Is a candidate already covered by an effective rule? Asked per rule, per
 * spelling, through the same path+exclusion semantics the hook enforces
 * (ruleHoldsPath): a rule covers a candidate spelling when it actually holds
 * that token — a fragment flattened out of its rule loses the rule's
 * `notPaths`, and an exclusion that carves the candidate's own spelling out
 * left it protected on paper and open in fact. Only a BLOCKING rule covers:
 * an open rule notices and still allows the read, so coverage by one left
 * the candidate unnudged while its file stayed readable. EVERY spelling of
 * the candidate must be covered, and the covering rules may differ: a rule
 * protecting `.databrickscfg` alone left the candidate's
 * `.databricks/token` spelling open, and one covered spelling used to
 * suppress the whole candidate — the file the machine actually had went
 * unnudged. The candidate id already being a rule id also counts (a rule
 * with this id is the user's own take on the candidate).
 */
function isCovered(candidate: Candidate, effective: EffectivePolicy): boolean {
  if (effective.rules.some((r) => r.id === candidate.rule.id)) return true;
  // The spellings that must be held are the rule's own paths PLUS the probed
  // path — the file whose existence made this candidate real. The cargo
  // candidate protects the FRAGMENT `.cargo/credentials` while probing
  // `.cargo/credentials.toml`: a rule holding the fragment but excluding
  // `.toml` files passed the fragment test and suppressed the candidate,
  // while the file on the machine matched the exclusion and sat open.
  // Testing a shortened path certified a file the rule never held.
  const mine = [...(candidate.rule.paths ?? [])];
  if (candidate.probe && !mine.includes(candidate.probe))
    mine.push(candidate.probe);
  return (
    mine.length > 0 &&
    mine.every((m) =>
      effective.rules.some(
        (r) => r.disposition !== "open" && ruleHoldsPath(r, m),
      ),
    )
  );
}

export interface Discovery {
  candidate: Candidate;
  /** The absolute path found (for display only — never read). */
  foundAt: string;
}

/**
 * Candidate credential files that EXIST on this machine and are not yet covered.
 * Existence only: `lstatSync` is the strongest thing touched — no file is ever
 * opened. `home` is injectable for testing; production passes the real home.
 */
export function discoverCandidates(
  effective: EffectivePolicy,
  home: string = os.homedir(),
): Discovery[] {
  const out: Discovery[] = [];
  for (const candidate of CANDIDATES) {
    if (isCovered(candidate, effective)) continue;
    const p = path.join(home, candidate.probe);
    let exists = false;
    try {
      // lstat, not stat: a dangling symlink shaped like a credential file is
      // still worth naming, and we never follow it to its target's contents.
      fs.lstatSync(p);
      exists = true;
    } catch {
      exists = false;
    }
    if (exists) out.push({ candidate, foundAt: p });
  }
  return out;
}

export interface AddResult {
  added: string[];
  /** Ids asked for that were not offered candidates (already covered, or unknown). */
  skipped: string[];
  policyPath: string;
}

/**
 * Add the chosen candidates' rules to the user policy file, preserving whatever
 * is already there. Only rules the machine actually has and that are not yet
 * covered are added; an unknown or already-present id is skipped, not an error.
 * Never writes a rule the user already has.
 */
export function addCandidatesToUserPolicy(
  ids: string[],
  effective: EffectivePolicy,
  home: string = os.homedir(),
): AddResult {
  const available = new Map(
    discoverCandidates(effective, home).map((d) => [d.candidate.rule.id, d]),
  );
  const p = userPolicyPath();
  let policy: UserPolicy = {};
  if (fs.existsSync(p)) {
    policy = JSON.parse(fs.readFileSync(p, "utf8")) as UserPolicy;
  }
  const rules = policy.rules ?? [];
  const added: string[] = [];
  const skipped: string[] = [];
  for (const id of ids) {
    const d = available.get(id);
    if (!d || rules.some((r) => r.id === id)) {
      skipped.push(id);
      continue;
    }
    rules.push(d.candidate.rule);
    added.push(id);
  }
  if (added.length > 0) {
    policy.rules = rules;
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, JSON.stringify(policy, null, 2) + "\n");
  }
  return { added, skipped, policyPath: p };
}

/**
 * The `herkos discover` command body (the options are declared in cli.ts).
 * Lives here, beside the candidates it names, so the flag handling is testable
 * without the CLI's argv: `--add` adds named ids, `--list` names the candidates
 * and stops, a terminal gets the one-keypress prompt, and any other unattended
 * context is handed the exact command that adds them.
 */
export async function discoverCommand(
  opts: {
    add?: string;
    list?: boolean;
  },
  home: string = os.homedir(),
): Promise<void> {
  let effective: EffectivePolicy;
  try {
    effective = loadEffectivePolicy();
  } catch (e) {
    // A corrupt policy file is a typo, not a stack trace.
    process.stderr.write(`herkos: ${(e as Error).message}\n`);
    process.exit(1);
  }
  const found = discoverCandidates(effective, home);

  if (opts.add) {
    const ids = opts.add
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const r = addCandidatesToUserPolicy(ids, effective, home);
    if (r.added.length)
      process.stdout.write(
        pc.green(`added ${r.added.length} rule(s): ${r.added.join(", ")}\n`),
      );
    if (r.skipped.length)
      process.stdout.write(
        pc.yellow(
          `skipped (already present, covered, or not found here): ${r.skipped.join(", ")}\n`,
        ),
      );
    if (r.added.length)
      process.stdout.write(
        `Run ${pc.bold("herkos init")} to compile the new rule(s) into your harnesses.\n`,
      );
    return;
  }

  if (found.length === 0) {
    process.stdout.write(
      "herkos discover — no uncovered credential-shaped files found on this machine.\n",
    );
    return;
  }

  process.stdout.write(
    `herkos discover — ${found.length} credential-shaped file(s) present here and NOT on your never-list.\nPaths only; herkos never reads their contents.\n\n`,
  );
  for (const d of found) {
    process.stdout.write(
      `  ${pc.bold(d.candidate.rule.id)} — ${d.candidate.what}\n    ${pc.dim(d.foundAt)}\n`,
    );
  }
  process.stdout.write("\n");

  // --list names them and stops; so does any context without a terminal (a
  // script, CI, an agent). Neither may block on input — name the one command
  // that adds them instead.
  if (opts.list || !process.stdin.isTTY) {
    const ids = found.map((d) => d.candidate.rule.id).join(",");
    process.stdout.write(
      `${opts.list ? "To add these, run:" : "Not a terminal — to add these, run:"}\n  ${pc.bold(`herkos discover --add ${ids}`)}\nor a comma-separated subset of those ids.\n`,
    );
    return;
  }

  const readline = await import("node:readline/promises");
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  const chosen: string[] = [];
  try {
    for (const d of found) {
      const ans = (
        await rl.question(`Add ${pc.bold(d.candidate.rule.id)}? [y/N/a/q] `)
      )
        .trim()
        .toLowerCase();
      if (ans === "q") break;
      if (ans === "a") {
        chosen.push(...found.map((x) => x.candidate.rule.id));
        break;
      }
      if (ans === "y") chosen.push(d.candidate.rule.id);
    }
  } finally {
    rl.close();
  }
  const unique = [...new Set(chosen)];
  if (unique.length === 0) {
    process.stdout.write("Nothing added.\n");
    return;
  }
  const r = addCandidatesToUserPolicy(unique, effective, home);
  process.stdout.write(
    pc.green(`\nAdded ${r.added.length} rule(s): ${r.added.join(", ")}\n`),
  );
  process.stdout.write(
    `Run ${pc.bold("herkos init")} to compile them into your harnesses.\n`,
  );
}
