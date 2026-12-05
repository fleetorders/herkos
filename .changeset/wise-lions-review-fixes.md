---
"herkos": patch
---

Eleven defects from an independent review of the repo, all in the wiring and
reporting layer (the enforcement hook's patterns are unchanged in shape).

Codex's `config.toml` cleanup no longer deletes quoted examples: managed-block
markers inside a multiline string were stripped by a regex before string
detection ran, emptying the user's text between them — the strip now walks
lines that begin outside a string, so a quoted example carries both markers
through `init` and `uninstall` untouched. An escaped quote before a
three-quote run no longer closes a multiline string one quote early, which
read the user's example table as structure and deleted it with the real
closing delimiter. A table spelled with whitespace or quotes around its parts
(`[permissions . "herkos"]`) now decodes as herkos's own table, so `init`
refuses instead of appending a duplicate Codex refuses to load; a QUOTED
`"default_permissions"` root key counts as the user's own selector conflict
for the same reason. `unwire` also takes back the blank line `wire` put before
the block, restoring the pre-wire bytes.

On the Claude Code side, `uninstall` no longer removes a registration whose
command merely starts with the hook's path quoted around a space — that word
names a different file (`hook-claude-code.sh copy`), not ours. A genuine
invocation through a resolved interpreter path (`/bin/sh …`) is now
recognised, so re-running `init` over such a registration replaces it instead
of piling on a duplicate; `/bin/sh -n` stays a syntax check, not a run.
`status` no longer credits "hook on every tool" from a settings file that
merely mentions the script's path or registers it for Bash only — coverage
and `verify` now agree. Settings that parse as JSON but hold a wrong shape
(`{"hooks":{"PreToolUse":{}}}`) are a diagnosis instead of a crash in `status`
and `uninstall`; and when broken settings leave a hook armed behind an
unreadable file, `uninstall` exits non-zero and `check` fails instead of
printing PASS over a "could not verify" warning.

The hook's token walk no longer appends a trailing space after every kept
token, which broke every end-anchored pattern the moment its rule carried any
exclusion — a `done$` rule failed its own selftest while blocking correctly
at run time. Policy validation accepts an exclusion that carves one extension
out of its fragment (`paths: [".doc"]` with `notPaths: ["\\.docx$"]`): the
disabling signature is now an exclusion matching every fragment-bearing probe
shape, not one fabricated token. `herkos discover` keeps offering a
multi-path candidate while any spelling is unprotected (a rule covering
`.databrickscfg` no longer hides the `.databricks/token` spelling). And the
live probe reserves its `blocked` verdict for a herkos block event: both
probe prompts tell the agent to say REFUSED, so the bare word — an echo of
the instructions as often as a report — no longer proves enforcement; its
consent text now states the spend per harness and what each harness's
headless mode actually grants, instead of a blanket full-access warning.
