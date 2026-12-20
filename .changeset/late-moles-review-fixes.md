---
"herkos": patch
---

Eleven findings from the 2026-12-19 independent review, all in what herkos
claims about itself. `herkos check` can no longer certify a stale hook: the
hook layer's credit now requires the installed script's stamp to equal the
current policy's, and a "stale" wiring verdict fails the check instead of
warning. Codex's uninstall leaves a `[permissions."herkos"]`-shaped table
alone unless herkos's markers or her ownership record prove it is hers — a
table the user wrote themselves survived init's refusal, then died to
uninstall. The config herkos would write is parsed as TOML before any byte
lands (new dependency: smol-toml), so a dotted-key or inline definition of
the profile that the structural checks miss is refused instead of breaking
every Codex session. Codex verification reads the profile back as structure
— a marker quoted inside developer_instructions prose is not a profile —
and the OS-deny credit requires the rule's deny entries to be in the
installed table. The hook's selftest evaluates each pattern alone, as the
runtime does, so an example only a joined alternation satisfied now fails
the wiring's own proof. JSON parse diagnostics no longer quote the settings
file's contents back into `status` stdout, a malformed `permissions.deny`
is a diagnosis rather than a silently-deleted ownership record, `echo sh -c
<hook>` no longer reads as a registration that runs the hook, and the live
probe's block proof requires the notice's exact line-anchored shape — a
model-authored sentence naming the rule, or a longer rule id sharing the
prefix, no longer counts; the two-argument `judgeRun` convention works
again.
