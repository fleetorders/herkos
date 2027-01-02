---
"herkos": patch
---

Six findings from an independent read of the repo, in what herkos believes
about an installation.

`herkos uninstall` no longer takes a `[permissions."herkos"]` table for its
own because the file quotes a herkos marker inside a multiline string: the
marker counts only where it sits as a real comment line. The record that
lets uninstall reclaim an unmarked table now names the Codex home it was
written for, so a record left by wiring one `CODEX_HOME` says nothing about
a second one — and a record from an earlier version, which names no home,
is not guessed from: such a table is left in place with a note. The refusal
`herkos init` gives for a duplicated profile names the table and its line
number instead of quoting the user's assignment back. And `herkos status`
no longer reports the hook as wired while hooks.json registers a script
that is no longer on disk; it says so and asks for `herkos init`.

An installed hook that was truncated or edited right after its stamp line
kept its stamp, so it enforced nothing and still passed `herkos status` and
`herkos check`: both judged it by that stamp and by a freshly generated
copy of the script. On Claude Code and on Codex alike, the installed file
must now equal the generated script byte for byte; anything else reads as
stale and asks for `herkos init`.

When `herkos init` finds a `[permissions.herkos]` table in Codex's
config.toml outside its markers and has no record of having written it, it
still replaces the table — a rewriting tool strips the markers from a real
install, and running init again over that must work — but no longer
silently: the result names the line that was replaced and says where the
previous bytes are.
