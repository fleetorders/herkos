---
"herkos": patch
---

Four findings from an independent read of the repo, all in what herkos
believes about a Codex installation.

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
