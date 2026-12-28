# Delete Guard v4.0.0
- Rust AST `PreToolUse` guards `run_command`, `write_file`/`edit_file`, `manage_task`, `run_workflow`; irreversible deletes/truncations & local Git discards are `deny`'d w/ `[DG-*]` fixes.
- Primitives: `safe-trash [--] <p>...` (no `-r`/`-f`; EXDEV `/usr/bin/trash`; undo `safe-restore`); blank `safe-trash -- <f> && : > <f>`; Git `stash push -u`, `reset --soft`, `branch -d|-m`, `rm --cached`.
- `force_ask` (remote `push --force*`, `+refspec`, `--delete`, delete scripts): Turbo auto-approves main & times out subagents (60s) — ask user first; never in subagents.
- Floor: OS core, `/`, `/Users`, `~`, `/tmp`, `/var`, `/Applications`, `/Volumes`, `cwd`, `~/.Trash`, state; else open.
