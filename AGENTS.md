<!--
SPDX-FileCopyrightText: 2021-2027 Per Jensen
SPDX-License-Identifier: GPL-3.0-or-later
 
This file is part of dar-backup-image:
https://github.com/per2jensen/dar-backup
 
License terms and warranty disclaimer:
https://github.com/per2jensen/dar-backup/blob/main/LICENSE
--->

# Philosophy

- **Defensive coding**: assume inputs are wrong until validated
- **Explicit over clever**: readable and maintainable beats compact and smart
- **Fail fast**: if the program cannot recover from an error, stop immediately with a clear message
- **Modular**: small, focused functions with single responsibilities
- **No over-engineering**: the above still counts, but no over-engineering and more complexity for small gains. Report tradeoffs instead.

# Working Process

- **No coding before a plan is agreed** — think through the problem and agree a plan before writing any code
- The plan can be brief ("fix that test case") or extended architecture discussion — size doesn't matter, only agreement
- If a task arrives without a clear plan, stop and discuss rather than diving into implementation
- write the plan to disk before implementation
- You MUST receive approval to start implementing an agreed upon plan

# License, author, project and LICENSE note

A note containing copyright, author, project link and LICENSE reference must be
present in all scripts, config files and documentation as near the top of file as possible.

The note is placed in a comment block.

## Note contents

```text
SPDX-FileCopyrightText: 2021-2027 Per Jensen

SPDX-License-Identifier: GPL-3.0-or-later

This file is part of dar-backup:

https://github.com/per2jensen/dar-backup

License terms and warranty disclaimer:
https://github.com/per2jensen/dar-backup-image/blob/main/LICENSE

or see the included `LICENSE` file.
```

# Required repository workflow

At the start of every task in this repository, read and follow
`.agents/skills/dar-backup-changes/SKILL.md` before making changes.
Do not skip its plan-approval requirements.

## Git & Version Control
- **Never commit anything to a repository** (`git commit`, `git commit --amend`, etc.) unless the user explicitly asks you to commit in the current turn.
- **Never push, tag, reset, or rewrite history** (`git push`, `git reset --hard`, `git rebase`, `git checkout -- .`) without explicit user instruction.
- Leave all changes in the working tree for the user to review and commit manually; read-only commands (`git status`, `git diff`, `git log`) are allowed.

## Rules for all scripts

### -h and --help must work in the usual terse unix style

Always give a user the option to use -h or --help to learn what a script's purpose is.

## Python Code Style

### Type Hints

- All function signatures must have type hints on parameters and return values
- Use `Optional[X]` (or `X | None` in Python 3.10+) explicitly — never leave nullable types implicit
- Use `list[X]`, `dict[K, V]`, `tuple[X, Y]` — avoid bare `list`, `dict`

### Docstrings

- Every function and class must have a Google-style docstring: one-line summary, Args, Returns, Raises

### Control Flow

- Use early returns and guard clauses to reduce nesting
- Validate inputs at the top of functions before doing any work
- Avoid deeply nested if/else — prefer flat structure

### Exception Handling

- **Never silently swallow exceptions** — every `except` block must log with context and re-raise or recover explicitly
- Catch specific exceptions — avoid bare `except:` or `except Exception:` unless re-raising
- If continued execution is safe, log and recover; otherwise log and raise or exit.

### State Isolation

- **No shared mutable state between calls** — all per-operation data must live in local variables
- Temporary resources must be created fresh on every call — never reused
- Clean up temporary resources unconditionally in a `finally` block
- Use a tempfile API  — never construct temp paths manually
- Prefer returning new objects over mutating shared ones; document ownership if mutation is necessary

### Input Validation

- Validate all inputs against the declared type, nullability, range, and emptiness contract.
- Raise `ValueError` for bad inputs with a descriptive message

### Testing

- No monkeypatching unless necessary to simulate OS errors. Clearly explain when monkeypatching is used.
- Positive and negative test cases to prove added/modified/deleted functionality.
- In each test's doc string, explain in easy to understand prose what the goal of the test is.
>Example:
>|Test name | Description |
>|---|---|
>| test_diff_incr_refuse_incomplete_reference_archive | Provide a FULL or DIFF base with .1.dar present but .2.dar missing or corrupt. DIFF/INCR must >stop before invoking DAR, including when --alternate-reference-archive is used. This prevents creating an archive against an incomplete chain. |
  
### Logging

- Use the standard `logging` module — never `print()` for diagnostic output
- Levels: `DEBUG` internals, `INFO` progress, `WARNING` recoverable, `ERROR`/`CRITICAL` failures
- Log messages must include enough context to diagnose without a debugger
- Where appropriate, configure handlers for systemd journal (`journald`) or stderr

## Bash Code Style

- Always include `set -euo pipefail` at the top of standalone executable scripts
- Check input before use
- Function params mapped to local variables with descriptive names
- Quote all variables: `"${VAR}"` not `$VAR`
- Check exit codes explicitly for critical commands
- Use functions for reusable logic
- Add comments explaining non-obvious steps
- Validate required arguments and environment variables at the top of the script
- Use `trap` for cleanup where it makes sense
- Use `>&2 echo "ERROR: ..."` for error output to stderr
