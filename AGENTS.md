# Required repository workflow

At the start of every task in this repository, read and follow
`.agents/skills/dar-backup-changes/SKILL.md` before making changes.
Do not skip its plan-approval requirements.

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

- No monkeypatching unless necessary to simulate OS errors. Clearly explain when monkeypatcing is used.
- Positive and negative test cases to prove added/modified/deleted functionality.

### Logging

- Use the standard `logging` module — never `print()` for diagnostic output
- Levels: `DEBUG` internals, `INFO` progress, `WARNING` recoverable, `ERROR`/`CRITICAL` failures
- Log messages must include enough context to diagnose without a debugger
- Where appropriate, configure handlers for systemd journal (`journald`) or stderr

## Bash Code Style

- Always include `set -euo pipefail` at the top of standalone executable scripts
- Quote all variables: `"${VAR}"` not `$VAR`
- Check exit codes explicitly for critical commands
- Use functions for reusable logic
- Add comments explaining non-obvious steps
- Validate required arguments and environment variables at the top of the script
- Use `>&2 echo "ERROR: ..."` for error output to stderr
