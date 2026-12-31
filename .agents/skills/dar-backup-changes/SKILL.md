<!--
SPDX-FileCopyrightText: 2025-2026 Per Jensen
SPDX-License-Identifier: GPL-3.0-or-later
 
This file is part of dar-backup-image:
https://github.com/per2jensen/dar-backup
 
License terms and warranty disclaimer:
https://github.com/per2jensen/dar-backup/blob/main/LICENSE
--->

---
name: dar-backup-changes
description: Use for every task in any checkout or worktree of the dar-backup repository, including implementation, tests, documentation, and changelog updates. Skip it for unrelated repositories.
---

## Rules for every task in dar-backup

1. Get a request from the user owning the local repo.
2. Discuss the request to understand it and gather requirements.
3. Propose a plan to implement the request.
4. You MUST get approval to implement before making changes. Non-trivial plans are written to /.agents/plans/YYYY-MM-DD-<plan description, max 20 chars>.md before implementation so they can be picked up later.
5. Every behavioural change must include positive and negative test cases that prove the implemented behaviour.
6. Update the documentation so it is precise and unambiguous.
7. Changelog entries go into `<repo>/v2/Changelog.md`, never into `<repo>/CHANGELOG.md`.
8. Apply the environment-variable CRUD rules below to every task, including
   documentation-only changes that introduce or describe new environment
   variables.

## Environment variables are untrusted input

Every task must handle environment variable CRUD explicitly, even when the
visible change is small. Before implementing, identify every environment
variable the changed code, scripts, tests, documentation, config templates, or
systemd units will read, create, update, or delete.

- Read production environment variables through `dar_backup.environment.AppEnvironment`.
  Do not use `os.environ`, `os.getenv()`, or direct dictionary access in production code.
- Create child process environments with `dar_backup.environment.build_child_environment`.
  Do not pass `os.environ.copy()` or rely on implicit full inheritance.
- Update child environments by modifying the fresh dictionary returned by
  `build_child_environment` for the required variable only, for example
  `LC_ALL=C` in `CommandRunner`.
- Delete or block variables by relying on the strict allowlist. Never mutate
  the shared `os.environ` dictionary in production code.
- Restore any test-only environment mutations and prove both positive and
  negative behaviour for each environment variable CRUD operation.
- Update `v2/doc/environment-and-security.md`, the config reference, and the
  sample and template config files whenever the environment contract changes.
