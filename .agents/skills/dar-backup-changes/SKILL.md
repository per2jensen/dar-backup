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

1. Get a request from the user owning the local repo.
2. Discuss the request to understand it and gather requirements.
3. Propose a plan to implement the request.
4. You MUST get approval to implement before making changes. Non-trivial plans are written to /.agents/plans/YYYY-MM-DD-<plan description, max 20 chars>.md before implementation so they can be picked up later.
5. Every behavioural change must include positive and negative test cases that prove the implemented behaviour.
6. Update the documentation so it is precise and unambiguous.
7. Changelog entries go into `<repo>/v2/Changelog.md`, never into `<repo>/CHANGELOG.md`.

