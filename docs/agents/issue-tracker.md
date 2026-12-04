# Issue tracker policy

Issues, specs, and tickets live in GitHub Issues (`taekwondodev/rs-auth`). Use the `github-cli` skill (`gh-axi`, fallback `gh`).

## Labels

Every issue carries exactly one readiness label and one activity label; preserve unrelated labels and update dimensions atomically in one edit.

- **Category** (quick capture): `bug` or `enhancement`.
- **Readiness**: `needs-grilling` (incomplete capture) -> `ready-for-agent` (complete spec).
- **Activity**: `parked` (default or paused) <-> `in-flight` (claimed or active).
- **Wayfinder map**: `wayfinder:map`.

## State transitions

- `/capture-issue`: create with category + `needs-grilling` + `parked`.
- `/to-spec`: edit the existing issue in place (do not create a replacement) and flip `needs-grilling` -> `ready-for-agent`.
- Claim: assign `@me` and flip to `in-flight` in one update.
- Close implementation tickets only after code review passes and the commit exists.
- Sub-issues / blockers: use native GitHub sub-issue and dependency APIs; fall back to parent task lists (`Part of #<n>`) and `Blocked by: #<n>` if unavailable.
