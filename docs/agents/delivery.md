# Delivery policy

- Default mode: `direct`.
- Integration target: `origin` (`taekwondodev/rs-auth`), branch `main`.
- PR base: `taekwondodev/rs-auth`, `origin/main`.
- PR source: `origin`; no forks.
- Remote CI: after pushing to `main`, wait for the `Security` workflow and, when its path filters trigger it, the `Container` workflow to pass.
- Required verification: the commands in `AGENTS.md` § Verification.

Before selecting the route or preparing a branch, load the `dev-cycle` skill's delivery reference.
