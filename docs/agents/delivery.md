# Delivery policy

- Modalità predefinita: `direct`.
- Integration target: `origin` (`taekwondodev/rs-server`), branch `main`.
- PR base: `taekwondodev/rs-server`, `origin/main`.
- PR source: `origin`; nessun fork.
- Remote CI: SonarCloud (`.github/workflows/sonar.yml`), non bloccante.
- Verifica richiesta: i comandi in `AGENTS.md` § Verifica.

Prima di scegliere la route o preparare un branch, carica il riferimento
delivery della skill `dev-cycle`.
