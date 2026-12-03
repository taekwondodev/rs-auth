# Issue tracker: GitHub

Issue, specifiche e ticket di questo repository vivono in GitHub Issues. Segui
la skill `github-cli`: usa `gh-axi` e ripiega su `gh` se non è disponibile.

## Operazioni base

- Crea: `gh-axi issue create --title "..." --body-file <path> --label ...`
- Leggi: `gh-axi issue view <number> --comments --full`
- Elenca: `gh-axi issue list --state open --limit <n>`, con `--label` se serve.
- Commenta: `gh-axi issue comment <number> --body "..."`
- Modifica o etichetta: `gh-axi issue edit <number> --body-file <path>` /
  `--add-label` / `--remove-label`
- Chiudi: `gh-axi issue close <number> --comment "..."`

Il repository è `taekwondodev/rs-server`; `gh-axi` lo deduce da `git remote -v`.
Usa i fallback nel body descritti sotto quando i comandi nativi per sub-issue o
dipendenze non sono disponibili.

## Quick capture e specifiche

- `/capture-issue` crea un issue con una categoria (`bug` o `enhancement`),
  `needs-grilling` e `parked`, secondo `docs/agents/triage-labels.md`.
- `/to-spec` aggiorna in place l'issue esistente (`issue edit --body-file`) e
  passa da `needs-grilling` a `ready-for-agent` nello stesso update. Non creare
  un issue sostitutivo.

## Wayfinding e tracer-bullet

Usato da `/wayfinder`, `/to-tickets`, `/implement`, `/commit` e `/pr`.

- Map: `issue create --label wayfinder:map` con il body della map.
- Child ticket: collegalo con `gh-axi issue subissue add <map-or-spec> <child>`.
  Fallback: task list nel body del parent e `Part of #<parent>` nel child.
- Blocker: recupera il database ID del blocker con
  `gh-axi api /repos/taekwondodev/rs-server/issues/<n> --jq .id`, poi collega
  `gh-axi api POST /repos/taekwondodev/rs-server/issues/<child>/dependencies/blocked_by --field issue_id=<db-id>`.
  Fallback: `Blocked by: #<n>` in cima al body del child.
- Frontier: elenca i child aperti con `gh-axi issue subissue list <map>` e
  tieni quelli non assegnati con zero blocker aperti
  (`issue_dependencies_summary.blocked_by == 0`).
- Claim: `gh-axi issue edit <n> --add-assignee @me` e passaggio a `in-flight`
  nello stesso update.
- Resolve: commenta con la risposta, chiudi l'issue e aggiungi un link titolato
  alla sezione `Decisions so far` della map.

Ogni ticket descrive gli strati toccati, Handler/Service/Repository, e il
comportamento da costruire. `/implement` può chiuderlo solo dopo code review
superata e commit creato.

## Link di sviluppo nativi (opzionale)

Per collegare branch o verificare gli issue chiusi da una PR via GraphQL
(`gh-axi api POST /graphql`), interroga `Issue.linkedBranches`, crea i branch
collegati con `createLinkedBranch` prima del primo push quando serve e verifica
`PullRequest.closingIssuesReferences` dove richiesto.
