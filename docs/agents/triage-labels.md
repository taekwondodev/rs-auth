# Issue labels

Il workflow usa queste categorie e questi stati.

## Category labels

`bug` e `enhancement` sono le categorie fisse per la cattura rapida. Non fanno
parte della mappatura degli stati.

## Issue state labels

| Canonical role | Label in this tracker |
|---|---|
| `needs-grilling` | `needs-grilling` |
| `ready-for-agent` | `ready-for-agent` |

`needs-grilling` indica un issue iniziale ancora incompleto. Viene sostituita da
`ready-for-agent` quando la specifica completa è stata pubblicata.

## Activity labels

- `parked`: default per nuovi issue e ticket, e quando l'utente sospende il
  lavoro.
- `in-flight`: quando l'utente avvia, riprende o seleziona un issue come lavoro
  corrente.

Ogni issue ha esattamente una label di readiness e una di activity. Per
cambiare una dimensione, sostituisci la label in un solo update, preserva
l'altra dimensione e le label non correlate, poi rileggi il risultato.

Quando una skill nomina un ruolo o uno stato, usa la label corrispondente.
Non creare label duplicate per lo stesso significato.
