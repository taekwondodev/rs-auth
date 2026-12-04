# `with_transaction` is by-value: the async-closure HRTB limitation

`rs_repository_utils::BaseRepository::with_transaction` passes the pooled connection to its closure by value; the closure opens and explicitly commits its own `Transaction` (dropping rolls back on error or early return).

## Why `&Transaction` auto-commit was rejected

- **HRTB limitation with capturing async closures**: handing `&'tx Transaction<'_>` to a generic closure requires `for<'tx>` over a returned `Send` future that also captures non-`'static` references from the enclosing repository method (`cred_id`, `passkey`, `codes`, `username`). Current Rust rejects inline capturing async closures against that bound (`E0700` / not general enough), and named `async fn` items cannot capture surrounding state.
- **No `Drop`-based commit/rollback wrapper**: a wrapper that decides commit vs. rollback in `Drop` either silently commits on forgotten rollback or silently rolls back on forgotten commit.
- **Accepted hazard, mechanically checked**: forgetting `tx.commit().await?` would silently roll back while reporting success; `tests/architecture_invariants.rs::postgres_transactions_explicitly_commit` enforces explicit commits at every call site.
