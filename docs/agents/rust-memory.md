# Rust Strings and Memory Allocation

Allocation and ownership conventions for `rs-server`. Load this file when designing structs, DTOs, parsers, validation, or crypto/hot-path helpers.

## String and collection types

- Default to `String` and `Vec<T>` for owned fields in domain models, commands, DTOs, and startup configs. Avoid blanket `Box<str>` or `Box<[T]>` conversions (`into_boxed_str`, `into_boxed_slice`), because shrinking after serde, env, or Postgres reads triggers extra reallocations and forces cloning back to `String` or `Vec<String>` at `tokio-postgres` and `jsonwebtoken` boundaries.
- Reserve `Box<str>` and `Arc<str>` for long-lived, shared, or high-cardinality in-memory structures where sharing or reduced header size is measured.
- Use `&'static str` whenever every value is a compile-time literal (including fixed wire messages and client-visible `DomainError` variants).
- Use `Cow<'static, str>` only when a type genuinely receives both static literals and runtime-formatted strings (for example `OAuthErrorResponse::error_description` or `scope_binding` returning `"sso"` vs `"client:{id}"`). Accept `impl Into<Cow<'static, str>>` at helper boundaries to keep call sites concise.
- Accept `&str` and `&[T]` on function and port parameters; never take owned `String` unless ownership is transferred into a stored field.

## Hot-path allocation rules

- Prefer fixed-size stack arrays over heap `Vec<u8>` or `String` for bounded crypto digests and base64 verification (for example `Sha256::digest(...).as_slice()` and `URL_SAFE_NO_PAD.decode_slice` / `encode_slice` into stack buffers).
- Use case-insensitive slice comparisons (`eq_ignore_ascii_case`) on borrowed headers and parameters instead of allocating with `to_ascii_lowercase()`.
- Borrow slices directly inside async closures (`execute_with_circuit_breaker`, `with_transaction`) rather than calling `.to_owned()` or `.to_vec()` when the closure is not `'static`.
- Move owned elements out of returned collections (`parts.into_iter()`) instead of indexing and cloning.
- Cache immutable runtime-derived artifacts in `std::sync::LazyLock` (for example `redis::Script` instances) instead of rebuilding them per request.
- Pre-size collections with `with_capacity` when the target length is known.
