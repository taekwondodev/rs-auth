//! Workspace architecture, convention, security, and documentation invariants.
//!
//! Enforces structural rules mechanically so they do not depend on prose:
//! - Hexagonal crate dependency direction and minimal `resilience` features
//! - Static dispatch on ports (only `HealthIndicator`, `RepositoryObserver`, and
//!   `Future` trait objects are permitted)
//! - Single `DomainError` per bounded context and single error `IntoResponse`
//! - `#[serde(deny_unknown_fields)]` on HTTP JSON request DTOs
//! - Direct `tokio_postgres::Row` mapping without `FromRow` / `*Row` structs
//! - Explicit `.commit().await` inside every `with_transaction` closure
//! - Flat, left-aligned, semicolon-terminated externalized SQL and `LazyLock`-cached
//!   Redis Lua scripts
//! - Consistent, `ClusterIP`-only, `NetworkPolicy`-restricted Kubernetes `INTERNAL_PORT`
//! - Kubernetes reliability invariants (`RollingUpdate`, stateless `rs-auth`, Redis
//!   `noeviction`, and probe `timeoutSeconds < periodSeconds`)
//! - No unconditional trust on client-spoofable `X-Forwarded-For` / `X-Real-IP` headers
//! - PII-free `tracing::` calls (never log `username`)
//! - Valid relative Markdown links and heading anchors across all docs

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use ra_ap_rustc_lexer::{FrontmatterAllowed, TokenKind, strip_shebang, tokenize};

const SKIPPED_DIRECTORIES: [&str; 3] = [".git", "target", "node_modules"];
const ALLOWED_DYN_TRAITS: [&str; 3] = ["HealthIndicator", "RepositoryObserver", "Future"];
const DOMAIN_SHARED_ALLOWED_DEPS: [&str; 2] = ["serde", "uuid"];
const DOMAIN_FORBIDDEN_DEPS: [&str; 18] = [
    "axum",
    "axum-extra",
    "axum-prometheus",
    "tower",
    "tower-http",
    "utoipa",
    "utoipa-swagger-ui",
    "reqwest",
    "tokio-postgres",
    "deadpool-postgres",
    "sqlx",
    "redis",
    "resilience",
    "prometheus",
    "jsonwebtoken",
    "aws-lc-rs",
    "ed25519-dalek",
    "hkdf",
];
const TRACING_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

#[derive(Debug, Clone)]
struct CodeToken<'a> {
    kind: TokenKind,
    text: &'a str,
    offset: usize,
}

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn files_under(directory: &Path, extension: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.is_dir() {
            if !is_skipped_directory(&path) {
                files.extend(files_under(&path, extension));
            }
        } else if path.extension().is_some_and(|found| found == extension) {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn is_skipped_directory(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| SKIPPED_DIRECTORIES.contains(&name))
}

fn is_test_source(path: &Path) -> bool {
    let file_name = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
    if file_name == "tests.rs" || file_name.ends_with("_tests.rs") || file_name == "test_support.rs"
    {
        return true;
    }
    path.components()
        .any(|component| component.as_os_str() == "tests")
}

fn code_tokens(source: &str) -> Vec<CodeToken<'_>> {
    let shebang_len = strip_shebang(source).unwrap_or(0);
    let mut tokens = Vec::new();
    let mut offset = shebang_len;
    for token in tokenize(&source[shebang_len..], FrontmatterAllowed::Yes) {
        let len = token.len as usize;
        if !matches!(
            token.kind,
            TokenKind::Whitespace | TokenKind::LineComment { .. } | TokenKind::BlockComment { .. }
        ) {
            tokens.push(CodeToken {
                kind: token.kind,
                text: &source[offset..offset + len],
                offset,
            });
        }
        offset += len;
    }
    tokens
}

fn line_number_at(source: &str, byte_offset: usize) -> usize {
    source[..byte_offset].matches('\n').count() + 1
}

fn parse_dependencies(manifest: &str) -> BTreeMap<String, String> {
    let mut dependencies = BTreeMap::new();
    let mut in_dependencies = false;
    let mut pending_key: Option<String> = None;
    let mut pending_value = String::new();
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;

    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if brace_depth == 0 && bracket_depth == 0 && line.starts_with('[') && line.ends_with(']') {
            in_dependencies = line == "[dependencies]";
            continue;
        }
        if !in_dependencies {
            continue;
        }

        if let Some(key) = pending_key.take() {
            pending_value.push(' ');
            pending_value.push_str(line);
            update_delimiters(line, &mut brace_depth, &mut bracket_depth);
            if brace_depth == 0 && bracket_depth == 0 {
                dependencies.insert(key, std::mem::take(&mut pending_value));
            } else {
                pending_key = Some(key);
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().trim_matches('"').to_string();
        let val = raw_val.trim();
        update_delimiters(val, &mut brace_depth, &mut bracket_depth);
        if brace_depth == 0 && bracket_depth == 0 {
            dependencies.insert(key, val.to_string());
        } else {
            pending_key = Some(key);
            pending_value = val.to_string();
        }
    }
    dependencies
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn update_delimiters(text: &str, brace_depth: &mut i32, bracket_depth: &mut i32) {
    let mut in_string = false;
    let mut escaped = false;
    for ch in text.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else {
            match ch {
                '"' => in_string = true,
                '{' => *brace_depth += 1,
                '}' => *brace_depth -= 1,
                '[' => *bracket_depth += 1,
                ']' => *bracket_depth -= 1,
                _ => {}
            }
        }
    }
}

fn extract_feature_list(dep_value: &str) -> Vec<String> {
    let Some(start) = dep_value.find("features") else {
        return Vec::new();
    };
    let rest = &dep_value[start..];
    let Some(open) = rest.find('[') else {
        return Vec::new();
    };
    let Some(close) = rest[open..].find(']') else {
        return Vec::new();
    };
    rest[open + 1..open + close]
        .split(',')
        .map(|item| item.trim().trim_matches('"'))
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn workspace_crate_manifests() -> Vec<(String, PathBuf, BTreeMap<String, String>)> {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let mut manifests = Vec::new();
    for entry in fs::read_dir(&crates_dir)
        .expect("crates directory must exist")
        .flatten()
    {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .expect("crate directory name must be valid UTF-8")
            .to_string();
        let content = fs::read_to_string(&manifest_path).expect("Cargo.toml must be readable");
        manifests.push((name, manifest_path, parse_dependencies(&content)));
    }
    manifests.sort_by(|left, right| left.0.cmp(&right.0));
    manifests
}

fn check_crate_dependencies(
    crate_name: &str,
    deps: &BTreeMap<String, String>,
    workspace_deps: &[&str],
    violations: &mut Vec<String>,
) {
    match crate_name {
        "domain-shared" => {
            for dep in deps.keys() {
                if !DOMAIN_SHARED_ALLOWED_DEPS.contains(&dep.as_str()) {
                    violations.push(format!(
                        "domain-shared must only hold cross-context identifiers (forbidden dep `{dep}`)"
                    ));
                }
            }
        }
        name if name.starts_with("domain-") => {
            check_domain_crate_dependencies(name, deps, workspace_deps, violations);
        }
        name if name.starts_with("infra-") => {
            check_infra_crate_dependencies(name, deps, workspace_deps, violations);
        }
        "http" => {
            for dep in workspace_deps {
                if !dep.starts_with("domain-") && *dep != "resilience" {
                    violations.push(format!(
                        "http adapter must only depend on domain-* and resilience workspace crates (found `{dep}`)"
                    ));
                }
            }
        }
        "rs-auth-verifier" => {
            for dep in workspace_deps {
                violations.push(format!(
                    "rs-auth-verifier must have zero workspace dependencies (found `{dep}`)"
                ));
            }
        }
        "resilience" => {
            for dep in workspace_deps {
                violations.push(format!(
                    "resilience must stay project-agnostic with zero workspace dependencies (found `{dep}`)"
                ));
            }
        }
        _ => {}
    }
}

fn check_domain_crate_dependencies(
    crate_name: &str,
    deps: &BTreeMap<String, String>,
    workspace_deps: &[&str],
    violations: &mut Vec<String>,
) {
    for dep in workspace_deps {
        if *dep != "domain-shared" {
            violations.push(format!(
                "{crate_name} may only depend on domain-shared inside the workspace (found `{dep}`)"
            ));
        }
    }
    for dep in deps.keys() {
        if DOMAIN_FORBIDDEN_DEPS.contains(&dep.as_str()) {
            violations.push(format!(
                "{crate_name} must not depend on infrastructure/HTTP/JWT crate `{dep}`"
            ));
        }
    }
}

fn check_infra_crate_dependencies(
    crate_name: &str,
    deps: &BTreeMap<String, String>,
    workspace_deps: &[&str],
    violations: &mut Vec<String>,
) {
    for dep in workspace_deps {
        if !dep.starts_with("domain-") && *dep != "resilience" {
            violations.push(format!(
                "adapter {crate_name} must only depend on domain-* and resilience workspace crates (found `{dep}`)"
            ));
        }
    }
    for forbidden in ["prometheus", "axum-prometheus"] {
        if deps.contains_key(forbidden) {
            violations.push(format!(
                "adapter {crate_name} must receive RepositoryObserver from main.rs instead of depending on `{forbidden}`"
            ));
        }
    }
}

#[test]
fn workspace_dependency_direction() {
    let manifests = workspace_crate_manifests();
    let workspace_names: BTreeSet<String> = manifests
        .iter()
        .map(|(name, _, _)| name.clone())
        .chain(std::iter::once("rs-auth".to_string()))
        .collect();
    let mut violations = Vec::new();

    for (crate_name, _, deps) in &manifests {
        let workspace_deps: Vec<&str> = deps
            .keys()
            .filter(|dep| workspace_names.contains(dep.as_str()))
            .map(String::as_str)
            .collect();
        check_crate_dependencies(crate_name, deps, &workspace_deps, &mut violations);
    }

    assert!(
        violations.is_empty(),
        "workspace dependency boundary violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn resilience_features_are_minimal() {
    let root = workspace_root();
    let root_manifest = fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml");
    let mut manifests = workspace_crate_manifests();
    manifests.push((
        "rs-auth".to_string(),
        root.join("Cargo.toml"),
        parse_dependencies(&root_manifest),
    ));

    let mut violations = Vec::new();
    for (crate_name, _, deps) in &manifests {
        let expected: Option<&[&str]> = match crate_name.as_str() {
            "infra-postgres" => Some(&["postgres"]),
            "infra-jwt" => Some(&["redis"]),
            "infra-backup" | "http" | "rs-auth" => Some(&[]),
            name if name.starts_with("domain-") || name == "rs-auth-verifier" => None,
            _ => continue,
        };
        let actual = deps
            .get("resilience")
            .map(|value| extract_feature_list(value));

        match (expected, actual) {
            (None, Some(features)) => violations.push(format!(
                "{crate_name} must not depend on resilience (found features {features:?})"
            )),
            (Some(want), None) => violations.push(format!(
                "{crate_name} must depend on resilience with features {want:?}"
            )),
            (Some(want), Some(got)) => {
                let want_set: BTreeSet<&str> = want.iter().copied().collect();
                let got_set: BTreeSet<&str> = got.iter().map(String::as_str).collect();
                if want_set != got_set {
                    violations.push(format!(
                        "{crate_name} resilience features must be {want:?}, found {got:?}"
                    ));
                }
            }
            (None, None) => {}
        }
    }

    assert!(
        violations.is_empty(),
        "resilience feature scope violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn ports_use_static_dispatch_only() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for dir in ["src", "crates"] {
        for path in files_under(&root.join(dir), "rs") {
            let source = fs::read_to_string(&path).expect("source readable");
            let tokens = code_tokens(&source);
            let relative = path.strip_prefix(root).unwrap_or(&path).display();

            for idx in 0..tokens.len() {
                if tokens[idx].kind == TokenKind::Ident && tokens[idx].text == "dyn" {
                    let Some(trait_name) = resolve_path_leaf_ident(&tokens[idx + 1..]) else {
                        continue;
                    };
                    if !ALLOWED_DYN_TRAITS.contains(&trait_name) {
                        let line = line_number_at(&source, tokens[idx].offset);
                        violations.push(format!(
                            "{relative}:{line}: `dyn {trait_name}` is forbidden; use static dispatch (allowed exceptions: {ALLOWED_DYN_TRAITS:?})"
                        ));
                    }
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "trait-object violations:\n{}",
        violations.join("\n")
    );
}

fn resolve_path_leaf_ident<'a>(tokens: &[CodeToken<'a>]) -> Option<&'a str> {
    let mut cursor = 0;
    if tokens.get(cursor)?.kind == TokenKind::Colon
        && tokens.get(cursor + 1)?.kind == TokenKind::Colon
    {
        cursor += 2;
    }
    let mut last_ident = None;
    while let Some(token) = tokens.get(cursor) {
        if token.kind == TokenKind::Ident {
            last_ident = Some(token.text);
            cursor += 1;
            if tokens
                .get(cursor)
                .is_some_and(|t| t.kind == TokenKind::Colon)
                && tokens
                    .get(cursor + 1)
                    .is_some_and(|t| t.kind == TokenKind::Colon)
            {
                cursor += 2;
                continue;
            }
            break;
        }
        break;
    }
    last_ident
}

fn collect_domain_error_enums(src_dir: &Path) -> Vec<String> {
    let mut error_enums = Vec::new();
    for file in files_under(src_dir, "rs")
        .into_iter()
        .filter(|file| !is_test_source(file))
    {
        let source = fs::read_to_string(&file).expect("source readable");
        let tokens = code_tokens(&source);
        for window in tokens.windows(2) {
            if window[0].kind == TokenKind::Ident
                && window[0].text == "enum"
                && window[1].kind == TokenKind::Ident
                && window[1].text.ends_with("Error")
            {
                error_enums.push(window[1].text.to_string());
            }
        }
    }
    error_enums
}

fn find_error_into_response_target<'a>(tokens: &[CodeToken<'a>]) -> Option<&'a str> {
    let into_pos = tokens
        .iter()
        .position(|t| t.kind == TokenKind::Ident && t.text == "IntoResponse")?;
    if !tokens
        .get(into_pos + 1)
        .is_some_and(|t| t.kind == TokenKind::Ident && t.text == "for")
    {
        return None;
    }
    let target = tokens.get(into_pos + 2)?;
    if target.kind == TokenKind::Ident && target.text.ends_with("Error") {
        Some(target.text)
    } else {
        None
    }
}

fn collect_http_error_into_responses(src_dir: &Path) -> Vec<String> {
    let mut error_into_responses = Vec::new();
    for file in files_under(src_dir, "rs")
        .into_iter()
        .filter(|file| !is_test_source(file))
    {
        let source = fs::read_to_string(&file).expect("source readable");
        let tokens = code_tokens(&source);
        for idx in 0..tokens.len() {
            if tokens[idx].kind == TokenKind::Ident && tokens[idx].text == "impl" {
                let slice = &tokens[idx + 1..tokens.len().min(idx + 16)];
                if let Some(target) = find_error_into_response_target(slice) {
                    error_into_responses.push(target.to_string());
                }
            }
        }
    }
    error_into_responses
}

#[test]
fn single_domain_error_and_single_http_error_into_response() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for entry in fs::read_dir(root.join("crates"))
        .expect("crates dir")
        .flatten()
    {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .to_string();
        if !name.starts_with("domain-") || name == "domain-shared" {
            continue;
        }
        let error_enums = collect_domain_error_enums(&path.join("src"));
        if error_enums != ["DomainError"] {
            violations.push(format!(
                "{name} must define exactly one `*Error` enum named `DomainError`, found {error_enums:?}"
            ));
        }
    }

    let error_into_responses = collect_http_error_into_responses(&root.join("crates/http/src"));
    if error_into_responses != ["HttpError"] {
        violations.push(format!(
            "crates/http must implement IntoResponse for only one `*Error` type (`HttpError`), found {error_into_responses:?}"
        ));
    }

    assert!(
        violations.is_empty(),
        "error boundary violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn http_json_request_dtos_deny_unknown_fields() {
    let path = workspace_root().join("crates/http/src/dto/request.rs");
    let source = fs::read_to_string(&path).expect("request.rs readable");
    let lines: Vec<&str> = source.lines().collect();
    let mut violations = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("pub struct ") else {
            continue;
        };
        let struct_name = rest
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .next()
            .unwrap_or_default();

        let mut attr_block = String::new();
        let mut cursor = idx;
        while cursor > 0 {
            cursor -= 1;
            let prev = lines[cursor].trim();
            if prev.starts_with('#') || prev.starts_with("///") || prev.is_empty() {
                attr_block.push_str(prev);
                attr_block.push('\n');
            } else {
                break;
            }
        }
        if attr_block.contains("Deserialize") && !attr_block.contains("deny_unknown_fields") {
            violations.push(format!(
                "crates/http/src/dto/request.rs:{}: `pub struct {struct_name}` derives Deserialize without `#[serde(deny_unknown_fields)]`",
                idx + 1
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "request DTO hardening violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn postgres_maps_rows_directly_without_from_row() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for path in files_under(&root.join("crates/infra-postgres/src"), "rs")
        .into_iter()
        .filter(|file| !is_test_source(file))
    {
        let source = fs::read_to_string(&path).expect("source readable");
        let tokens = code_tokens(&source);
        let relative = path.strip_prefix(root).unwrap_or(&path).display();

        for idx in 0..tokens.len() {
            if tokens[idx].kind == TokenKind::Ident && tokens[idx].text == "FromRow" {
                let line = line_number_at(&source, tokens[idx].offset);
                violations.push(format!(
                    "{relative}:{line}: map tokio_postgres::Row directly via plain helpers in row.rs instead of FromRow"
                ));
            }
            if tokens[idx].kind == TokenKind::Ident
                && tokens[idx].text == "struct"
                && let Some(name) = tokens.get(idx + 1)
                && name.kind == TokenKind::Ident
                && name.text.ends_with("Row")
            {
                let line = line_number_at(&source, name.offset);
                violations.push(format!(
                    "{relative}:{line}: shadow struct `{}` is forbidden; map Row directly into domain entities",
                    name.text
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Postgres row-mapping violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn postgres_transactions_explicitly_commit() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for path in files_under(&root.join("crates/infra-postgres/src"), "rs")
        .into_iter()
        .filter(|file| !is_test_source(file))
    {
        let source = fs::read_to_string(&path).expect("source readable");
        let tokens = code_tokens(&source);
        let relative = path.strip_prefix(root).unwrap_or(&path).display();

        for idx in 0..tokens.len() {
            if tokens[idx].kind == TokenKind::Ident
                && tokens[idx].text == "with_transaction"
                && tokens
                    .get(idx + 1)
                    .is_some_and(|t| t.kind == TokenKind::OpenParen)
            {
                let call_tokens = balanced_paren_slice(&tokens[idx + 1..]);
                let commits = call_tokens.windows(6).any(|window| {
                    window[0].kind == TokenKind::Dot
                        && window[1].kind == TokenKind::Ident
                        && window[1].text == "commit"
                        && window[2].kind == TokenKind::OpenParen
                        && window[3].kind == TokenKind::CloseParen
                        && window[4].kind == TokenKind::Dot
                        && window[5].kind == TokenKind::Ident
                        && window[5].text == "await"
                });
                if !commits {
                    let line = line_number_at(&source, tokens[idx].offset);
                    violations.push(format!(
                        "{relative}:{line}: `with_transaction` closure must call `.commit().await` explicitly"
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Postgres transaction commit violations:\n{}",
        violations.join("\n")
    );
}

fn balanced_paren_slice<'a>(tokens: &'a [CodeToken<'a>]) -> &'a [CodeToken<'a>] {
    let mut depth: usize = 0;
    for (idx, token) in tokens.iter().enumerate() {
        match token.kind {
            TokenKind::OpenParen => depth += 1,
            TokenKind::CloseParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return &tokens[..=idx];
                }
            }
            _ => {}
        }
    }
    tokens
}

#[test]
fn externalized_sql_queries_follow_conventions() {
    let root = workspace_root();
    let sql_dir = root.join("crates/infra-postgres/src/sql");
    let queries_rs =
        fs::read_to_string(root.join("crates/infra-postgres/src/queries.rs")).expect("queries.rs");
    let mut violations = Vec::new();
    let mut disk_files = BTreeSet::new();

    for entry in fs::read_dir(&sql_dir).expect("sql dir").flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            violations.push(format!(
                "crates/infra-postgres/src/sql/{file_name}: SQL directory must stay flat"
            ));
            continue;
        }
        if !file_name.ends_with(".sql") {
            violations.push(format!(
                "crates/infra-postgres/src/sql/{file_name}: unexpected non-.sql file"
            ));
            continue;
        }
        disk_files.insert(file_name.clone());

        let content = fs::read_to_string(&path).expect("sql file readable");
        let first_non_empty = content
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or_default();
        if first_non_empty.starts_with(char::is_whitespace) {
            violations.push(format!(
                "crates/infra-postgres/src/sql/{file_name}: SQL must be left-aligned"
            ));
        }
        if !content.trim_end().ends_with(';') {
            violations.push(format!(
                "crates/infra-postgres/src/sql/{file_name}: SQL must end with a trailing `;`"
            ));
        }
    }

    let referenced = extract_include_str_literals(&queries_rs, "sql/");
    for file in &disk_files {
        if !referenced.contains(file) {
            violations.push(format!(
                "crates/infra-postgres/src/sql/{file}: unreferenced by include_str! in queries.rs"
            ));
        }
    }
    for file in &referenced {
        if !disk_files.contains(file) {
            violations.push(format!(
                "crates/infra-postgres/src/queries.rs: references missing sql/{file}"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "SQL query convention violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn redis_lua_scripts_are_externalized_and_cached() {
    let root = workspace_root();
    let lua_dir = root.join("crates/infra-jwt/src/lua");
    let service_rs =
        fs::read_to_string(root.join("crates/infra-jwt/src/service.rs")).expect("service.rs");
    let mut violations = Vec::new();
    let mut disk_files = BTreeSet::new();

    for entry in fs::read_dir(&lua_dir).expect("lua dir").flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            violations.push(format!(
                "crates/infra-jwt/src/lua/{file_name}: Lua directory must stay flat"
            ));
            continue;
        }
        if !file_name.ends_with(".lua") {
            violations.push(format!(
                "crates/infra-jwt/src/lua/{file_name}: unexpected non-.lua file"
            ));
            continue;
        }
        disk_files.insert(file_name);
    }

    let referenced = extract_include_str_literals(&service_rs, "lua/");
    for file in &disk_files {
        if !referenced.contains(file) {
            violations.push(format!(
                "crates/infra-jwt/src/lua/{file}: unreferenced by include_str! in service.rs"
            ));
        }
    }

    let lazy_script_count = service_rs.matches("LazyLock<redis::Script>").count();
    if lazy_script_count != disk_files.len() {
        violations.push(format!(
            "expected {} LazyLock<redis::Script> statics in service.rs (one per .lua file), found {lazy_script_count}",
            disk_files.len()
        ));
    }

    for path in files_under(&root.join("crates/infra-jwt/src"), "rs")
        .into_iter()
        .filter(|file| !is_test_source(file))
    {
        let source = fs::read_to_string(&path).expect("source readable");
        let relative = path.strip_prefix(root).unwrap_or(&path).display();
        for (line_idx, line) in source.lines().enumerate() {
            if line.contains("Script::new(") && !line.contains("LazyLock::new(") {
                violations.push(format!(
                    "{relative}:{}: redis::Script::new must be cached in a static LazyLock<redis::Script>",
                    line_idx + 1
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Redis Lua script convention violations:\n{}",
        violations.join("\n")
    );
}

fn extract_include_str_literals(source: &str, prefix: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let needle = format!("include_str!(\"{prefix}");
    let mut rest = source;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        if let Some(end) = after.find('"') {
            found.insert(after[..end].to_string());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    found
}

#[test]
fn k8s_internal_port_is_consistent_and_restricted() {
    let root = workspace_root();
    let configmap =
        fs::read_to_string(root.join("deploy/k8s/base/configmap.yaml")).expect("configmap.yaml");
    let rs_auth_yaml =
        fs::read_to_string(root.join("deploy/k8s/base/rs-auth.yaml")).expect("rs-auth.yaml");
    let netpol_yaml = fs::read_to_string(root.join("deploy/k8s/base/networkpolicy.yaml"))
        .expect("networkpolicy.yaml");

    let internal_port = configmap
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("INTERNAL_PORT:")
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .expect("ConfigMap must define INTERNAL_PORT");

    let rs_auth_docs: Vec<&str> = rs_auth_yaml.split("\n---\n").collect();
    let public_svc = rs_auth_docs
        .iter()
        .find(|doc| doc.contains("kind: Service") && doc.contains("name: rs-auth\n"))
        .expect("public rs-auth Service must exist");
    let internal_svc = rs_auth_docs
        .iter()
        .find(|doc| doc.contains("kind: Service") && doc.contains("name: rs-auth-internal"))
        .expect("rs-auth-internal Service must exist");
    let deployment = rs_auth_docs
        .iter()
        .find(|doc| doc.contains("kind: Deployment") && doc.contains("name: rs-auth\n"))
        .expect("rs-auth Deployment must exist");

    assert!(
        !public_svc.contains(&format!("port: {internal_port}")),
        "public rs-auth Service must never expose INTERNAL_PORT ({internal_port})"
    );
    assert!(
        internal_svc.contains("type: ClusterIP"),
        "rs-auth-internal Service must remain ClusterIP"
    );
    assert!(
        internal_svc.contains(&format!("port: {internal_port}")),
        "rs-auth-internal Service port must match INTERNAL_PORT ({internal_port})"
    );
    assert!(
        deployment.contains(&format!("prometheus.io/port: \"{internal_port}\"")),
        "Deployment prometheus.io/port annotation must match INTERNAL_PORT ({internal_port})"
    );
    assert!(
        deployment.contains(&format!("containerPort: {internal_port}")),
        "Deployment containerPort must match INTERNAL_PORT ({internal_port})"
    );

    let netpol_docs: Vec<&str> = netpol_yaml.split("\n---\n").collect();
    let rs_auth_netpol = netpol_docs
        .iter()
        .find(|doc| doc.contains("name: allow-rs-auth-ingress"))
        .expect("allow-rs-auth-ingress NetworkPolicy must exist");

    let ingress_section = rs_auth_netpol
        .split_once("ingress:")
        .expect("allow-rs-auth-ingress must define ingress rules")
        .1;
    let rules: Vec<&str> = ingress_section.split("\n    - ").collect();
    let internal_rules: Vec<&&str> = rules
        .iter()
        .filter(|rule| rule.contains(&format!("port: {internal_port}")))
        .collect();

    assert_eq!(
        internal_rules.len(),
        1,
        "allow-rs-auth-ingress must have exactly one ingress rule for INTERNAL_PORT ({internal_port})"
    );
    assert!(
        internal_rules[0].contains("from:"),
        "INTERNAL_PORT ({internal_port}) ingress rule must be restricted with a `from:` selector"
    );
}

#[test]
fn prod_overlay_trusts_forwarded_for_only_from_its_gateway() {
    let root = workspace_root();
    let overlay = root.join("deploy/k8s/overlays/prod");
    let kustomization =
        fs::read_to_string(overlay.join("kustomization.yaml")).expect("prod kustomization.yaml");
    let gateway_yaml = fs::read_to_string(overlay.join("gateway.yaml")).expect("gateway.yaml");
    let configmap =
        fs::read_to_string(root.join("deploy/k8s/base/configmap.yaml")).expect("configmap.yaml");
    let dev_kustomization =
        fs::read_to_string(root.join("deploy/k8s/overlays/dev/kustomization.yaml"))
            .expect("dev kustomization.yaml");

    assert!(
        !configmap.contains("TRUSTED_PROXY_HOPS")
            && !dev_kustomization.contains("TRUSTED_PROXY_HOPS"),
        "base and dev must keep the TRUSTED_PROXY_HOPS default of 0 (no proxy in front)"
    );
    assert!(
        kustomization.contains(concat!(
            "      - op: add\n",
            "        path: /data/TRUSTED_PROXY_HOPS\n",
            "        value: \"1\"\n"
        )),
        "prod must set TRUSTED_PROXY_HOPS to 1 so auth rate limits key on the client IP Envoy appends"
    );

    let gateway_name = gateway_yaml
        .split("\n---\n")
        .find(|doc| doc.contains("kind: Gateway\n"))
        .and_then(|doc| {
            doc.lines()
                .find_map(|line| line.trim().strip_prefix("name: ").map(str::to_owned))
        })
        .expect("prod overlay must define a Gateway");
    let server_port = configmap
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("SERVER_PORT:")
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .expect("ConfigMap must define SERVER_PORT");

    let netpol_patch = kustomization
        .split("  - target:\n")
        .find(|patch| patch.contains("kind: NetworkPolicy\n"))
        .expect("TRUSTED_PROXY_HOPS in prod requires a patch restricting allow-rs-auth-ingress");
    let expected = format!(
        concat!(
            "      kind: NetworkPolicy\n",
            "      name: allow-rs-auth-ingress\n",
            "      namespace: rs-auth\n",
            "    patch: |-\n",
            "      - op: test\n",
            "        path: /spec/ingress/0/ports/0/port\n",
            "        value: {port}\n",
            "      - op: add\n",
            "        path: /spec/ingress/0/from\n",
            "        value:\n",
            "          - namespaceSelector:\n",
            "              matchLabels:\n",
            "                kubernetes.io/metadata.name: envoy-gateway-system\n",
            "            podSelector:\n",
            "              matchLabels:\n",
            "                gateway.envoyproxy.io/owning-gateway-name: {gateway}\n",
            "                gateway.envoyproxy.io/owning-gateway-namespace: rs-auth\n"
        ),
        port = server_port,
        gateway = gateway_name
    );
    assert_eq!(
        netpol_patch, expected,
        "SERVER_PORT ingress must admit exactly one peer: pods of Gateway `{gateway_name}` in envoy-gateway-system (namespace AND pod selector), or direct callers could spoof X-Forwarded-For"
    );
}

fn production_slice(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap_or(source)
}

fn check_forwarded_headers_in_file(
    relative: &Path,
    allowed_file: &Path,
    prod: &str,
    violations: &mut Vec<String>,
) -> bool {
    let tokens = code_tokens(prod);
    let mut saw_gated_lookup = false;

    for (idx, token) in tokens.iter().enumerate() {
        if !matches!(token.kind, TokenKind::Literal { .. }) {
            continue;
        }
        let lower = token.text.to_ascii_lowercase();
        let line = line_number_at(prod, token.offset);
        if lower.contains("x-real-ip") {
            violations.push(format!(
                "{}:{line}: production code must never read spoofable `X-Real-IP` header",
                relative.display()
            ));
        } else if lower.contains("x-forwarded-for") {
            saw_gated_lookup |= check_x_forwarded_for_usage(
                relative,
                allowed_file,
                prod,
                &tokens,
                idx,
                line,
                violations,
            );
        }
    }
    saw_gated_lookup
}

fn check_x_forwarded_for_usage(
    relative: &Path,
    allowed_file: &Path,
    prod: &str,
    tokens: &[CodeToken<'_>],
    idx: usize,
    line: usize,
    violations: &mut Vec<String>,
) -> bool {
    if relative != allowed_file {
        violations.push(format!(
            "{}:{line}: production code outside `{}` must not read `X-Forwarded-For` directly",
            relative.display(),
            allowed_file.display()
        ));
        return false;
    }

    let preceding = &tokens[idx.saturating_sub(16)..idx];
    let has_hop_guard = preceding.windows(3).any(|w| {
        w[0].kind == TokenKind::Ident
            && w[0].text == "trusted_proxy_hops"
            && w[1].kind == TokenKind::Gt
            && w[2].text == "0"
    });
    if !has_hop_guard {
        violations.push(format!(
            "{}:{line}: `X-Forwarded-For` lookup must be guarded by `trusted_proxy_hops > 0`",
            relative.display()
        ));
    }
    if !prod.contains("trusted_proxy_hops: 0") {
        violations.push(format!(
            "{}: `HttpLimitsConfig::default` must default `trusted_proxy_hops` to `0`",
            relative.display()
        ));
    }
    true
}

#[test]
fn forwarded_ip_headers_are_never_trusted_unconditionally() {
    let root = workspace_root();
    let allowed_file = Path::new("crates/http/src/middleware/rate_limit.rs");
    let mut violations = Vec::new();
    let mut saw_gated_rate_limit_lookup = false;

    for dir in ["src", "crates"] {
        for path in files_under(&root.join(dir), "rs")
            .into_iter()
            .filter(|file| !is_test_source(file))
        {
            let source = fs::read_to_string(&path).expect("source readable");
            let relative = path.strip_prefix(root).unwrap_or(&path);
            saw_gated_rate_limit_lookup |= check_forwarded_headers_in_file(
                relative,
                allowed_file,
                production_slice(&source),
                &mut violations,
            );
        }
    }

    assert!(
        saw_gated_rate_limit_lookup,
        "expected gated `x-forwarded-for` lookup in `{}`",
        allowed_file.display()
    );
    assert!(
        violations.is_empty(),
        "forwarded-header trust violations:\n{}",
        violations.join("\n")
    );
}

fn parse_probe_timings(lines: &[&str], probe_indent: usize) -> (Option<u64>, Option<u64>) {
    let mut period_secs = None;
    let mut timeout_secs = None;
    for next_line in lines {
        let trimmed = next_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = next_line.len() - next_line.trim_start().len();
        if indent <= probe_indent {
            break;
        }
        if let Some(val) = trimmed.strip_prefix("periodSeconds:") {
            period_secs = val.trim().parse::<u64>().ok();
        } else if let Some(val) = trimmed.strip_prefix("timeoutSeconds:") {
            timeout_secs = val.trim().parse::<u64>().ok();
        }
    }
    (period_secs, timeout_secs)
}

fn validate_k8s_probes_in_file(
    relative: &str,
    content: &str,
    violations: &mut Vec<String>,
) -> (usize, bool) {
    let lines: Vec<&str> = content.lines().collect();
    let mut checked = 0usize;
    let mut saw_rs_auth_readiness = false;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !matches!(
            trimmed,
            "readinessProbe:" | "livenessProbe:" | "startupProbe:"
        ) {
            continue;
        }
        let probe_indent = line.len() - line.trim_start().len();
        let (period, timeout) = parse_probe_timings(&lines[idx + 1..], probe_indent);
        checked += 1;

        let (Some(period), Some(timeout)) = (period, timeout) else {
            violations.push(format!(
                "{relative}:{}: `{trimmed}` must explicitly set both periodSeconds and timeoutSeconds",
                idx + 1
            ));
            continue;
        };
        if timeout >= period {
            violations.push(format!(
                "{relative}:{}: `{trimmed}` timeoutSeconds ({timeout}) must be strictly less than periodSeconds ({period})",
                idx + 1
            ));
        }
        if relative.ends_with("base/rs-auth.yaml") && trimmed == "readinessProbe:" {
            saw_rs_auth_readiness = true;
            if timeout <= 5 {
                violations.push(format!(
                    "{relative}:{}: rs-auth readinessProbe timeoutSeconds ({timeout}) must exceed the 5s internal health check timeout",
                    idx + 1
                ));
            }
        }
    }
    (checked, saw_rs_auth_readiness)
}

#[test]
fn k8s_reliability_invariants_hold() {
    let root = workspace_root();
    let rs_auth_yaml =
        fs::read_to_string(root.join("deploy/k8s/base/rs-auth.yaml")).expect("rs-auth.yaml");
    let redis_yaml =
        fs::read_to_string(root.join("deploy/k8s/base/redis.yaml")).expect("redis.yaml");

    let rs_auth_docs: Vec<&str> = rs_auth_yaml.split("\n---\n").collect();
    let deployment = rs_auth_docs
        .iter()
        .find(|doc| doc.contains("kind: Deployment") && doc.contains("name: rs-auth\n"))
        .expect("rs-auth Deployment must exist");

    assert!(
        deployment.contains("type: RollingUpdate"),
        "Deployment/rs-auth must use RollingUpdate strategy"
    );
    assert!(
        !deployment.contains("type: Recreate"),
        "Deployment/rs-auth must not use Recreate strategy"
    );
    assert!(
        deployment.contains("maxUnavailable: 0"),
        "Deployment/rs-auth RollingUpdate must set maxUnavailable: 0"
    );
    assert!(
        deployment.contains("maxSurge: 1"),
        "Deployment/rs-auth RollingUpdate must set maxSurge: 1"
    );
    assert!(
        !deployment.contains("persistentVolumeClaim") && !deployment.contains("volumeMounts:"),
        "Deployment/rs-auth must remain 100% stateless with zero mounted PVCs"
    );
    assert!(
        deployment.contains("preStop:") && deployment.contains("terminationGracePeriodSeconds:"),
        "Deployment/rs-auth must configure graceful shutdown preStop and terminationGracePeriodSeconds"
    );

    assert!(
        redis_yaml.contains("--maxmemory-policy noeviction"),
        "Redis StatefulSet must enforce `--maxmemory-policy noeviction` so sessions and revocation tombstones are never evicted"
    );
    assert!(
        !redis_yaml.contains("allkeys-lru") && !redis_yaml.contains("volatile-lru"),
        "Redis StatefulSet must not use LRU eviction"
    );

    let mut violations = Vec::new();
    let mut checked_probes = 0usize;
    let mut checked_rs_auth_readiness = false;

    for path in files_under(&root.join("deploy/k8s"), "yaml") {
        let content = fs::read_to_string(&path).expect("k8s yaml readable");
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let (count, saw_readiness) =
            validate_k8s_probes_in_file(&relative, &content, &mut violations);
        checked_probes += count;
        checked_rs_auth_readiness |= saw_readiness;
    }

    assert!(
        checked_probes >= 6,
        "expected to validate at least 6 Kubernetes probes, found {checked_probes}"
    );
    assert!(
        checked_rs_auth_readiness,
        "expected to validate rs-auth readinessProbe in deploy/k8s/base/rs-auth.yaml"
    );
    assert!(
        violations.is_empty(),
        "Kubernetes reliability invariant violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn tracing_calls_never_log_username_pii() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for dir in ["src", "crates"] {
        for path in files_under(&root.join(dir), "rs")
            .into_iter()
            .filter(|file| !is_test_source(file))
        {
            let source = fs::read_to_string(&path).expect("source readable");
            let tokens = code_tokens(&source);
            let relative = path.strip_prefix(root).unwrap_or(&path).display();

            for idx in 0..tokens.len() {
                let is_tracing_macro = tokens[idx].kind == TokenKind::Ident
                    && tokens[idx].text == "tracing"
                    && tokens
                        .get(idx + 1)
                        .is_some_and(|t| t.kind == TokenKind::Colon)
                    && tokens
                        .get(idx + 2)
                        .is_some_and(|t| t.kind == TokenKind::Colon)
                    && tokens.get(idx + 3).is_some_and(|t| {
                        t.kind == TokenKind::Ident && TRACING_LEVELS.contains(&t.text)
                    })
                    && tokens
                        .get(idx + 4)
                        .is_some_and(|t| t.kind == TokenKind::Bang)
                    && tokens
                        .get(idx + 5)
                        .is_some_and(|t| t.kind == TokenKind::OpenParen);

                if !is_tracing_macro {
                    continue;
                }
                let args = balanced_paren_slice(&tokens[idx + 5..]);
                let logs_username = args.iter().any(|token| {
                    (token.kind == TokenKind::Ident
                        && token.text.to_ascii_lowercase().contains("username"))
                        || (matches!(token.kind, TokenKind::Literal { .. })
                            && token.text.to_ascii_lowercase().contains("username"))
                });
                if logs_username {
                    let line = line_number_at(&source, tokens[idx].offset);
                    violations.push(format!(
                        "{relative}:{line}: tracing call must not log username PII; log user_id instead"
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "PII logging violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn markdown_relative_links_and_anchors_resolve() {
    let root = workspace_root();
    let md_files = files_under(root, "md");
    let mut violations = Vec::new();

    for path in &md_files {
        let content = fs::read_to_string(path).expect("markdown file readable");
        let base_dir = path.parent().unwrap_or(root);
        let relative = path.strip_prefix(root).unwrap_or(path).display();

        for (line_num, raw_target) in extract_markdown_link_targets(&content) {
            if raw_target.starts_with("http://")
                || raw_target.starts_with("https://")
                || raw_target.starts_with("mailto:")
            {
                continue;
            }
            let target_no_title = raw_target
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches(|ch| ch == '<' || ch == '>');
            if target_no_title.is_empty() {
                continue;
            }

            let (rel_path, anchor) = match target_no_title.split_once('#') {
                Some((p, a)) => (p, Some(a)),
                None => (target_no_title, None),
            };
            let resolved = if rel_path.is_empty() {
                path.clone()
            } else {
                base_dir.join(rel_path)
            };
            if !resolved.exists() {
                violations.push(format!(
                    "{relative}:{line_num}: broken link target `{target_no_title}`"
                ));
                continue;
            }
            if let Some(anchor) = anchor
                && resolved.is_file()
                && resolved.extension().is_some_and(|ext| ext == "md")
            {
                let target_md = fs::read_to_string(&resolved).expect("target markdown readable");
                let headings = github_heading_slugs(&target_md);
                if !headings.contains(anchor) {
                    violations.push(format!(
                        "{relative}:{line_num}: broken anchor `#{anchor}` in `{target_no_title}` (available: {headings:?})"
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Markdown link integrity violations:\n{}",
        violations.join("\n")
    );
}

fn find_balanced_link_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    let mut paren_depth = 1usize;
    while end < bytes.len() && paren_depth > 0 {
        match bytes[end] {
            b'(' => paren_depth += 1,
            b')' => paren_depth -= 1,
            _ => {}
        }
        if paren_depth > 0 {
            end += 1;
        }
    }
    (paren_depth == 0).then_some(end)
}

fn extract_line_markdown_links(line: &str, line_num: usize, links: &mut Vec<(usize, String)>) {
    let bytes = line.as_bytes();
    let mut cursor = 0;
    let mut in_inline_code = false;
    while cursor < bytes.len() {
        if bytes[cursor] == b'`' {
            in_inline_code = !in_inline_code;
            cursor += 1;
            continue;
        }
        if !in_inline_code
            && bytes[cursor] == b']'
            && bytes.get(cursor + 1) == Some(&b'(')
            && let Some(end) = find_balanced_link_end(bytes, cursor + 2)
        {
            links.push((line_num, line[cursor + 2..end].to_string()));
            cursor = end + 1;
            continue;
        }
        cursor += 1;
    }
}

fn extract_markdown_link_targets(content: &str) -> Vec<(usize, String)> {
    let mut links = Vec::new();
    let mut in_fence = false;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            extract_line_markdown_links(line, line_idx + 1, &mut links);
        }
    }
    links
}

fn github_heading_slugs(content: &str) -> BTreeSet<String> {
    let mut slugs = BTreeSet::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut in_fence = false;

    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !trimmed.starts_with('#') {
            continue;
        }
        let heading = trimmed.trim_start_matches('#').trim();
        if heading.is_empty() {
            continue;
        }
        let base: String = heading
            .to_ascii_lowercase()
            .chars()
            .filter_map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    Some(ch)
                } else if ch.is_whitespace() {
                    Some('-')
                } else {
                    None
                }
            })
            .collect();
        let count = counts.entry(base.clone()).or_insert(0);
        let slug = if *count == 0 {
            base
        } else {
            format!("{base}-{count}")
        };
        *count += 1;
        slugs.insert(slug);
    }
    slugs
}
