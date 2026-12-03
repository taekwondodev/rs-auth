//! Workspace lint: code must explain itself through names, types, and structure.
//!
//! Rust sources may contain only doc comments (`///`, `//!`, `/** */`, `/*! */`);
//! SQL query files may contain no comments at all, because their rationale
//! belongs in the doc comment of the Rust constant that embeds them.
//! Applied migrations under `migrations/` are immutable and therefore exempt.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use ra_ap_rustc_lexer::{FrontmatterAllowed, TokenKind, strip_shebang, tokenize};

const SOURCE_ROOTS: [&str; 3] = ["src", "crates", "tests"];
const SKIPPED_DIRECTORIES: [&str; 2] = ["target", "node_modules"];

#[test]
fn rust_sources_contain_only_doc_comments() {
    assert_no_violations(
        "rs",
        plain_rust_comment_lines,
        "plain comments are not allowed; rename, extract, or turn them into doc comments",
    );
}

#[test]
fn sql_queries_contain_no_comments() {
    assert_no_violations(
        "sql",
        sql_comment_lines,
        "SQL comments are not allowed; document the query on the Rust constant that embeds it",
    );
}

fn assert_no_violations(extension: &str, find_comment_lines: fn(&str) -> Vec<usize>, hint: &str) {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();
    for path in SOURCE_ROOTS
        .iter()
        .flat_map(|root| files_under(&workspace_root.join(root), extension))
    {
        let source = fs::read_to_string(&path).expect("source file must be readable UTF-8");
        let relative_path = path.strip_prefix(workspace_root).unwrap_or(&path).display();
        for line in find_comment_lines(&source) {
            let text = source.lines().nth(line - 1).unwrap_or_default().trim();
            violations.push(format!("{relative_path}:{line}: {text}"));
        }
    }

    assert!(violations.is_empty(), "{hint}:\n{}", violations.join("\n"));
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
    files
}

fn is_skipped_directory(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| SKIPPED_DIRECTORIES.contains(&name))
}

fn line_number_at(source: &str, byte_offset: usize) -> usize {
    source[..byte_offset].matches('\n').count() + 1
}

fn plain_rust_comment_lines(source: &str) -> Vec<usize> {
    let shebang_len = strip_shebang(source).unwrap_or(0);
    let mut lines = Vec::new();
    let mut offset = shebang_len;
    for token in tokenize(&source[shebang_len..], FrontmatterAllowed::Yes) {
        if is_plain_rust_comment(token.kind) {
            lines.push(line_number_at(source, offset));
        }
        offset += token.len as usize;
    }
    lines
}

const fn is_plain_rust_comment(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::LineComment { doc_style: None }
            | TokenKind::BlockComment {
                doc_style: None,
                ..
            }
    )
}

fn sql_comment_lines(source: &str) -> Vec<usize> {
    let bytes = source.as_bytes();
    let mut lines = Vec::new();
    let mut open_quote: Option<u8> = None;
    for (offset, &byte) in bytes.iter().enumerate() {
        match open_quote {
            Some(quote) if byte == quote => open_quote = None,
            Some(_) => {}
            None if byte == b'\'' || byte == b'"' => open_quote = Some(byte),
            None => {
                let pair = (byte, bytes.get(offset + 1).copied());
                if matches!(pair, (b'-', Some(b'-')) | (b'/', Some(b'*'))) {
                    lines.push(line_number_at(source, offset));
                }
            }
        }
    }
    lines.dedup();
    lines
}
