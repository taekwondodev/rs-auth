use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

include!("migration_filename.rs");

/// V0 is the local Docker role-bootstrap script (creates `server_app` and its
/// database grants); schema migrations start at V1.
const ROLE_BOOTSTRAP_VERSION: i32 = 0;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let migrations_dir = manifest_dir
        .join("../../migrations")
        .canonicalize()
        .expect("workspace migrations/ directory must exist");

    println!("cargo:rerun-if-changed={}", migrations_dir.display());
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("migration_filename.rs").display()
    );

    let mut discovered: BTreeMap<i32, (String, PathBuf)> = BTreeMap::new();

    for entry in fs::read_dir(&migrations_dir).expect("read migrations directory") {
        let entry = entry.expect("read migrations entry");
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if !file_name.ends_with(".sql") {
            continue;
        }

        let Some((version, name)) = parse_migration_filename(file_name) else {
            panic!(
                "invalid SQL migration filename '{file_name}' in {}: expected V<digits>__<Name>.sql",
                migrations_dir.display()
            );
        };

        println!("cargo:rerun-if-changed={}", path.display());

        if version == ROLE_BOOTSTRAP_VERSION {
            continue;
        }

        if let Some((existing_name, _)) =
            discovered.insert(version, (name.to_string(), path.clone()))
        {
            panic!(
                "duplicate migration version V{version}: '{existing_name}' and '{name}' in {}",
                migrations_dir.display()
            );
        }
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_file = out_dir.join("embedded_migrations.rs");

    let mut generated = String::from("pub const MIGRATIONS: &[Migration] = &[\n");
    for (version, (name, path)) in &discovered {
        let abs_path = escape_rust_string(path);
        let escaped_name = name.replace('\\', "\\\\").replace('"', "\\\"");
        generated.push_str(&format!(
            "    Migration {{\n        version: {version},\n        name: \"{escaped_name}\",\n        sql: include_str!(\"{abs_path}\"),\n    }},\n"
        ));
    }
    generated.push_str("];\n");

    fs::write(&out_file, generated).expect("write embedded_migrations.rs");
}

fn escape_rust_string(path: &Path) -> String {
    path.to_str()
        .expect("migration path must be valid UTF-8")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}
