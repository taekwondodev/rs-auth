pub fn parse_migration_filename(file_name: &str) -> Option<(i32, &str)> {
    let stem = file_name.strip_suffix(".sql")?;
    let rest = stem.strip_prefix('V')?;
    let (ver_str, name) = rest.split_once("__")?;
    if ver_str.is_empty() || name.is_empty() || !ver_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = ver_str.parse::<i32>().ok()?;
    Some((version, name))
}
