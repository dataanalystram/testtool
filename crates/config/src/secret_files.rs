//! `*_FILE` variants of secret environment variables (M0.5).
//!
//! For each key in [`SECRET_FILE_KEYS`], `KEY_FILE=/path` may replace `KEY=value`: the file (a
//! mounted Kubernetes Secret volume, a Docker secret) is read once at start-up, surrounding
//! whitespace is trimmed, and the value takes the place of `KEY` for every later rule (the
//! production guard checks it exactly like an inline value). Secrets as files keep them out of
//! the process environment, `/proc/<pid>/environ`, crash dumps and `kubectl describe`
//! (Kubernetes "Good practices for Kubernetes Secrets",
//! <https://kubernetes.io/docs/concepts/security/secrets-good-practices/>).
//!
//! Refused (violation code in brackets): both `KEY` and `KEY_FILE` set [`ambiguous_secret`]; an
//! unreadable, non-regular, empty, non-UTF-8 or oversized file [`secret_file_unreadable`]; a file
//! that other users may read or anyone but the owner may write (mode & 0o026 != 0)
//! [`secret_file_permissions`]. Messages name the key, never the value or file contents.

use std::collections::BTreeMap;

use crate::{ConfigError, EnvSnapshot, Violation};

/// Secret variables that accept a `_FILE` variant.
pub const SECRET_FILE_KEYS: &[&str] = &["AXIOM_DATABASE_URL", "AXIOM_MIGRATOR_DATABASE_URL", "AXIOM_RELAY_DATABASE_URL"];

/// Largest accepted secret file.
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Permission bits a secret file must not have: group write, other read, other write.
pub const FORBIDDEN_MODE_BITS: u32 = 0o026;

/// What a reader found at a path: the contents and (on Unix) the permission bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFile {
    pub contents: String,
    pub mode: Option<u32>,
}

/// Read a secret file from disk (follows symlinks, as Kubernetes secret volumes use them).
pub fn read_secret_file(path: &str) -> Result<SecretFile, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.kind().to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!("larger than {MAX_SECRET_FILE_BYTES} bytes"));
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = None;
    let bytes = std::fs::read(path).map_err(|e| e.kind().to_string())?;
    let contents = String::from_utf8(bytes).map_err(|_| "not UTF-8".to_string())?;
    Ok(SecretFile { contents, mode })
}

/// Replace every `KEY_FILE` of [`SECRET_FILE_KEYS`] with `KEY` read from the file.
pub fn resolve_secret_files(env: &EnvSnapshot) -> Result<EnvSnapshot, ConfigError> {
    resolve_secret_files_with(env, read_secret_file)
}

/// As [`resolve_secret_files`] with an injectable reader (tests).
pub fn resolve_secret_files_with(env: &EnvSnapshot, read: impl Fn(&str) -> Result<SecretFile, String>) -> Result<EnvSnapshot, ConfigError> {
    let mut vars: BTreeMap<String, String> = env.0.clone();
    let mut violations = Vec::new();
    let mut push = |code: &'static str, key: String, message: String| violations.push(Violation { code, key, message });
    for key in SECRET_FILE_KEYS {
        let file_key = format!("{key}_FILE");
        let Some(path) = env.get(&file_key) else { continue };
        if env.get(key).is_some() {
            push("ambiguous_secret", file_key.clone(), format!("set either {key} or {file_key}, not both"));
            continue;
        }
        match read(path) {
            Err(why) => push("secret_file_unreadable", file_key.clone(), format!("cannot read the secret file ({why})")),
            Ok(f) => {
                if let Some(mode) = f.mode
                    && mode & FORBIDDEN_MODE_BITS != 0
                {
                    push(
                        "secret_file_permissions",
                        file_key.clone(),
                        format!("secret file mode {mode:04o} lets other users read it or non-owners write it (allowed at most 0640)"),
                    );
                    continue;
                }
                let value = f.contents.trim();
                if value.is_empty() {
                    push("secret_file_unreadable", file_key.clone(), "the secret file is empty".into());
                    continue;
                }
                vars.insert((*key).to_string(), value.to_string());
                vars.remove(&file_key);
            }
        }
    }
    if violations.is_empty() { Ok(EnvSnapshot(vars)) } else { Err(ConfigError(violations)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "postgres://axiom_app:synthetic-pw-0001@db.prod.example.net:5432/axiom?sslmode=verify-full";

    fn ok(mode: u32) -> impl Fn(&str) -> Result<SecretFile, String> {
        move |_| Ok(SecretFile { contents: format!("  {URL}\n"), mode: Some(mode) })
    }

    #[test]
    fn file_variant_is_read_trimmed_and_replaces_the_key() {
        let env = EnvSnapshot::from_pairs([("AXIOM_DATABASE_URL_FILE", "/run/secrets/axiom/database-url")]);
        let out = resolve_secret_files_with(&env, ok(0o440)).unwrap();
        assert_eq!(out.get("AXIOM_DATABASE_URL"), Some(URL));
        assert_eq!(out.get("AXIOM_DATABASE_URL_FILE"), None);
        // nothing to resolve: unchanged
        let plain = EnvSnapshot::from_pairs([("AXIOM_DATABASE_URL", URL)]);
        assert_eq!(resolve_secret_files_with(&plain, ok(0o400)).unwrap().get("AXIOM_DATABASE_URL"), Some(URL));
    }

    #[test]
    fn refusals_name_the_key_never_the_value() {
        let both = EnvSnapshot::from_pairs([("AXIOM_RELAY_DATABASE_URL", URL), ("AXIOM_RELAY_DATABASE_URL_FILE", "/x")]);
        let e = resolve_secret_files_with(&both, ok(0o400)).unwrap_err();
        assert!(e.has("ambiguous_secret"), "{e}");
        let f = EnvSnapshot::from_pairs([("AXIOM_MIGRATOR_DATABASE_URL_FILE", "/x")]);
        for mode in [0o644, 0o660, 0o666, 0o604] {
            let e = resolve_secret_files_with(&f, ok(mode)).unwrap_err();
            assert!(e.has("secret_file_permissions"), "mode {mode:o}: {e}");
            assert!(!e.to_string().contains("synthetic-pw-0001"));
        }
        for mode in [0o400, 0o440, 0o600, 0o640] {
            assert!(resolve_secret_files_with(&f, ok(mode)).is_ok(), "mode {mode:o}");
        }
        let missing = resolve_secret_files_with(&f, |_| Err("entity not found".into())).unwrap_err();
        assert!(missing.has("secret_file_unreadable"));
        let empty = resolve_secret_files_with(&f, |_| Ok(SecretFile { contents: " \n".into(), mode: Some(0o400) })).unwrap_err();
        assert!(empty.has("secret_file_unreadable"));
    }

    #[cfg(unix)]
    #[test]
    fn real_file_reader_checks_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("axiom-secret-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("database-url");
        std::fs::write(&p, format!("{URL}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let path = p.to_str().unwrap().to_string();
        let env = EnvSnapshot::from_pairs([("AXIOM_DATABASE_URL_FILE", path.as_str())]);
        assert_eq!(resolve_secret_files(&env).unwrap().get("AXIOM_DATABASE_URL"), Some(URL));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve_secret_files(&env).unwrap_err().has("secret_file_permissions"));
        assert!(read_secret_file(dir.to_str().unwrap()).is_err(), "a directory is refused");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
