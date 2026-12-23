//! Cloudflare API トークンを argv に載せず curl へ渡すための一時設定ファイル。
//!
//! `curl -K <file>` で読み込ませる。ファイルは 0600 で作成し、
//! `CurlAuth` の破棄時に削除する。

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct CurlAuth {
    path: PathBuf,
}

impl CurlAuth {
    pub fn new(token: &str) -> io::Result<Self> {
        let (path, mut file) = create_private_file()?;
        let auth = Self { path };
        writeln!(file, "header = \"Authorization: Bearer {}\"", escape_quoted(token))?;
        Ok(auth)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn apply(&self, cmd: &mut Command) {
        cmd.arg("-K").arg(self.path());
    }
}

impl Drop for CurlAuth {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_private_file() -> io::Result<(PathBuf, File)> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for attempt in 0..1000u32 {
        let path = dir.join(format!("curl-auth-{pid}-{nanos}-{attempt}.conf"));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => {
                if let Err(e) = file.set_permissions(Permissions::from_mode(0o600)) {
                    let _ = fs::remove_file(&path);
                    return Err(e);
                }
                return Ok((path, file));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "temporary curl config name collision"))
}

fn escape_quoted(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' | '"' => {
                escaped.push('\\');
                escaped.push(c);
            }
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "test-token-do-not-expose-0123456789";

    #[test]
    fn argv_carries_config_path_not_token() {
        let auth = CurlAuth::new(TOKEN).expect("create curl config");
        let mut cmd = Command::new("curl");
        cmd.args(["-sS", "https://api.cloudflare.com/client/v4/zones?name=example.invalid"]);
        auth.apply(&mut cmd);
        let argv: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(!argv.iter().any(|a| a.contains(TOKEN)), "token leaked into argv: {argv:?}");
        assert!(argv.windows(2).any(|w| w[0] == "-K" && w[1] == auth.path().display().to_string()));
    }

    #[test]
    fn config_file_is_private_and_holds_header() {
        let auth = CurlAuth::new(TOKEN).expect("create curl config");
        let content = fs::read_to_string(auth.path()).expect("read config");
        assert_eq!(content, format!("header = \"Authorization: Bearer {TOKEN}\"\n"));
        let mode = fs::metadata(auth.path()).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn config_file_is_removed_on_drop() {
        let path = {
            let auth = CurlAuth::new(TOKEN).expect("create curl config");
            auth.path().to_path_buf()
        };
        assert!(!path.exists(), "config file survived drop: {}", path.display());
    }

    #[test]
    fn quoted_token_is_escaped() {
        assert_eq!(escape_quoted("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(escape_quoted("line\nbreak"), "line\\nbreak");
    }
}
