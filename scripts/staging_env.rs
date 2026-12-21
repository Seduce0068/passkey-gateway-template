#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

// Create local-test credentials exclusively; never replace existing credentials.
//
// Ported from staging_env.py: the same preflight checks, messages and exit codes.
// Uses OpenOptionsExt::custom_flags(O_NOFOLLOW) safely with #![forbid(unsafe_code)]
// to close the symlink TOCTOU gap during exclusive credential creation.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let root = match parse_args() {
        Ok(Some(root)) => root,
        Ok(None) => return,
        Err(message) => {
            eprintln!("staging_env: error: {message}");
            std::process::exit(2);
        }
    };
    match prepare(&root) {
        Ok(messages) => {
            for message in messages {
                println!("{message}");
            }
            println!("Local-test credentials only. No account or passkey was registered.");
        }
        Err(message) => {
            // Never print file contents, credential values or exception representations containing them.
            let first = message.lines().next().unwrap_or("");
            eprintln!("Refused credential generation: {first}");
            std::process::exit(1);
        }
    }
}

fn parse_args() -> Result<Option<PathBuf>, String> {
    let mut root: Option<PathBuf> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("usage: staging_env.rs [-h] [--root ROOT]");
            return Ok(None);
        } else if arg == "--root" {
            let value = args
                .next()
                .ok_or_else(|| "argument --root: expected one argument".to_string())?;
            root = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--root=") {
            root = Some(PathBuf::from(value));
        } else {
            return Err(format!("unrecognized arguments: {arg}"));
        }
    }
    Ok(Some(root.unwrap_or_else(default_root)))
}

fn default_root() -> PathBuf {
    script_dir()
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn script_dir() -> PathBuf {
    let script = env::var("RUST_SCRIPT_PATH")
        .ok()
        .or_else(|| env::args().next())
        .unwrap_or_default();
    PathBuf::from(script)
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

// getuid(2) is not in std; `id -u` is the portable substitute. On failure, report
// u32::MAX so that every ownership check fails closed.
fn current_uid() -> u32 {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8_lossy(&output.stdout).trim().parse().ok())
        .unwrap_or(u32::MAX)
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|error| error.to_string())
    }
}

fn checked_root(root: &Path) -> Result<PathBuf, String> {
    let root = absolute(root)?;
    for parent in root.ancestors() {
        let is_symlink = fs::symlink_metadata(parent)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink {
            return Err("configuration directory must not contain symlinks".to_string());
        }
    }
    if !root.is_dir() {
        return Err("configuration root does not exist".to_string());
    }
    check_directory(&root)?;
    Ok(root)
}

fn check_directory(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "configuration parent must be an existing real directory".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("configuration parent must be an existing real directory".to_string());
    }
    if metadata.uid() != current_uid() || metadata.mode() & 0o022 != 0 {
        return Err("configuration directory must be user-owned and not writable by others".to_string());
    }
    Ok(())
}

fn check_private_file(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() || metadata.nlink() != 1 {
        return Err("existing credential must be a regular, unlinked file".to_string());
    }
    if metadata.uid() != current_uid() || metadata.mode() & 0o7777 != 0o600 {
        return Err("existing credential must be owned by this user with mode 0600".to_string());
    }
    if metadata.len() == 0 {
        return Err("empty existing credential: refusing to regenerate encryption keys".to_string());
    }
    Ok(())
}

fn read_private(path: &Path) -> Result<String, String> {
    check_private_file(path)?;
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if metadata.uid() != current_uid() || metadata.mode() & 0o7777 != 0o600 {
        return Err("credential permissions changed during verification".to_string());
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|error| error.to_string())?;
    Ok(content)
}

fn values(content: &str) -> Result<Vec<(String, String)>, String> {
    let mut result: Vec<(String, String)> = Vec::new();
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err("invalid credential file format".to_string());
        };
        if result.iter().any(|(known, _)| known == name) {
            return Err("duplicate credential field".to_string());
        }
        result.push((name.to_string(), value.to_string()));
    }
    Ok(result)
}

fn value_of(content: &str, field: &str) -> Result<String, String> {
    Ok(values(content)?
        .into_iter()
        .find(|(name, _)| name == field)
        .map(|(_, value)| value)
        .unwrap_or_default())
}

fn validate_secret(content: &str, field: &str) -> Result<(), String> {
    let value = value_of(content, field)?;
    if value.is_empty() || value.contains("REPLACE_") {
        return Err("missing generated credential".to_string());
    }
    if field == "ENCRYPTION_KEY" {
        if value.len() < 16 {
            return Err("encryption credential is too short".to_string());
        }
    } else {
        let decoded = decode_base64_url(&value).unwrap_or_default();
        if !matches!(decoded.len(), 16 | 24 | 32) && !matches!(value.len(), 16 | 24 | 32) {
            return Err("cookie credential has an unsupported AES key size".to_string());
        }
    }
    Ok(())
}

fn prepare(root: &Path) -> Result<Vec<String>, String> {
    let root = checked_root(root)?;
    let mut plans: Vec<(PathBuf, String)> = Vec::new();
    let mut messages: Vec<String> = Vec::new();
    for (directory, name, field) in [
        ("pocket-id", "pocket-id.env", "ENCRYPTION_KEY"),
        ("oauth2-proxy", "oauth2-proxy.env", "OAUTH2_PROXY_COOKIE_SECRET"),
    ] {
        let parent = root.join(directory);
        check_directory(&parent)?;
        let target = parent.join(name);
        if fs::symlink_metadata(&target).is_ok() {
            validate_secret(&read_private(&target)?, field)?;
            messages.push(format!("UNCHANGED: {directory}/{name}"));
            continue;
        }
        // Losing the Pocket ID key must never silently orphan an existing database.
        let data = root.join("data").join("pocket-id");
        if field == "ENCRYPTION_KEY" && fs::symlink_metadata(&data).is_ok() {
            let is_symlink = fs::symlink_metadata(&data)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false);
            let is_dir = data.is_dir();
            let non_empty = if is_dir {
                fs::read_dir(&data)
                    .map_err(|error| error.to_string())?
                    .next()
                    .is_some()
            } else {
                false
            };
            if is_symlink || !is_dir || non_empty {
                return Err("Pocket ID data exists but its key is missing; restore the key first".to_string());
            }
        }
        let template = parent.join(format!("{name}.example"));
        let template_metadata = fs::symlink_metadata(&template)
            .map_err(|_| "credential template is missing or is a symlink".to_string())?;
        if template_metadata.file_type().is_symlink() || !template_metadata.is_file() {
            return Err("credential template is missing or is a symlink".to_string());
        }
        let text = fs::read_to_string(&template).map_err(|error| error.to_string())?;
        let mut lines: Vec<String> = text.lines().map(|line| line.to_string()).collect();
        let matches: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with(&format!("{field}=")))
            .map(|(index, _)| index)
            .collect();
        if matches.len() != 1 {
            return Err("template must contain exactly one generated field".to_string());
        }
        // URL-safe base64, including padding: official OAuth2 Proxy 32-byte method.
        let key = encode_base64_url(&random_bytes(32)?);
        lines[matches[0]] = format!("{field}={key}");
        let content = lines.join("\n") + "\n";
        validate_secret(&content, field)?;
        plans.push((target, content));
    }
    // All preflight checks above run before creating either file.
    for (target, content) in plans {
        #[cfg(target_os = "linux")]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        opts.custom_flags(O_NOFOLLOW);
        let mut file = opts
            .open(&target)
            .map_err(|error| error.to_string())?;
        file.write_all(content.as_bytes())
            .map_err(|error| error.to_string())?;
        file.flush().map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        let directory = target
            .parent()
            .and_then(|parent| parent.file_name())
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let name = target
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        messages.push(format!("CREATED: {directory}/{name}"));
    }
    Ok(messages)
}

fn random_bytes(count: usize) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0u8; count];
    File::open("/dev/urandom")
        .map_err(|error| error.to_string())?
        .read_exact(&mut buffer)
        .map_err(|error| error.to_string())?;
    Ok(buffer)
}

fn encode_base64_url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        result.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        result.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            result.push(ALPHABET[((value >> 6) & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(ALPHABET[(value & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}

// base64.b64decode(value, altchars=b"-_", validate=True) 相当。
fn decode_base64_url(value: &str) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for ch in value.chars() {
        let digit = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            _ => return None,
        };
        buffer = (buffer << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push((buffer >> bits) as u8);
        }
    }
    Some(result)
}
