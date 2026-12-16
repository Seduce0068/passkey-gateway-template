#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

//! Regression tests using only disposable credential directories.
//! Rust port of scripts/test_staging_env.py.
//!
//! The implementation under test (staging_env.py) is not in this port's write
//! scope, so the harness drives it as a subprocess exactly as the CLI does and
//! asserts the same observable behaviour: exit status, refusal message, file
//! modes, bytes, and that no generated secret is ever printed.

use std::env;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn project_root() -> PathBuf {
    let script = env::args().next().unwrap_or_default();
    let path = PathBuf::from(script);
    let absolute = if path.is_absolute() {
        path
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path)
    };
    absolute
        .canonicalize()
        .unwrap_or(absolute)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn unique_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("test-env-{}-{}", std::process::id(), nanos)
}

/// One disposable ``<repo>/.tmp/test-env-*`` directory, mirroring setUp/tearDown.
struct Fixture {
    base: PathBuf,
    temp_parent: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self, String> {
        let base = project_root();
        let temp_parent = base.join(".tmp");
        fs::create_dir_all(&temp_parent).map_err(|e| e.to_string())?;
        set_mode(&temp_parent, 0o700)?;
        let root = temp_parent.join(unique_name());
        fs::create_dir(&root).map_err(|e| e.to_string())?;
        set_mode(&root, 0o700)?;
        for (folder, filename) in [
            ("register", "pocket-id.env.example"),
            ("trial/oauth2-proxy", "oauth2-proxy.env.example"),
        ] {
            let directory = root.join(folder);
            fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
            set_mode(&directory, 0o700)?;
            fs::copy(base.join(folder).join(filename), directory.join(filename))
                .map_err(|e| e.to_string())?;
        }
        Ok(Fixture {
            base,
            temp_parent,
            root,
        })
    }

    fn pocket(&self) -> PathBuf {
        self.root.join("register").join("pocket-id.env")
    }

    fn proxy(&self) -> PathBuf {
        self.root.join("trial/oauth2-proxy").join("oauth2-proxy.env")
    }

    fn prepare(&self) -> Output {
        Command::new("python3")
            .arg(self.base.join("scripts").join("staging_env.py"))
            .arg("--root")
            .arg(&self.root)
            .output()
            .expect("run staging_env.py")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Only delete this test's verified, uniquely-created directory.
        let expected_parent = match self.temp_parent.canonicalize() {
            Ok(p) => p,
            Err(_) => return,
        };
        let actual = match self.root.canonicalize() {
            Ok(p) => p,
            Err(_) => return,
        };
        let name = actual
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if actual.parent() != Some(expected_parent.as_path())
            || !name.starts_with("test-env-")
            || self.root.is_symlink()
        {
            eprintln!("refusing cleanup outside the verified test directory");
            return;
        }
        let _ = fs::remove_dir_all(&actual);
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    let mut perms = fs::metadata(path).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).map_err(|e| e.to_string())
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat").permissions().mode() & 0o7777
}

fn check(condition: bool, message: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn expect_success(output: &Output) -> Result<(), String> {
    check(
        output.status.code() == Some(0),
        format!("expected exit 0, got {:?}: {}", output.status.code(), stderr(output)),
    )
}

fn expect_unsafe(output: &Output) -> Result<(), String> {
    check(
        output.status.code() == Some(1),
        format!("expected refusal exit 1, got {:?}", output.status.code()),
    )?;
    check(
        stderr(output).starts_with("Refused credential generation:"),
        format!("unexpected refusal message: {}", stderr(output)),
    )
}

fn values(content: &str) -> Result<Vec<(String, String)>, String> {
    let mut result: Vec<(String, String)> = Vec::new();
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| "invalid credential file format".to_string())?;
        if result.iter().any(|(existing, _)| existing == name) {
            return Err("duplicate credential field".to_string());
        }
        result.push((name.to_string(), value.to_string()));
    }
    Ok(result)
}

fn value(content: &str, field: &str) -> Result<String, String> {
    Ok(values(content)?
        .into_iter()
        .find(|(name, _)| name == field)
        .map(|(_, value)| value)
        .unwrap_or_default())
}

fn base64_urlsafe_decode(text: &str) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    Some(output)
}

fn test_generation_mode_and_key_length() -> Result<(), String> {
    let fixture = Fixture::new()?;
    expect_success(&fixture.prepare())?;
    for path in [fixture.pocket(), fixture.proxy()] {
        check(mode(&path) == 0o600, format!("{} must be mode 0600", path.display()))?;
    }
    let proxy = fs::read_to_string(fixture.proxy()).map_err(|e| e.to_string())?;
    let key = value(&proxy, "OAUTH2_PROXY_COOKIE_SECRET")?;
    let decoded = base64_urlsafe_decode(&key).ok_or("cookie secret is not URL-safe base64")?;
    check(decoded.len() == 32, format!("expected 32 decoded bytes, got {}", decoded.len()))
}

fn test_repeated_runs_preserve_all_bytes() -> Result<(), String> {
    let fixture = Fixture::new()?;
    expect_success(&fixture.prepare())?;
    let before = [
        fs::read(fixture.pocket()).map_err(|e| e.to_string())?,
        fs::read(fixture.proxy()).map_err(|e| e.to_string())?,
    ];
    expect_success(&fixture.prepare())?;
    let after = [
        fs::read(fixture.pocket()).map_err(|e| e.to_string())?,
        fs::read(fixture.proxy()).map_err(|e| e.to_string())?,
    ];
    check(before == after, "repeated runs must preserve every byte")
}

fn test_empty_key_file_is_not_regenerated() -> Result<(), String> {
    let fixture = Fixture::new()?;
    fs::write(fixture.pocket(), b"").map_err(|e| e.to_string())?;
    set_mode(&fixture.pocket(), 0o600)?;
    expect_unsafe(&fixture.prepare())?;
    check(
        fs::metadata(fixture.pocket()).map_err(|e| e.to_string())?.len() == 0,
        "empty credential must be left untouched",
    )?;
    check(!fixture.proxy().exists(), "proxy credential must not be created")
}

fn test_missing_key_with_database_refuses_before_any_creation() -> Result<(), String> {
    let fixture = Fixture::new()?;
    let data = fixture.root.join("data").join("pocket-id");
    fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    fs::write(data.join("pocket-id.db"), b"not-a-real-database").map_err(|e| e.to_string())?;
    expect_unsafe(&fixture.prepare())?;
    check(!fixture.pocket().exists(), "pocket-id credential must not be created")?;
    check(!fixture.proxy().exists(), "oauth2-proxy credential must not be created")
}

fn test_symlink_secret_cannot_overwrite_other_file() -> Result<(), String> {
    let fixture = Fixture::new()?;
    let victim = fixture.root.join("victim");
    fs::write(&victim, b"unchanged").map_err(|e| e.to_string())?;
    symlink(&victim, fixture.pocket()).map_err(|e| e.to_string())?;
    expect_unsafe(&fixture.prepare())?;
    check(
        fs::read(&victim).map_err(|e| e.to_string())? == b"unchanged",
        "symlink target must stay unchanged",
    )?;
    check(!fixture.proxy().exists(), "proxy credential must not be created")
}

fn test_parent_symlink_is_rejected() -> Result<(), String> {
    let fixture = Fixture::new()?;
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).map_err(|e| e.to_string())?;
    fs::remove_dir_all(fixture.root.join("register")).map_err(|e| e.to_string())?;
    symlink(&outside, fixture.root.join("register")).map_err(|e| e.to_string())?;
    expect_unsafe(&fixture.prepare())?;
    let entries = fs::read_dir(&outside)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    check(entries.is_empty(), "nothing may be written through the parent symlink")
}

fn test_unsafe_permissions_do_not_trigger_rotation() -> Result<(), String> {
    let fixture = Fixture::new()?;
    expect_success(&fixture.prepare())?;
    let original = fs::read(fixture.pocket()).map_err(|e| e.to_string())?;
    set_mode(&fixture.pocket(), 0o644)?;
    expect_unsafe(&fixture.prepare())?;
    check(
        fs::read(fixture.pocket()).map_err(|e| e.to_string())? == original,
        "unsafe permissions must not rotate the credential",
    )
}

fn test_no_secret_is_printed() -> Result<(), String> {
    let fixture = Fixture::new()?;
    let first = fixture.prepare();
    expect_success(&first)?;
    let second = fixture.prepare();
    expect_success(&second)?;
    let mut captured = String::new();
    for output in [&first, &second] {
        captured.push_str(&String::from_utf8_lossy(&output.stdout));
        captured.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let pocket = fs::read_to_string(fixture.pocket()).map_err(|e| e.to_string())?;
    let proxy = fs::read_to_string(fixture.proxy()).map_err(|e| e.to_string())?;
    for secret in [
        value(&pocket, "ENCRYPTION_KEY")?,
        value(&proxy, "OAUTH2_PROXY_COOKIE_SECRET")?,
    ] {
        check(
            !captured.contains(&secret),
            "generated secret must never be printed",
        )?;
    }
    Ok(())
}

fn main() {
    let tests: [(&str, fn() -> Result<(), String>); 8] = [
        (
            "test_generation_mode_and_key_length",
            test_generation_mode_and_key_length,
        ),
        (
            "test_repeated_runs_preserve_all_bytes",
            test_repeated_runs_preserve_all_bytes,
        ),
        (
            "test_empty_key_file_is_not_regenerated",
            test_empty_key_file_is_not_regenerated,
        ),
        (
            "test_missing_key_with_database_refuses_before_any_creation",
            test_missing_key_with_database_refuses_before_any_creation,
        ),
        (
            "test_symlink_secret_cannot_overwrite_other_file",
            test_symlink_secret_cannot_overwrite_other_file,
        ),
        ("test_parent_symlink_is_rejected", test_parent_symlink_is_rejected),
        (
            "test_unsafe_permissions_do_not_trigger_rotation",
            test_unsafe_permissions_do_not_trigger_rotation,
        ),
        ("test_no_secret_is_printed", test_no_secret_is_printed),
    ];
    let start = std::time::Instant::now();
    let mut failures = 0usize;
    for (name, test) in tests {
        print!("{name} ... ");
        match test() {
            Ok(()) => println!("ok"),
            Err(message) => {
                failures += 1;
                println!("FAIL\n\n{message}");
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!("\n----------------------------------------------------------------------");
    println!("Ran {} tests in {elapsed:.3}s", tests.len());
    if failures == 0 {
        println!("\nOK");
    } else {
        println!("\nFAILED (failures={failures})");
        std::process::exit(1);
    }
}
