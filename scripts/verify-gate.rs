#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

// ゲートの回帰検証（loopback のみ・副作用なし）

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};

fn main() {
    let root = script_dir()
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let site = load_env(&root.join("site.env"));
    let public = site
        .get("PUBLIC_HOST")
        .cloned()
        .unwrap_or_else(|| "app.example.invalid".to_string());
    let id = site
        .get("ID_HOST")
        .cloned()
        .unwrap_or_else(|| "id.example.invalid".to_string());
    let code = site
        .get("CODE_HOST")
        .cloned()
        .unwrap_or_else(|| "code.example.invalid".to_string());
    let ha = site
        .get("HA_HOST")
        .cloned()
        .unwrap_or_else(|| "ha.example.invalid".to_string());
    let mut fail = false;

    println!("== ホスト検査（4 入口）");
    for port in ["18889", "14443", "14445", "14446"] {
        let response = curl_code(
            &["-H", "Host: attacker.invalid"],
            &format!("http://127.0.0.1:{port}/"),
        );
        if response == "400" {
            ok(&format!(":{port} 不正ホスト=400"));
        } else {
            ng(&format!(":{port} 不正ホスト={response}"), &mut fail);
        }
    }

    println!("== 認証リダイレクト");
    let location = curl_location(
        &["-H", &format!("Host: {public}")],
        "http://127.0.0.1:14445/",
    );
    if location.contains("/oauth2/sign_in") {
        ok("未認証 → sign_in");
    } else {
        ng(
            &format!("未認証 → {}", display_or_none(&location)),
            &mut fail,
        );
    }
    let location = curl_location(
        &["-H", &format!("Host: {public}")],
        "http://127.0.0.1:14445/deep/path",
    );
    let expected = format!("rd=https://{public}/deep/path");
    if location.contains(&expected) {
        ok("ディープリンク保持");
    } else {
        ng(
            &format!("ディープリンク先={}", display_or_none(&location)),
            &mut fail,
        );
    }

    println!("== 未認証許可パス");
    for path in [
        "/sw.js",
        "/manifest.webmanifest",
        "/icon-192.png",
        "/icon-maskable-512.png",
        "/apple-touch-icon.png",
        "/pwa/icon-512.png",
    ] {
        let response = curl_code(&[], &format!("https://{public}{path}"));
        if response == "200" {
            ok(&format!("{path}=200"));
        } else {
            ng(&format!("{path}={response} (期待 200)"), &mut fail);
        }
    }
    for path in ["/api/status", "/sessions", "/pwa/x.json", "/_assets/app.js"] {
        let response = curl_code(&[], &format!("https://{public}{path}"));
        if response == "302" {
            ok(&format!("{path}=302（要認証）"));
        } else {
            ng(&format!("{path}={response} (期待 302)"), &mut fail);
        }
    }

    println!("== ログアウト");
    let response = curl_code(
        &[
            "-H",
            &format!("Host: {public}"),
            "-H",
            "Sec-Fetch-Site: cross-site",
            "-H",
            "Sec-Fetch-Dest: image",
        ],
        "http://127.0.0.1:14445/logout",
    );
    if response == "403" {
        ok("画像経由の /logout=403");
    } else {
        ng(&format!("画像経由の /logout={response}"), &mut fail);
    }
    let response = curl_code(
        &[
            "-H",
            &format!("Host: {public}"),
            "-H",
            "Sec-Fetch-Site: cross-site",
            "-H",
            "Sec-Fetch-Dest: document",
        ],
        "http://127.0.0.1:14445/logout",
    );
    if response == "302" {
        ok("リンク経由の /logout=302");
    } else {
        ng(&format!("リンク経由の /logout={response}"), &mut fail);
    }
    let response = curl_code(
        &["-H", &format!("Host: {public}")],
        "http://127.0.0.1:14445/logged-out",
    );
    if response == "200" {
        ok("/logged-out=200");
    } else {
        ng(&format!("/logged-out={response}"), &mut fail);
    }

    println!("== ログアウト（code ホスト）");
    let response = curl_code(
        &[
            "-H",
            &format!("Host: {code}"),
            "-H",
            "Sec-Fetch-Site: cross-site",
            "-H",
            "Sec-Fetch-Dest: image",
        ],
        "http://127.0.0.1:14446/logout",
    );
    if response == "403" {
        ok("code 画像経由=403");
    } else {
        ng(&format!("code 画像経由={response}"), &mut fail);
    }
    let response = curl_code(
        &["-H", &format!("Host: {code}")],
        "http://127.0.0.1:14446/logged-out",
    );
    if response == "200" {
        ok("code /logged-out=200");
    } else {
        ng(&format!("code /logged-out={response}"), &mut fail);
    }
    let location = curl_location(
        &["-H", &format!("Host: {code}")],
        "http://127.0.0.1:14446/auth/connect/dummy",
    );
    let expected = format!("rd=https://{code}/auth/connect/dummy");
    if location.contains(&expected) {
        ok("code ペアリングパス保持");
    } else {
        ng(
            &format!("code パス先={}", display_or_none(&location)),
            &mut fail,
        );
    }

    println!("== CSRF クロスサイト POST");
    for (port, host) in [
        ("14445", public.as_str()),
        ("14446", code.as_str()),
        ("14447", ha.as_str()),
    ] {
        let response = curl_code(
            &[
                "-H",
                &format!("Host: {host}"),
                "-H",
                "Sec-Fetch-Site: cross-site",
                "-H",
                "Sec-Fetch-Dest: document",
                "-H",
                "Sec-Fetch-Mode: navigate",
                "-X",
                "POST",
                "-d",
                "csrf=1",
            ],
            &format!("http://127.0.0.1:{port}/"),
        );
        if response == "403" {
            ok(&format!(":{port} cross-site navigate POST=403"));
        } else {
            ng(
                &format!(":{port} cross-site navigate POST={response}"),
                &mut fail,
            );
        }

        let response = curl_code(
            &[
                "-H",
                &format!("Host: {host}"),
                "-H",
                "Origin: https://attacker.invalid",
                "-X",
                "POST",
                "-d",
                "csrf=1",
            ],
            &format!("http://127.0.0.1:{port}/"),
        );
        if response == "403" {
            ok(&format!(":{port} 外部 Origin の POST=403"));
        } else {
            ng(
                &format!(":{port} 外部 Origin の POST={response}"),
                &mut fail,
            );
        }
    }

    println!("== セキュリティヘッダ");
    let headers = curl_headers(
        &[
            "-H",
            &format!("Host: {public}"),
            "-H",
            "Host: attacker.invalid",
        ],
        "http://127.0.0.1:14445/",
    );
    let lower = headers.to_ascii_lowercase();
    if lower.contains("x-content-type-options: nosniff") {
        ok("400 に nosniff");
    } else {
        ng("400 に nosniff なし", &mut fail);
    }
    if lower.contains("strict-transport-security") {
        ok("400 に HSTS");
    } else {
        ng("400 に HSTS なし", &mut fail);
    }

    println!("== 公開エンドポイント");
    for (host, expected) in [(&public, "302"), (&id, "200"), (&code, "302")] {
        let response = curl_code(&[], &format!("https://{host}/"));
        if response == expected {
            ok(&format!("{host}={response}"));
        } else {
            ng(&format!("{host}={response} (期待 {expected})"), &mut fail);
        }
    }

    if !fail {
        println!("== RESULT: PASS ==");
    } else {
        println!("== RESULT: FAIL ==");
    }
    exit(if fail { 1 } else { 0 });
}

fn ok(message: &str) {
    println!("  OK   {message}");
}

fn ng(message: &str, fail: &mut bool) {
    println!("  NG   {message}");
    *fail = true;
}

fn display_or_none(value: &str) -> &str {
    if value.is_empty() {
        "none"
    } else {
        value
    }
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

// `. site.env` の最小再現（KEY=VALUE と export 接頭辞、引用符のみ対応）。
fn load_env(path: &Path) -> HashMap<String, String> {
    let mut values = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return values;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        if let Some((key, value)) = line.split_once('=') {
            let value = value
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            values.insert(key.trim().to_string(), value);
        }
    }
    values
}

fn curl_code(headers: &[&str], url: &str) -> String {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--noproxy",
        "*",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "4",
    ]);
    command.args(headers);
    command.arg(url);
    command.stderr(Stdio::null());
    command
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default()
}

fn curl_headers(headers: &[&str], url: &str) -> String {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--noproxy",
        "*",
        "-s",
        "-D-",
        "-o",
        "/dev/null",
        "--max-time",
        "4",
    ]);
    command.args(headers);
    command.arg(url);
    command.stderr(Stdio::null());
    command
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).to_string())
        .unwrap_or_default()
}

// grep -i '^location:' | tr -d '\r' | cut -d' ' -f2
fn curl_location(headers: &[&str], url: &str) -> String {
    let text = curl_headers(headers, url);
    for line in text.lines() {
        if line.to_ascii_lowercase().starts_with("location:") {
            let line = line.trim_end_matches('\r');
            return line.split(' ').nth(1).unwrap_or("").to_string();
        }
    }
    String::new()
}
