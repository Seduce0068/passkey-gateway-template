#!/usr/bin/env rust-script
#![forbid(unsafe_code)]
// DSHパスキーゲート一式を「正しい順序」で起動する。
// 起動順: Pocket ID(register) → 入口Caddy(login) → 試用/本番ゲート(trial)
// 失敗しても既存のDSH(:3080/:3081)には触れない。
// 元: start-gate-stack.sh

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn script_root() -> PathBuf {
    let arg0 = env::args_os().next().unwrap_or_default();
    let path = PathBuf::from(arg0);
    let absolute = if path.is_absolute() {
        path
    } else {
        env::current_dir().unwrap_or_default().join(path)
    };
    let parent = absolute.parent().map(Path::to_path_buf).unwrap_or_default();
    fs::canonicalize(parent.join("..")).unwrap_or(parent)
}

fn run_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn wait_docker() -> bool {
    for _ in 0..60 {
        if run_ok("docker", &["info"]) {
            return true;
        }
        thread::sleep(Duration::from_secs(2));
    }
    false
}

fn wait_http(url: &str) -> bool {
    for _ in 0..60 {
        if run_ok("curl", &["-q", "--noproxy", "*", "-fsS", "--max-time", "2", url]) {
            return true;
        }
        thread::sleep(Duration::from_secs(2));
    }
    false
}

// compose up を数回再試行する（一時的なDocker/Pocket ID遅延に耐える）
fn retry_up(compose_args: &[&str]) -> bool {
    for _ in 0..3 {
        let mut args: Vec<&str> = compose_args.to_vec();
        args.extend(["up", "-d"]);
        if run_ok("docker", &args) {
            return true;
        }
        thread::sleep(Duration::from_secs(5));
    }
    false
}

fn main() {
    let root = script_root().to_string_lossy().into_owned();

    if !wait_docker() {
        std::process::exit(1);
    }

    // 1. 本人確認サービス（Pocket ID）
    if !retry_up(&[
        "compose",
        "-p",
        "dsh-passkey-register",
        "--project-directory",
        &format!("{}/register", root),
        "-f",
        &format!("{}/register/compose.register.yaml", root),
    ]) {
        std::process::exit(1);
    }
    if !wait_http("http://127.0.0.1:14111/.well-known/openid-configuration") {
        std::process::exit(1);
    }

    // 2. :8443 と :8445 の入口Caddy
    if !retry_up(&[
        "compose",
        "-p",
        "dsh-passkey-login",
        "--project-directory",
        &format!("{}/login-entry", root),
        "-f",
        &format!("{}/login-entry/compose.login.yaml", root),
    ]) {
        std::process::exit(1);
    }

    // 3. 認証ゲート（oauth2-proxy 2台 + 内部Caddy）
    if !retry_up(&[
        "compose",
        "-p",
        "dsh-passkey-trial",
        "--project-directory",
        &format!("{}/trial", root),
        "-f",
        &format!("{}/trial/compose.trial.yaml", root),
        "-f",
        &format!("{}/trial/compose.trial.override.yaml", root),
    ]) {
        std::process::exit(1);
    }

    // 14181 (oauth2-proxy) と 14491/__health (ゲート Caddy) は trial compose が起動する。
    // 待機を up より前に置くと初回起動が必ず失敗するため、ここで待つ。
    if !wait_http("http://127.0.0.1:14181/ping") {
        eprintln!("error: oauth2-proxy が応答しません: http://127.0.0.1:14181/ping");
        std::process::exit(1);
    }
    if !wait_http("http://127.0.0.1:14491/__health") {
        eprintln!("error: ゲート Caddy が healthy になりません: http://127.0.0.1:14491/__health");
        std::process::exit(1);
    }

    // 4. Caddyfile だけを変更した場合は、コンテナを作り直さずに reload で反映する。
    //    作り直すと数秒間 14443/14445/14446 が接続拒否になり、Cloudflare 502 になる。
    let reload = Command::new(format!("{}/scripts/gate-reload.sh", root))
        .arg("--all")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let reload_ok = reload.as_ref().map(|s| s.success()).unwrap_or(false);
    if reload_ok {
        println!("caddy reload:      OK");
    } else {
        let rc = match reload {
            Ok(status) => status.code().unwrap_or(1),
            Err(_) => 127,
        };
        eprintln!(
            "caddy reload:      skipped (rc={}; 稼働中はコンテナ起動時の設定のまま)",
            rc
        );
    }

    // 5. 起動後の確認（ログに出すだけ。失敗してもDSHは無傷）
    print_curl_code("register /setup: ", "http://127.0.0.1:14443/setup");
    print_curl_code("agent gate:      ", "http://127.0.0.1:14445/");
}

fn print_curl_code(label: &str, url: &str) {
    let format = format!("{}{{http_code}}\\n", label);
    let out = Command::new("curl")
        .args(["-q", "--noproxy", "*", "-s", "-o", "/dev/null", "-w", &format, "--max-time", "5", url])
        .output();
    if let Ok(out) = out {
        print!("{}", String::from_utf8_lossy(&out.stdout));
    }
}
