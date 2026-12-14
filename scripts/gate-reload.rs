#!/usr/bin/env rust-script
#![forbid(unsafe_code)]
// 入口 Caddy / ゲート Caddy の設定を「コンテナを作り直さずに」反映する。
//
// 背景: 2026-12-02 22:39 JST、Caddyfile 変更を compose up -d で反映した際に
// コンテナが数秒停止し、cloudflared が 127.0.0.1:14445 へ接続できず Cloudflare 502 になった。
// Caddy の admin unix socket + reload なら、待受を維持したまま設定だけを差し替えられる。
//
// 使い方:
//   scripts/gate-reload.sh          # 入口 Caddy のみ
//   scripts/gate-reload.sh --all    # 入口 + ゲート Caddy
//   scripts/gate-reload.sh --check  # 検証だけ（reload しない）
//
// 終了コード: 0 成功 / 1 検証・reload・疎通の失敗 / 3 admin socket 未提供（再起動が必要）
// 元: gate-reload.sh

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const SOCKET: &str = "/tmp/caddy-admin.sock";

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

fn run_stdout(cmd: &str, args: &[&str]) -> String {
    match Command::new(cmd).args(args).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => String::new(),
    }
}

fn say(label: &str, message: &str) {
    println!("{:<12} {}", label, message);
}

fn container_id(compose: &[String]) -> String {
    // 稼働中のコンテナ ID を compose から引く（停止中なら空）
    let mut args: Vec<&str> = compose.iter().map(String::as_str).collect();
    args.extend(["ps", "-q", "--status", "running"]);
    run_stdout("docker", &args).lines().next().unwrap_or("").to_string()
}

fn validate(container: &str) -> bool {
    Command::new("docker")
        .args(["exec", container, "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn has_admin(container: &str) -> bool {
    // admin socket が無い＝admin off で起動している。reload は不可能なので再起動が要る。
    Command::new("docker")
        .args(["exec", container, "test", "-S", SOCKET])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn reload(container: &str) -> bool {
    Command::new("docker")
        .args([
            "exec",
            container,
            "caddy",
            "reload",
            "--config",
            "/etc/caddy/Caddyfile",
            "--adapter",
            "caddyfile",
            "--address",
            &format!("unix/{}", SOCKET),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn http_code(url: &str) -> String {
    run_stdout(
        "curl",
        &["-q", "--noproxy", "*", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "2", url],
    )
    .trim()
    .to_string()
}

fn reload_one(label: &str, container: &str, health: &str, mode: &str) -> i32 {
    if container.is_empty() {
        say(label, "SKIP (not running)");
        return 0;
    }
    if !validate(container) {
        say(label, "FAIL (Caddyfile invalid)");
        return 1;
    }
    if !has_admin(container) {
        say(label, "NEEDS RESTART (admin socket missing)");
        return 3;
    }
    if mode == "check" {
        say(label, "OK (valid, reloadable)");
        return 0;
    }
    if !reload(container) {
        say(label, "FAIL (reload rejected)");
        return 1;
    }
    // reload 直後の反映確認（最大 5 秒）
    let mut code = String::new();
    for _ in 0..5 {
        code = http_code(health);
        if code == "200" {
            say(label, &format!("OK (reloaded, {} 200)", health));
            return 0;
        }
        thread::sleep(Duration::from_secs(1));
    }
    say(
        label,
        &format!("FAIL (health {} after reload)", if code.is_empty() { "000" } else { &code }),
    );
    1
}

fn main() {
    let root = script_root().to_string_lossy().into_owned();
    let args: Vec<String> = env::args().collect();
    let first = args.get(1).map(String::as_str).unwrap_or("");
    let mode = if first == "--all" {
        "all"
    } else if first == "--check" {
        "check"
    } else {
        "login"
    };

    let compose_login: Vec<String> = vec![
        "compose".into(),
        "-p".into(),
        "dsh-passkey-login".into(),
        "--project-directory".into(),
        format!("{}/login-entry", root),
        "-f".into(),
        format!("{}/login-entry/compose.login.yaml", root),
    ];
    let compose_gate: Vec<String> = vec![
        "compose".into(),
        "-p".into(),
        "dsh-passkey-trial".into(),
        "--project-directory".into(),
        format!("{}/trial", root),
        "-f".into(),
        format!("{}/trial/compose.trial.yaml", root),
        "-f".into(),
        format!("{}/trial/compose.trial.override.yaml", root),
    ];

    let mut fail = 0;
    let login_id = container_id(&compose_login);
    let rc = reload_one("entry caddy", &login_id, "http://127.0.0.1:14490/__health", mode);
    if rc != 0 {
        fail = rc;
    }

    if mode == "all" {
        let gate_id = container_id(&compose_gate);
        let rc = reload_one("gate caddy", &gate_id, "http://127.0.0.1:14491/__health", mode);
        if rc != 0 {
            fail = rc;
        }
    }

    if fail == 3 {
        say("result", "restart required (compose up -d) to enable the admin socket");
        std::process::exit(3);
    }
    if fail == 0 {
        say("result", "OK");
    }
    std::process::exit(fail);
}
