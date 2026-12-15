#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

fn home() -> String { env::var("HOME").unwrap_or_default() }
fn read_trim(path: &str) -> String { fs::read_to_string(path).map(|s| s.replace('\n', "")).unwrap_or_default() }
fn jq_stdin(input: &str, args: &[&str]) -> String {
    let mut child = match Command::new("jq").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
        Ok(c) => c, Err(_) => return String::new(),
    };
    if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(input.as_bytes()); }
    child.wait_with_output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default()
}

fn main() {
    let home = home();
    let key = read_trim(&format!("{}/.config/cloudflare/api-token", home));
    let acct = read_trim(&format!("{}/.config/cloudflare/account-id", home));
    let base = format!("https://api.cloudflare.com/client/v4/accounts/{}", acct);
    let worker = "memory-mcp";
    let domain = "memory-mcp.example.invalid";
    let zone = "example.invalid";

    let script = env::args().next().unwrap_or_default();
    let script_dir = std::path::Path::new(&script).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| std::path::PathBuf::from("."));
    let src = script_dir.parent().map(|p| p.join("workers/memory-mcp/worker.js")).unwrap_or_else(|| std::path::PathBuf::from("workers/memory-mcp/worker.js")).display().to_string();

    let env_file = format!("{}/.config/cloudflare/memory-mcp.env", home);
    let mut memory_token = String::new();
    if std::path::Path::new(&env_file).is_file() {
        if let Ok(s) = fs::read_to_string(&env_file) {
            for line in s.lines() {
                let t = line.trim();
                if let Some(eq) = t.find('=') {
                    if &t[..eq] == "MEMORY_TOKEN" { memory_token = t[eq+1..].to_string(); }
                }
            }
        }
    }
    if memory_token.is_empty() {
        memory_token = Command::new("openssl").args(["rand","-hex","32"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        let content = format!("MEMORY_TOKEN={}\n", memory_token);
        let _ = fs::write(&env_file, content);
    }
    let _ = Command::new("chmod").args(["600",&env_file]).status();

    let zout = Command::new("curl").args(["-sS","-H",&format!("Authorization: Bearer {}",key),&format!("https://api.cloudflare.com/client/v4/zones?name={}",zone)]).output();
    let zbody = zout.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let zid = jq_stdin(&zbody, &["-r",".result[0].id // empty"]).trim().to_string();
    if zid.is_empty() { eprintln!("zone id unavailable"); std::process::exit(1); }

    let meta = Command::new("mktemp").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let f = fs::File::create(&meta).unwrap();
    let filter = r#"{main_module:"worker.js", compatibility_date:"2026-11-01", observability:{enabled:true, head_sampling_rate:1}, bindings:[{type:"durable_object_namespace", name:"MEMORY", class_name:"MemoryStore"},{type:"durable_object_namespace", name:"RATE_LIMITER", class_name:"RateLimiter"},{type:"secret_text", name:"MEMORY_TOKEN", text:$t}]}"#;
    let _ = Command::new("jq").args(["-n","--arg","t",&memory_token,filter]).stdout(f).status();
    let _ = Command::new("chmod").args(["600",&meta]).status();

    println!("== deploy {}", worker);
    let resp = Command::new("curl").args(["-sS","-X","PUT",&format!("{}/workers/scripts/{}",base,worker)]).arg("-H").arg(format!("Authorization: Bearer {}",key)).arg("-F").arg(format!("metadata=@{};type=application/json",meta)).arg("-F").arg(format!("worker.js=@{};filename=worker.js;type=application/javascript+module",src)).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let filtered = jq_stdin(&resp, &["-c","{success, errors}"]);
    if filtered.trim().is_empty() { let end = resp.len().min(300); print!("{}", &resp[..end]); } else { print!("{}", filtered); }
    let _ = fs::remove_file(&meta);

    println!("== custom domain");
    let jqdom = Command::new("jq").args(["-n","--arg","z",&zid,"--arg","h",domain,"--arg","s",worker,r#"{zone_id:$z, hostname:$h, service:$s, environment:"production"}"#]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let dom_resp = Command::new("curl").args(["-sS","-X","PUT",&format!("{}/workers/domains",base)]).arg("-H").arg(format!("Authorization: Bearer {}",key)).arg("-H").arg("Content-Type: application/json").arg("--data").arg(&jqdom).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let _ = jq_stdin(&dom_resp, &["-c","{success, errors, hostname: .result.hostname}"]);
}
