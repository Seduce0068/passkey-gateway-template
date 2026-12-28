#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

#[path = "deploy_common.rs"]
mod deploy_common;

use deploy_common::{
    deploy_worker_and_domain, ensure_env_file_0600, ensure_or_generate_secret, home_dir,
    load_cloudflare_creds, load_env_file, repo_root, WorkerBinding,
};

fn run() -> Result<(), String> {
    let home = home_dir();
    let (api_token, acct) = load_cloudflare_creds(&home)?;

    let env_file = home.join(".config/cloudflare/memory-mcp.env");
    ensure_env_file_0600(&env_file)?;
    let env_map = load_env_file(&env_file);
    let memory_token = ensure_or_generate_secret("MEMORY_TOKEN", &env_file, &env_map, 32)?;

    let bindings = vec![
        WorkerBinding::DurableObject {
            name: "MEMORY".to_string(),
            class_name: "MemoryStore".to_string(),
        },
        WorkerBinding::DurableObject {
            name: "RATE_LIMITER".to_string(),
            class_name: "RateLimiter".to_string(),
        },
        WorkerBinding::SecretText {
            name: "MEMORY_TOKEN".to_string(),
            text: memory_token,
        },
    ];

    let worker_src = repo_root().join("workers/memory-mcp/worker.js");
    deploy_worker_and_domain(
        &api_token,
        &acct,
        "memory-mcp",
        "memory-mcp.example.invalid",
        "example.invalid",
        &worker_src,
        &bindings,
        false,
        false,
    )
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}
