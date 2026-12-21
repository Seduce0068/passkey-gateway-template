#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

fn main() {
    let mut args: Vec<String> = env::args().collect();
    let script = args.remove(0);
    let script_dir = PathBuf::from(&script)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let staging = script_dir.join("staging_env.rs");

    let status: ExitStatus = match Command::new("rust-script")
        .arg(&staging)
        .args(&args)
        .status()
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("gen-staging-env: {}", e);
            std::process::exit(1);
        }
    };
    std::process::exit(status.code().unwrap_or(1));
}