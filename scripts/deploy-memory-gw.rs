#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

#[path = "deploy_common.rs"]
mod deploy_common;

use deploy_common::{
    deploy_mcp_gateway, ensure_env_file_0600, ensure_or_generate_secret, home_dir,
    json_string_object, load_env_file, resolve_var, McpGatewaySpec,
};

fn run() -> Result<(), String> {
    let home = home_dir();
    let mem_env = home.join(".config/cloudflare/memory-mcp.env");
    let gw_env = home.join(".config/cloudflare/memory-gw.env");

    let mem_map = load_env_file(&mem_env);
    let memory_token = resolve_var("MEMORY_TOKEN", &[&mem_map]);
    if memory_token.is_empty() {
        return Err("MEMORY_TOKEN missing".to_string());
    }

    ensure_env_file_0600(&gw_env)?;
    let gw_map = load_env_file(&gw_env);
    let approval_code = ensure_or_generate_secret("APPROVAL_CODE", &gw_env, &gw_map, 6)?;
    let token_secret = ensure_or_generate_secret("TOKEN_SECRET", &gw_env, &gw_map, 32)?;

    let cli_token = resolve_var("CLI_TOKEN", &[&gw_map]);
    let m2m_client_jwks = resolve_var("M2M_CLIENT_JWKS", &[&gw_map]);
    let token_version = resolve_var("TOKEN_VERSION", &[&gw_map]);
    let allowed_redirect_origins = resolve_var("ALLOWED_REDIRECT_ORIGINS", &[&gw_map]);
    let allow_empty_redirect_origins =
        resolve_var("ALLOW_EMPTY_REDIRECT_ORIGINS", &[&gw_map]) == "1";
    let upstream_service_name = resolve_var("UPSTREAM_SERVICE_NAME", &[&gw_map]);
    let upstream_service_env = resolve_var("UPSTREAM_SERVICE_ENV", &[&gw_map]);

    let tools = r#"["create_entities","create_relations","add_observations","delete_entities","delete_observations","delete_relations","read_graph","search_nodes","open_nodes"]"#;
    let bearer = format!("Bearer {}", memory_token);
    let headers = json_string_object(&[("Authorization", &bearer)]);

    deploy_mcp_gateway(McpGatewaySpec {
        worker: "memory-gw",
        domain: "memory-gw.example.invalid",
        zone: "example.invalid",
        upstream_url: "https://memory-mcp.example.invalid/mcp",
        upstream_headers_json: headers,
        allowed_tools_json: tools,
        env_file: &gw_env,
        approval_code,
        token_secret,
        cli_token,
        m2m_client_jwks,
        token_version,
        allowed_redirect_origins,
        allow_empty_redirect_origins,
        upstream_service_name,
        upstream_service_env,
        ipv4_only: false,
    })
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{}", e);
        std::process::exit(1);
    }
}
