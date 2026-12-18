// Regression tests for fail-closed env JSON parsing and constant-time auth checks.
// Run with: node --test workers/mcp-gateway/worker.env-parse.test.js

import { webcrypto } from "node:crypto";
globalThis.crypto ??= webcrypto;

import test from "node:test";
import assert from "node:assert/strict";
import mcpGateway from "./worker.js";
import memoryMcp from "../memory-mcp/worker.js";

function allowAllLimiter() {
  return {
    idFromName: (name) => name,
    get: () => ({ fetch: async () => Response.json({ allowed: true }) }),
  };
}

test("mcp-gateway /cli/call fails closed when ALLOWED_TOOLS is malformed JSON", async () => {
  const env = {
    CLI_TOKEN: "cli-secret-token",
    ALLOWED_TOOLS: "{not-valid-json",
    UPSTREAM_HEADERS: "{}",
    RATE_LIMITER: allowAllLimiter(),
  };
  const req = new Request("https://gw.example/cli/call", {
    method: "POST",
    headers: { Authorization: "Bearer cli-secret-token", "Content-Type": "application/json" },
    body: JSON.stringify({ name: "pc.system_status", arguments: {} }),
  });
  const res = await mcpGateway.fetch(req, env);
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error, "tool not allowed");
});

test("mcp-gateway /cli/tools returns 502 cleanly when UPSTREAM_HEADERS is malformed JSON", async () => {
  const env = {
    CLI_TOKEN: "cli-secret-token",
    ALLOWED_TOOLS: JSON.stringify(["pc.system_status"]),
    UPSTREAM_HEADERS: "[not-an-object]",
    RATE_LIMITER: allowAllLimiter(),
  };
  const req = new Request("https://gw.example/cli/tools", {
    method: "GET",
    headers: { Authorization: "Bearer cli-secret-token" },
  });
  const res = await mcpGateway.fetch(req, env);
  assert.equal(res.status, 502);
});

test("memory-mcp rejects mismatched-length and empty tokens with SHA-256 timing-safe comparison", async () => {
  const env = {
    MEMORY_TOKEN: "super-secret-memory-token",
    RATE_LIMITER: allowAllLimiter(),
  };
  for (const headerVal of ["", "Bearer ", "Bearer short", "Bearer super-secret-memory-token-extra"]) {
    const req = new Request("https://mem.example/mcp", {
      method: "POST",
      headers: headerVal ? { Authorization: headerVal } : {},
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    const res = await memoryMcp.fetch(req, env);
    assert.equal(res.status, 401);
  }
});
