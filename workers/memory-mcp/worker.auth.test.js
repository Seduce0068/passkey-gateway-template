// Regression tests for worker auth guards.
// Run with: node --test workers/memory-mcp/worker.auth.test.js
// These tests mock Cloudflare Workers globals and never contact external services.

import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import test from "node:test";
import assert from "node:assert/strict";

import worker from "./worker.js";

const originalResponse = globalThis.Response;
const originalHeaders = globalThis.Headers;

globalThis.Response = class Response {
  constructor(body, init = {}) {
    this.body = body;
    this.status = init.status ?? 200;
    this.headers = new Headers(init.headers || {});
  }
  static json(body, init = {}) {
    return new this(JSON.stringify(body), {
      ...init,
      headers: { "Content-Type": "application/json", ...(init.headers || {}) },
    });
  }
  async json() {
    return JSON.parse(this.body);
  }
};

globalThis.Headers = class Headers {
  constructor(init = {}) {
    this.map = new Map(Object.entries(init));
  }
  get(name) {
    return this.map.get(String(name).toLowerCase()) ?? null;
  }
  set(name, value) {
    this.map.set(String(name).toLowerCase(), String(value));
  }
};

function request(url, headers = {}, method = "POST") {
  return {
    url,
    method,
    headers: {
      get: (name) => headers[name] ?? headers[String(name).toLowerCase()] ?? null,
    },
    json: async () => ({}),
    arrayBuffer: async () => new ArrayBuffer(0),
  };
}

const env = {
  MEMORY_TOKEN: "valid-token",
  MEMORY: { idFromName: () => "id", get: () => ({ fetch: async () => Response.json({ ok: true, result: {} }) }) },
  RATE_LIMITER: { idFromName: () => "id", get: () => ({ fetch: async () => Response.json({ allowed: true }) }) },
};

test("memory-mcp rejects undefined token binding", async () => {
  const res = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer undefined" }),
    { ...env, MEMORY_TOKEN: undefined },
  );
  assert.equal(res.status, 401);
});

test("memory-mcp rejects empty token binding", async () => {
  const res = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer " }),
    { ...env, MEMORY_TOKEN: "" },
  );
  assert.equal(res.status, 401);
});

test("memory-mcp rejects wrong token", async () => {
  const res = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer wrong" }),
    env,
  );
  assert.equal(res.status, 401);
});

test("memory-mcp accepts valid Bearer token", async () => {
  const res = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer valid-token" }),
    env,
  );
  assert.equal(res.status, 200);
});

test("memory-mcp returns JSON-RPC parse error on malformed JSON", async () => {
  const req = {
    ...request("https://example.test/mcp", { Authorization: "Bearer valid-token" }),
    json: async () => {
      throw new SyntaxError("Unexpected end of JSON input");
    },
  };
  const res = await worker.fetch(req, env);
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error.code, -32700);
});

test("memory-mcp returns invalid request error for non-object JSON-RPC message", async () => {
  const req = {
    ...request("https://example.test/mcp", { Authorization: "Bearer valid-token" }),
    json: async () => null,
  };
  const res = await worker.fetch(req, env);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.error.code, -32600);
});

test.after(() => {
  globalThis.Response = originalResponse;
  globalThis.Headers = originalHeaders;
});
