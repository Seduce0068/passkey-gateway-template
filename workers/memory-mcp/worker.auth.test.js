// Regression tests for worker auth guards.
// Run with: node --test workers/memory-mcp/worker.auth.test.js
// These tests mock Cloudflare Workers globals and never contact external services.

import { webcrypto } from "node:crypto";
import test from "node:test";
import assert from "node:assert/strict";

globalThis.crypto ??= webcrypto;

import worker, { MemoryStore, RateLimiter } from "./worker.js";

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
    this.map = new Map(Object.entries(init).map(([k, v]) => [String(k).toLowerCase(), String(v)]));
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


test("memory-mcp returns 400 JSON-RPC parse error on invalid JSON and invalid request on empty batch", async () => {
  const badJsonReq = {
    url: "https://example.test/mcp",
    method: "POST",
    headers: { get: (name) => (String(name).toLowerCase() === "authorization" ? "Bearer valid-token" : null) },
    json: async () => {
      throw new SyntaxError("Unexpected token");
    },
    arrayBuffer: async () => new ArrayBuffer(0),
  };
  const badJsonRes = await worker.fetch(badJsonReq, env);
  assert.equal(badJsonRes.status, 400);
  const badJsonBody = await badJsonRes.json();
  assert.equal(badJsonBody.error?.code, -32700);

  const emptyBatchReq = {
    url: "https://example.test/mcp",
    method: "POST",
    headers: { get: (name) => (String(name).toLowerCase() === "authorization" ? "Bearer valid-token" : null) },
    json: async () => [],
    arrayBuffer: async () => new ArrayBuffer(0),
  };
  const emptyBatchRes = await worker.fetch(emptyBatchReq, env);
  assert.equal(emptyBatchRes.status, 400);
  const emptyBatchBody = await emptyBatchRes.json();
  assert.equal(emptyBatchBody.error?.code, -32600);
});

test("MemoryStore skips storage.put on read-only ops and persists on write ops", async () => {
  let putCalls = 0;
  let stored = { entities: [], relations: [] };
  const store = new MemoryStore({
    storage: {
      get: async () => stored,
      put: async (_key, value) => {
        putCalls += 1;
        stored = value;
      },
    },
  });

  const readRes = await store.fetch({ json: async () => ({ op: "read_graph", args: {} }) });
  assert.equal(readRes.status, 200);
  assert.equal(putCalls, 0);

  const writeRes = await store.fetch({
    json: async () => ({
      op: "create_entities",
      args: { entities: [{ name: "n1", entityType: "note", observations: ["hi"] }] },
    }),
  });
  assert.equal(writeRes.status, 200);
  assert.equal(putCalls, 1);
});

test("memory-mcp sets Cache-Control: no-store on auth errors and JSON-RPC responses", async () => {
  const unauthRes = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer wrong" }),
    env,
  );
  assert.equal(unauthRes.status, 401);
  assert.equal(unauthRes.headers.get("cache-control"), "no-store");

  const okRes = await worker.fetch(
    request("https://example.test/mcp", { Authorization: "Bearer valid-token" }),
    env,
  );
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get("cache-control"), "no-store");
});

test("MemoryStore and RateLimiter serialize concurrent calls without lost writes or TOCTOU bypass", async () => {
  let graph = { entities: [], relations: [] };
  const store = new MemoryStore({
    storage: {
      get: async () => {
        await new Promise((r) => setTimeout(r, 10));
        return structuredClone(graph);
      },
      put: async (_k, v) => {
        graph = structuredClone(v);
      },
    },
  });

  await Promise.all([
    store.fetch({ json: async () => ({ op: "create_entities", args: { entities: [{ name: "a", entityType: "t", observations: ["1"] }] } }) }),
    store.fetch({ json: async () => ({ op: "create_entities", args: { entities: [{ name: "b", entityType: "t", observations: ["2"] }] } }) }),
  ]);
  assert.deepEqual(graph.entities.map((e) => e.name).sort(), ["a", "b"]);

  let rec;
  const limiter = new RateLimiter({
    storage: {
      get: async () => {
        await new Promise((r) => setTimeout(r, 10));
        return rec;
      },
      put: async (_k, v) => {
        rec = v;
      },
    },
  });
  const [r1, r2] = await Promise.all([
    limiter.fetch({ url: "https://rate/check?limit=1&window=60000" }),
    limiter.fetch({ url: "https://rate/check?limit=1&window=60000" }),
  ]);
  assert.deepEqual([(await r1.json()).allowed, (await r2.json()).allowed].sort(), [false, true]);

  const bad = await limiter.fetch({ url: "https://rate/check?limit=0&window=10000" });
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).allowed, false);
});

test.after(() => {
  globalThis.Response = originalResponse;
  globalThis.Headers = originalHeaders;
});
