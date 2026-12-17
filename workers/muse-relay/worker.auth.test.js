// Regression tests for muse-relay token guards.
// Run with: node --test workers/muse-relay/worker.auth.test.js
// No network calls: read-only mode returns 405 before upstream fetch.

import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;

import worker from "./worker.js";

// Workers runtime provides crypto.subtle.timingSafeEqual; Node 22 does not.
Object.defineProperty(globalThis.crypto.subtle, "timingSafeEqual", {
  configurable: true,
  value: (a, b) => {
    const left = new Uint8Array(a);
    const right = new Uint8Array(b);
    if (left.length !== right.length) return false;
    let diff = 0;
    for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
    return diff === 0;
  },
});

function request(headers = {}, method = "POST", url = "https://example.test/api/test") {
  return {
    url,
    method,
    headers: { get: (name) => headers[name] ?? null },
    arrayBuffer: async () => new ArrayBuffer(0),
  };
}

const env = {
  RELAY_TOKEN: "valid-token",
  ALLOW_WRITE: "false",
  RATE_LIMITER: {
    idFromName: () => "id",
    get: () => ({
      fetch: async () => Response.json({ allowed: true }),
    }),
  },
  ACCESS_CLIENT_ID: "client",
  ACCESS_CLIENT_SECRET: "secret",
  HA_TOKEN: "ha-token",
};

test("muse-relay rejects undefined token binding", async () => {
  const res = await worker.fetch(
    request({ Authorization: "Bearer undefined" }),
    { ...env, RELAY_TOKEN: undefined },
  );
  assert.equal(res.status, 401);
});

test("muse-relay rejects empty token binding", async () => {
  const res = await worker.fetch(
    request({ Authorization: "Bearer " }),
    { ...env, RELAY_TOKEN: "" },
  );
  assert.equal(res.status, 401);
});

test("muse-relay rejects wrong token", async () => {
  const res = await worker.fetch(request({ Authorization: "Bearer wrong" }), env);
  assert.equal(res.status, 401);
});

test("muse-relay accepts valid token and enforces read-only mode", async () => {
  const res = await worker.fetch(request({ Authorization: "Bearer valid-token" }), env);
  assert.equal(res.status, 405);
});

test("muse-relay rejects encoded traversal and backslash paths", async () => {
  const escaped = await worker.fetch(
    request({ Authorization: "Bearer valid-token" }, "GET", "https://example.test/api/%2e%2e/config"),
    env,
  );
  assert.ok(escaped.status === 400 || escaped.status === 404, `expected 400/404, got ${escaped.status}`);

  for (const badPath of [
    "https://example.test/api/states%2f..%2fconfig",
    "https://example.test/api/states%5csecret",
    "https://example.test/api/%zz",
    "https://example.test/api/states/%2e%2e%2fsecret",
  ]) {
    const res = await worker.fetch(
      request({ Authorization: "Bearer valid-token" }, "GET", badPath),
      env,
    );
    assert.equal(res.status, 400, `expected 400 for ${badPath}`);
  }
});
