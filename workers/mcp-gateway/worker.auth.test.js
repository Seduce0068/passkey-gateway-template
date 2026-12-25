import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import test from "node:test";
import assert from "node:assert/strict";
import worker, { RateLimiter, upstreamTimeoutMsForBody } from "./worker.js";

function allowAllLimiter() {
  return {
    idFromName: (name) => name,
    get: () => ({
      fetch: async () => Response.json({ allowed: true }),
    }),
  };
}

function makeEnv(overrides = {}) {
  return {
    UPSTREAM_URL: "http://127.0.0.1:18790/mcp",
    UPSTREAM_HEADERS: JSON.stringify({ "X-Bridge-Token": "bridge-test-tok" }),
    ALLOWED_TOOLS: JSON.stringify(["pc.system_status", "pc.dsh_run_status"]),
    APPROVAL_CODE: "approve-123",
    TOKEN_SECRET: "unit-test-hmac-secret-0123456789",
    RATE_LIMITER: allowAllLimiter(),
    ALLOWED_REDIRECT_ORIGINS: "https://client.example",
    ...overrides,
  };
}

async function signTestToken(secret, payload) {
  const enc = new TextEncoder();
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = Buffer.from(await crypto.subtle.sign("HMAC", key, enc.encode(body))).toString("base64url");
  return `${body}.${sig}`;
}

async function generateEs256KeyPair(kid = "vm-key-1", sub = "gemini-task-vm") {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicJwk: { ...pubJwk, kid, sub },
  };
}

async function signEs256Jwt(privateKey, header, payload) {
  const enc = new TextEncoder();
  const hdr = Buffer.from(JSON.stringify(header)).toString("base64url");
  const pay = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, enc.encode(`${hdr}.${pay}`));
  return `${hdr}.${pay}.${Buffer.from(sig).toString("base64url")}`;
}

async function issueTokens(env, redirectUri = "https://client.example/cb") {
  const verifier = "test-pkce-verifier-0123456789abcdef";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = Buffer.from(digest).toString("base64url");

  const authForm = new FormData();
  authForm.set("approval", env.APPROVAL_CODE);
  authForm.set("response_type", "code");
  authForm.set("client_id", "mcp-client-1");
  authForm.set("redirect_uri", redirectUri);
  authForm.set("code_challenge", challenge);

  const authRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: authForm }),
    env,
  );
  assert.equal(authRes.status, 302);
  const code = new URL(authRes.headers.get("location")).searchParams.get("code");
  assert.ok(code);

  const tokForm = new FormData();
  tokForm.set("grant_type", "authorization_code");
  tokForm.set("code", code);
  tokForm.set("client_id", "mcp-client-1");
  tokForm.set("redirect_uri", redirectUri);
  tokForm.set("code_verifier", verifier);

  const tokRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: tokForm }),
    env,
  );
  assert.equal(tokRes.status, 200);
  return tokRes.json();
}

test("default access_token TTL is 24h and refresh_token returns a sliding refresh_token", async () => {
  const env = makeEnv();
  const initial = await issueTokens(env);
  assert.equal(initial.expires_in, 86400);
  assert.ok(initial.refresh_token);

  const refForm = new FormData();
  refForm.set("grant_type", "refresh_token");
  refForm.set("refresh_token", initial.refresh_token);
  refForm.set("client_id", "mcp-client-1");

  const refRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: refForm }),
    env,
  );
  assert.equal(refRes.status, 200);
  const refreshed = await refRes.json();
  assert.equal(refreshed.expires_in, 86400);
  assert.ok(refreshed.access_token);
  assert.ok(refreshed.refresh_token);
  assert.notEqual(refreshed.refresh_token, initial.refresh_token);
});

test("invalid bearer token returns 401 with RFC 6750 error=invalid_token", async () => {
  const env = makeEnv();
  const res = await worker.fetch(
    new Request("https://gw.example/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer expired.invalid", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    env,
  );
  assert.equal(res.status, 401);
  const www = res.headers.get("www-authenticate") || "";
  assert.match(www, /error="invalid_token"/);
  assert.match(www, /resource_metadata=/);
});

test("idempotent MCP discovery retries transient upstream 502 and succeeds", async () => {
  const env = makeEnv();
  const { access_token } = await issueTokens(env);

  const origFetch = globalThis.fetch;
  let calls = 0;
  let cancelledCount = 0;
  let sawAbortSignal = false;
  globalThis.fetch = async (_url, init) => {
    calls += 1;
    if (init?.signal instanceof AbortSignal) sawAbortSignal = true;
    if (calls === 1) {
      const resp = new Response("Bad Gateway", { status: 502 });
      const origCancel = resp.body.cancel.bind(resp.body);
      resp.body.cancel = async (...args) => {
        cancelledCount += 1;
        return origCancel(...args);
      };
      return resp;
    }
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: { tools: [{ name: "pc.system_status" }, { name: "blocked.tool" }] },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  try {
    const res = await worker.fetch(
      new Request("https://gw.example/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      }),
      env,
    );
    assert.equal(res.status, 200);
    assert.equal(calls, 2);
    assert.equal(cancelledCount, 1);
    assert.equal(sawAbortSignal, true);
    const body = await res.json();
    assert.deepEqual(body.result.tools, [{ name: "pc.system_status" }]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("non-idempotent tools/call does not retry on upstream 502", async () => {
  const env = makeEnv();
  const { access_token } = await issueTokens(env);

  const origFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return new Response("Bad Gateway", { status: 502 });
  };

  try {
    const res = await worker.fetch(
      new Request("https://gw.example/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "pc.system_status", arguments: {} },
        }),
      }),
      env,
    );
    assert.equal(res.status, 502);
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("wrong APPROVAL_CODE returns 401 with anti-clickjacking headers and no approval hidden input", async () => {
  const env = makeEnv();
  const authForm = new FormData();
  authForm.set("approval", "wrong-secret-attempt");
  authForm.set("response_type", "code");
  authForm.set("client_id", "mcp-client-1");
  authForm.set("redirect_uri", "https://client.example/cb");
  authForm.set("code_challenge", "dummy-challenge");

  const res = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: authForm }),
    env,
  );
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.match(res.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const html = await res.text();
  assert.doesNotMatch(html, /wrong-secret-attempt/);
  assert.doesNotMatch(html, /<input[^>]*type="hidden"[^>]*name="approval"/i);
  assert.match(html, /<input type="hidden" name="client_id" value="mcp-client-1">/);
});

test("refresh_token rejects mismatched client_id and accepts matching client_id", async () => {
  const env = makeEnv();
  const initial = await issueTokens(env);

  const mismatchForm = new FormData();
  mismatchForm.set("grant_type", "refresh_token");
  mismatchForm.set("refresh_token", initial.refresh_token);
  mismatchForm.set("client_id", "other-client");

  const mismatchRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: mismatchForm }),
    env,
  );
  assert.equal(mismatchRes.status, 400);
  const mismatchBody = await mismatchRes.json();
  assert.equal(mismatchBody.error, "invalid_grant");

  const matchForm = new FormData();
  matchForm.set("grant_type", "refresh_token");
  matchForm.set("refresh_token", initial.refresh_token);
  matchForm.set("client_id", "mcp-client-1");

  const matchRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: matchForm }),
    env,
  );
  assert.equal(matchRes.status, 200);
});

test("authorize and register reject fragment, userinfo, non-HTTPS remote, and unlisted redirect_uri", async () => {
  const env = makeEnv({ ALLOWED_REDIRECT_ORIGINS: "https://trusted.example,http://127.0.0.1:8787" });

  for (const bad of [
    "javascript:alert(1)",
    "http://evil.example/cb",
    "https://other.example/cb",
    "https://trusted.example/cb#frag",
    "https://trusted.example/cb#",
    "https://user:pass@trusted.example/cb",
    "https://user@trusted.example/cb",
  ]) {
    const authRes = await worker.fetch(
      new Request(`https://gw.example/authorize?redirect_uri=${encodeURIComponent(bad)}`),
      env,
    );
    assert.equal(authRes.status, 400, `expected 400 on /authorize for ${bad}`);

    const regRes = await worker.fetch(
      new Request("https://gw.example/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: [bad] }),
      }),
      env,
    );
    assert.equal(regRes.status, 400, `expected 400 on /register for ${bad}`);
  }

  const regOk = await worker.fetch(
    new Request("https://gw.example/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://trusted.example/callback"] }),
    }),
    env,
  );
  assert.equal(regOk.status, 201);

  const okHttps = await issueTokens(env, "https://trusted.example/callback");
  assert.ok(okHttps.access_token);
  const okLoopback = await issueTokens(env, "http://127.0.0.1:8787/callback");
  assert.ok(okLoopback.access_token);

  const closedEnv = makeEnv({ ALLOWED_REDIRECT_ORIGINS: "" });
  const closedAuth = await worker.fetch(
    new Request(`https://gw.example/authorize?redirect_uri=${encodeURIComponent("https://any-client.example/cb")}`),
    closedEnv,
  );
  assert.equal(closedAuth.status, 400);
  const closedReg = await worker.fetch(
    new Request("https://gw.example/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://any-client.example/cb"] }),
    }),
    closedEnv,
  );
  assert.equal(closedReg.status, 400);
  const openBadFrag = await worker.fetch(
    new Request(`https://gw.example/authorize?redirect_uri=${encodeURIComponent("https://any-client.example/cb#x")}`),
    closedEnv,
  );
  assert.equal(openBadFrag.status, 400);
});

test("POST /authorize fails closed (429) on rate limiter error, non-ok response, or missing binding", async () => {
  const makeAuthForm = (code) => {
    const form = new FormData();
    form.set("approval", code);
    form.set("response_type", "code");
    form.set("client_id", "mcp-client-1");
    form.set("redirect_uri", "https://client.example/cb");
    form.set("code_challenge", "dummy-challenge");
    return form;
  };

  const throwingLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async () => {
        if (String(name).startsWith("auth:")) throw new Error("DO unavailable");
        return Response.json({ allowed: true });
      },
    }),
  };
  const envThrow = makeEnv({ RATE_LIMITER: throwingLimiter });
  const resThrow = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: makeAuthForm(envThrow.APPROVAL_CODE) }),
    envThrow,
  );
  assert.equal(resThrow.status, 429);

  const nonOkLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async () => {
        if (String(name).startsWith("auth:")) return new Response("error", { status: 500 });
        return Response.json({ allowed: true });
      },
    }),
  };
  const envNonOk = makeEnv({ RATE_LIMITER: nonOkLimiter });
  const resNonOk = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: makeAuthForm(envNonOk.APPROVAL_CODE) }),
    envNonOk,
  );
  assert.equal(resNonOk.status, 429);

  const envMissing = makeEnv({ RATE_LIMITER: undefined });
  const resMissing = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: makeAuthForm(envMissing.APPROVAL_CODE) }),
    envMissing,
  );
  assert.equal(resMissing.status, 429);
});

test("POST /mcp rejects invalid JSON fail-closed without calling upstream", async () => {
  const env = makeEnv();
  const { access_token } = await issueTokens(env);

  const origFetch = globalThis.fetch;
  let upstreamCalled = false;
  globalThis.fetch = async () => {
    upstreamCalled = true;
    return new Response("{}", { status: 200 });
  };

  try {
    const res = await worker.fetch(
      new Request("https://gw.example/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
        body: "{not-valid-json",
      }),
      env,
    );
    assert.equal(res.status, 400);
    assert.equal(upstreamCalled, false);
    const body = await res.json();
    assert.equal(body.error?.code, -32700);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("bumping TOKEN_VERSION revokes tokens, and legacy tokens without v work only on v1", async () => {
  const envV1 = makeEnv({ TOKEN_VERSION: "1" });
  const issued = await issueTokens(envV1);

  const envV2 = makeEnv({ TOKEN_VERSION: "2" });

  const mcpRes = await worker.fetch(
    new Request("https://gw.example/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${issued.access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    envV2,
  );
  assert.equal(mcpRes.status, 401);

  const refForm = new FormData();
  refForm.set("grant_type", "refresh_token");
  refForm.set("refresh_token", issued.refresh_token);
  refForm.set("client_id", "mcp-client-1");
  const refRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: refForm }),
    envV2,
  );
  assert.equal(refRes.status, 400);
  assert.equal((await refRes.json()).error, "invalid_grant");

  const legacyRt = await signTestToken(envV1.TOKEN_SECRET, {
    t: "rt",
    jti: "legacy-rt-jti-01",
    cid: "mcp-client-1",
    exp: Date.now() + 60_000,
  });
  const legForm1 = new FormData();
  legForm1.set("grant_type", "refresh_token");
  legForm1.set("refresh_token", legacyRt);
  legForm1.set("client_id", "mcp-client-1");
  const legOk = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: legForm1 }),
    envV1,
  );
  assert.equal(legOk.status, 200);

  const legForm2 = new FormData();
  legForm2.set("grant_type", "refresh_token");
  legForm2.set("refresh_token", legacyRt);
  legForm2.set("client_id", "mcp-client-1");
  const legDeny = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: legForm2 }),
    envV2,
  );
  assert.equal(legDeny.status, 400);
});

test("refresh_token past abs_exp is rejected even if exp is still in the future", async () => {
  const env = makeEnv();
  const expiredAbsRt = await signTestToken(env.TOKEN_SECRET, {
    t: "rt",
    v: "1",
    cid: "mcp-client-1",
    exp: Date.now() + 60_000,
    abs_exp: Date.now() - 1000,
  });
  const form = new FormData();
  form.set("grant_type", "refresh_token");
  form.set("refresh_token", expiredAbsRt);
  const res = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: form }),
    env,
  );
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, "invalid_grant");
});

test("UPSTREAM_SERVICE binding routes /mcp without calling global fetch", async () => {
  let serviceCalls = 0;
  let globalFetchCalled = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    globalFetchCalled = true;
    throw new Error("global fetch must not be called when UPSTREAM_SERVICE is bound");
  };

  try {
    const env = makeEnv({
      UPSTREAM_URL: undefined,
      UPSTREAM_SERVICE: {
        fetch: async (url) => {
          serviceCalls += 1;
          assert.equal(url, "https://internal/mcp");
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "pc.system_status" }] } }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      },
    });
    const { access_token } = await issueTokens(env);
    const res = await worker.fetch(
      new Request("https://gw.example/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      }),
      env,
    );
    assert.equal(res.status, 200);
    assert.equal(serviceCalls, 1);
    assert.equal(globalFetchCalled, false);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("SEP-1046 client_credentials + private_key_jwt mints short-lived token for /mcp and /cli without CLI_TOKEN", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-1", "gemini-task-vm");
  const { privateKey: wrongKey } = await generateEs256KeyPair("vm-1", "gemini-task-vm");

  const env = makeEnv({
    CLI_TOKEN: undefined,
    M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }),
    UPSTREAM_SERVICE: {
      fetch: async () =>
        new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "pc.system_status" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    },
  });

  // Metadata advertises client_credentials & private_key_jwt
  const metaRes = await worker.fetch(new Request("https://gw.example/.well-known/oauth-authorization-server"), env);
  const meta = await metaRes.json();
  assert.ok(meta.grant_types_supported.includes("client_credentials"));
  assert.ok(meta.token_endpoint_auth_methods_supported.includes("private_key_jwt"));

  const nowSec = Math.floor(Date.now() / 1000);
  const validJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-12345678" },
  );

  const form = new FormData();
  form.set("grant_type", "client_credentials");
  form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  form.set("client_assertion", validJwt);

  const tokRes = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: form }), env);
  assert.equal(tokRes.status, 200);
  const tok = await tokRes.json();
  assert.equal(tok.expires_in, 900);
  assert.equal(tok.refresh_token, undefined);
  assert.ok(tok.access_token);

  // Short-lived OAuth token works on /cli/tools even when static CLI_TOKEN is unset
  const cliRes = await worker.fetch(
    new Request("https://gw.example/cli/tools", {
      method: "GET",
      headers: { Authorization: `Bearer ${tok.access_token}` },
    }),
    env,
  );
  assert.equal(cliRes.status, 200);
  const cliBody = await cliRes.json();
  assert.deepEqual(cliBody.tools, [{ name: "pc.system_status" }]);

  // Reject wrong signature
  const badSigJwt = await signEs256Jwt(
    wrongKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-bad-sig1" },
  );
  const badForm = new FormData();
  badForm.set("grant_type", "client_credentials");
  badForm.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  badForm.set("client_assertion", badSigJwt);
  const badRes = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: badForm }), env);
  assert.equal(badRes.status, 401);

  // Reject overly long assertion (>120s)
  const longJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 600, jti: "jti-long-ttl" },
  );
  const longForm = new FormData();
  longForm.set("grant_type", "client_credentials");
  longForm.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  longForm.set("client_assertion", longJwt);
  const longRes = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: longForm }), env);
  assert.equal(longRes.status, 401);
});

test("/cli/* rejects 24h interactive OAuth access tokens (requires m2m === true)", async () => {
  const { publicJwk } = await generateEs256KeyPair("vm-1", "gemini-task-vm");
  const env = makeEnv({
    CLI_TOKEN: undefined,
    M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }),
    UPSTREAM_SERVICE: {
      fetch: async () =>
        new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "pc.system_status" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    },
  });
  const interactive = await issueTokens(env);
  const cliRes = await worker.fetch(
    new Request("https://gw.example/cli/tools", {
      method: "GET",
      headers: { Authorization: `Bearer ${interactive.access_token}` },
    }),
    env,
  );
  assert.equal(cliRes.status, 401);
});

test("M2M JWKS rejects entries missing kid or sub and requires header.kid match", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-1", "gemini-task-vm");
  const nowSec = Math.floor(Date.now() / 1000);

  // JWK missing sub must be ignored fail-closed
  const { sub: _omitSub, ...jwkNoSub } = publicJwk;
  const envNoSub = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [jwkNoSub] }) });
  const jwtValid = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-nosub-1234" },
  );
  const formNoSub = new FormData();
  formNoSub.set("grant_type", "client_credentials");
  formNoSub.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  formNoSub.set("client_assertion", jwtValid);
  const resNoSub = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: formNoSub }), envNoSub);
  assert.equal(resNoSub.status, 401);

  // JWK missing kid must be ignored fail-closed
  const { kid: _omitKid, ...jwkNoKid } = publicJwk;
  const envNoKid = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [jwkNoKid] }) });
  const formNoKid = new FormData();
  formNoKid.set("grant_type", "client_credentials");
  formNoKid.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  formNoKid.set("client_assertion", jwtValid);
  const resNoKid = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: formNoKid }), envNoKid);
  assert.equal(resNoKid.status, 401);

  // Assertion without header.kid must be rejected even when only 1 key is configured
  const envValid = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }) });
  const jwtNoKidHdr = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-nokid-1234" },
  );
  const formNoKidHdr = new FormData();
  formNoKidHdr.set("grant_type", "client_credentials");
  formNoKidHdr.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  formNoKidHdr.set("client_assertion", jwtNoKidHdr);
  const resNoKidHdr = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: formNoKidHdr }), envValid);
  assert.equal(resNoKidHdr.status, 401);
});

test("M2M client_credentials rejects replayed jti assertions via RATE_LIMITER", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-1", "gemini-task-vm");
  const counts = new Map();
  const statefulLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async (urlStr) => {
        const limit = Number(new URL(urlStr).searchParams.get("limit") || 120);
        const next = (counts.get(name) || 0) + 1;
        counts.set(name, next);
        return Response.json({ allowed: next <= limit });
      },
    }),
  };
  const env = makeEnv({
    RATE_LIMITER: statefulLimiter,
    M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }),
  });
  const nowSec = Math.floor(Date.now() / 1000);
  const replayJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-replay-once1" },
  );

  const makeReq = () => {
    const f = new FormData();
    f.set("grant_type", "client_credentials");
    f.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    f.set("client_assertion", replayJwt);
    return new Request("https://gw.example/token", { method: "POST", body: f });
  };

  const first = await worker.fetch(makeReq(), env);
  assert.equal(first.status, 200);

  const second = await worker.fetch(makeReq(), env);
  assert.equal(second.status, 401);
  assert.equal((await second.json()).error, "invalid_client");
});

test("M2M jti replay window is at least 180s to cover 120s lifetime plus 30s future iat skew", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-1", "gemini-task-vm");
  const counts = new Map();
  let observedJtiWindowMs = 0;
  const inspectingLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async (urlStr) => {
        const u = new URL(urlStr);
        const limit = Number(u.searchParams.get("limit") || 120);
        const windowMs = Number(u.searchParams.get("window") || 10000);
        if (String(name).startsWith("jti:")) observedJtiWindowMs = windowMs;
        const next = (counts.get(name) || 0) + 1;
        counts.set(name, next);
        return Response.json({ allowed: next <= limit });
      },
    }),
  };
  const env = makeEnv({
    RATE_LIMITER: inspectingLimiter,
    M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }),
  });
  const nowSec = Math.floor(Date.now() / 1000);
  const skewedIat = nowSec + 25;
  const skewedJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-1" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: skewedIat, exp: skewedIat + 120, jti: "jti-skew-boundary1" },
  );
  const makeReq = () => {
    const f = new FormData();
    f.set("grant_type", "client_credentials");
    f.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    f.set("client_assertion", skewedJwt);
    return new Request("https://gw.example/token", { method: "POST", body: f });
  };

  const first = await worker.fetch(makeReq(), env);
  assert.equal(first.status, 200);
  assert.ok(observedJtiWindowMs >= 180_000, `expected jti window >= 180000ms, got ${observedJtiWindowMs}`);

  const second = await worker.fetch(makeReq(), env);
  assert.equal(second.status, 401);
});

test("upstream timeout: pc.dsh_ask tools/call gets a budget above the 90s upstream limit", () => {
  const dshAsk = JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "pc.dsh_ask", arguments: { prompt: "hi" } },
  });
  assert.equal(upstreamTimeoutMsForBody(dshAsk), 100000);

  const otherCall = JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "pc.system_status", arguments: {} },
  });
  assert.equal(upstreamTimeoutMsForBody(otherCall), 25000);

  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
  assert.equal(upstreamTimeoutMsForBody(list), 25000);
  assert.equal(upstreamTimeoutMsForBody(""), 25000);
  assert.equal(upstreamTimeoutMsForBody(undefined), 25000);
  assert.equal(upstreamTimeoutMsForBody("not json"), 25000);

  const batch = JSON.stringify([
    { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "pc.dsh_ask", arguments: { prompt: "hi" } } },
  ]);
  assert.equal(upstreamTimeoutMsForBody(batch), 100000);
});

test("authorization_code is single-use via RATE_LIMITER and /token sets Cache-Control: no-store", async () => {
  const counts = new Map();
  const statefulLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async (urlStr) => {
        const limit = Number(new URL(urlStr).searchParams.get("limit") || 120);
        const next = (counts.get(name) || 0) + 1;
        counts.set(name, next);
        return Response.json({ allowed: next <= limit });
      },
    }),
  };
  const env = makeEnv({ RATE_LIMITER: statefulLimiter });
  const verifier = "single-use-pkce-verifier-0123456789";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = Buffer.from(digest).toString("base64url");

  const authForm = new FormData();
  authForm.set("approval", env.APPROVAL_CODE);
  authForm.set("response_type", "code");
  authForm.set("client_id", "mcp-client-1");
  authForm.set("redirect_uri", "https://client.example/cb");
  authForm.set("code_challenge", challenge);
  authForm.set("code_challenge_method", "S256");

  const authRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: authForm }),
    env,
  );
  assert.equal(authRes.status, 302);
  const code = new URL(authRes.headers.get("location")).searchParams.get("code");
  assert.ok(code);

  const makeExchangeReq = () => {
    const f = new FormData();
    f.set("grant_type", "authorization_code");
    f.set("code", code);
    f.set("client_id", "mcp-client-1");
    f.set("redirect_uri", "https://client.example/cb");
    f.set("code_verifier", verifier);
    return new Request("https://gw.example/token", { method: "POST", body: f });
  };

  const first = await worker.fetch(makeExchangeReq(), env);
  assert.equal(first.status, 200);
  assert.equal(first.headers.get("cache-control"), "no-store");
  assert.equal(first.headers.get("pragma"), "no-cache");

  const replay = await worker.fetch(makeExchangeReq(), env);
  assert.equal(replay.status, 400);
  assert.equal(replay.headers.get("cache-control"), "no-store");
  assert.equal((await replay.json()).error, "invalid_grant");
});

test("/authorize rejects unsupported code_challenge_method and missing client_id", async () => {
  const env = makeEnv();

  const plainForm = new FormData();
  plainForm.set("approval", env.APPROVAL_CODE);
  plainForm.set("response_type", "code");
  plainForm.set("client_id", "mcp-client-1");
  plainForm.set("redirect_uri", "https://client.example/cb");
  plainForm.set("code_challenge", "dummy-challenge");
  plainForm.set("code_challenge_method", "plain");

  const plainRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: plainForm }),
    env,
  );
  assert.equal(plainRes.status, 400);

  const noClientForm = new FormData();
  noClientForm.set("approval", env.APPROVAL_CODE);
  noClientForm.set("response_type", "code");
  noClientForm.set("redirect_uri", "https://client.example/cb");
  noClientForm.set("code_challenge", "dummy-challenge");

  const noClientRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: noClientForm }),
    env,
  );
  assert.equal(noClientRes.status, 400);
});

test("verifyToken rejects tokens missing numeric exp claim", async () => {
  const env = makeEnv();
  const noExpToken = await signTestToken(env.TOKEN_SECRET, {
    t: "at",
    v: "1",
    cid: "mcp-client-1",
  });
  const res = await worker.fetch(
    new Request("https://gw.example/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${noExpToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    env,
  );
  assert.equal(res.status, 401);
});

test("/token error responses always include Cache-Control: no-store and Pragma: no-cache", async () => {
  const env = makeEnv();

  const badFormRes = await worker.fetch(
    new Request("https://gw.example/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad",
    }),
    env,
  );
  assert.equal(badFormRes.status, 400);
  assert.equal(badFormRes.headers.get("cache-control"), "no-store");
  assert.equal(badFormRes.headers.get("pragma"), "no-cache");

  const badRefresh = new FormData();
  badRefresh.set("grant_type", "refresh_token");
  badRefresh.set("refresh_token", "invalid.token");
  const badRefreshRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: badRefresh }),
    env,
  );
  assert.equal(badRefreshRes.status, 400);
  assert.equal(badRefreshRes.headers.get("cache-control"), "no-store");
  assert.equal(badRefreshRes.headers.get("pragma"), "no-cache");

  const unsupported = new FormData();
  unsupported.set("grant_type", "password");
  const unsupportedRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: unsupported }),
    env,
  );
  assert.equal(unsupportedRes.status, 400);
  assert.equal(unsupportedRes.headers.get("cache-control"), "no-store");
  assert.equal(unsupportedRes.headers.get("pragma"), "no-cache");
});

test("M2M client_credentials rejects whitespace-only jti with Cache-Control: no-store", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-ws", "gemini-task-vm");
  const env = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }) });
  const nowSec = Math.floor(Date.now() / 1000);
  const wsJtiJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-ws" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "        " },
  );
  const form = new FormData();
  form.set("grant_type", "client_credentials");
  form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  form.set("client_assertion", wsJtiJwt);

  const res = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: form }), env);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("pragma"), "no-cache");
});

test("POST /authorize redirect sets Cache-Control: no-store and Referrer-Policy: no-referrer", async () => {
  const env = makeEnv();
  const verifier = "test-pkce-verifier-headers-0123456789";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = Buffer.from(digest).toString("base64url");

  const authForm = new FormData();
  authForm.set("approval", env.APPROVAL_CODE);
  authForm.set("response_type", "code");
  authForm.set("client_id", "mcp-client-1");
  authForm.set("redirect_uri", "https://client.example/cb");
  authForm.set("code_challenge", challenge);

  const authRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: authForm }),
    env,
  );
  assert.equal(authRes.status, 302);
  assert.equal(authRes.headers.get("cache-control"), "no-store");
  assert.equal(authRes.headers.get("pragma"), "no-cache");
  assert.equal(authRes.headers.get("referrer-policy"), "no-referrer");
  assert.ok(new URL(authRes.headers.get("location")).searchParams.get("code"));
});

test("M2M private_key_jwt enforces nbf claim and rejects non-object payload", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-nbf", "gemini-task-vm");
  const env = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }) });
  const nowSec = Math.floor(Date.now() / 1000);

  // Future nbf beyond 30s skew must be rejected
  const futureNbfJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-nbf" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, nbf: nowSec + 60, exp: nowSec + 90, jti: "jti-nbf-future1" },
  );
  const f1 = new FormData();
  f1.set("grant_type", "client_credentials");
  f1.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  f1.set("client_assertion", futureNbfJwt);
  const r1 = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: f1 }), env);
  assert.equal(r1.status, 401);

  // Non-numeric nbf must be rejected
  const badNbfJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-nbf" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, nbf: "soon", exp: nowSec + 60, jti: "jti-nbf-badtype" },
  );
  const f2 = new FormData();
  f2.set("grant_type", "client_credentials");
  f2.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  f2.set("client_assertion", badNbfJwt);
  const r2 = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: f2 }), env);
  assert.equal(r2.status, 401);

  // Null JSON payload must return 401 cleanly (not throw 500)
  const nullPayJwt = await signEs256Jwt(privateKey, { alg: "ES256", typ: "JWT", kid: "vm-nbf" }, null);
  const f3 = new FormData();
  f3.set("grant_type", "client_credentials");
  f3.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  f3.set("client_assertion", nullPayJwt);
  const r3 = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: f3 }), env);
  assert.equal(r3.status, 401);

  // Valid nbf <= now + 30 must succeed
  const okNbfJwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-nbf" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, nbf: nowSec, exp: nowSec + 60, jti: "jti-nbf-valid01" },
  );
  const f4 = new FormData();
  f4.set("grant_type", "client_credentials");
  f4.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  f4.set("client_assertion", okNbfJwt);
  const r4 = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: f4 }), env);
  assert.equal(r4.status, 200);
});

test("/mcp and /cli/tools responses include Cache-Control: no-store", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-cc", "gemini-task-vm");
  const env = makeEnv({
    CLI_TOKEN: undefined,
    M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }),
    UPSTREAM_SERVICE: {
      fetch: async () =>
        new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "pc.system_status" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    },
  });
  const nowSec = Math.floor(Date.now() / 1000);
  const jwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-cc" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-cc-12345678" },
  );
  const form = new FormData();
  form.set("grant_type", "client_credentials");
  form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  form.set("client_assertion", jwt);
  const tokRes = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: form }), env);
  const { access_token } = await tokRes.json();

  const mcpRes = await worker.fetch(
    new Request("https://gw.example/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    env,
  );
  assert.equal(mcpRes.status, 200);
  assert.equal(mcpRes.headers.get("cache-control"), "no-store");

  const cliRes = await worker.fetch(
    new Request("https://gw.example/cli/tools", {
      method: "GET",
      headers: { Authorization: `Bearer ${access_token}` },
    }),
    env,
  );
  assert.equal(cliRes.status, 200);
  assert.equal(cliRes.headers.get("cache-control"), "no-store");
});

test("RateLimiter serializes concurrent limit=1 checks (no TOCTOU replay bypass) and rejects invalid params", async () => {
  let stored;
  const limiter = new RateLimiter({
    storage: {
      get: async () => {
        await new Promise((r) => setTimeout(r, 10));
        return stored;
      },
      put: async (_k, v) => {
        stored = v;
      },
    },
  });

  const [r1, r2] = await Promise.all([
    limiter.fetch(new Request("https://rate/check?limit=1&window=60000")),
    limiter.fetch(new Request("https://rate/check?limit=1&window=60000")),
  ]);
  const b1 = await r1.json();
  const b2 = await r2.json();
  assert.deepEqual([b1.allowed, b2.allowed].sort(), [false, true]);

  for (const badUrl of [
    "https://rate/check?limit=0&window=10000",
    "https://rate/check?limit=-5&window=10000",
    "https://rate/check?limit=NaN&window=10000",
    "https://rate/check?limit=1&window=0",
    "https://rate/check?limit=1&window=NaN",
  ]) {
    const res = await limiter.fetch(new Request(badUrl));
    assert.equal(res.status, 400);
    assert.equal((await res.json()).allowed, false);
  }
});

test("upstream fetches on /mcp and /cli/tools enforce redirect: manual", async () => {
  const observedRedirects = [];
  const env = makeEnv({
    CLI_TOKEN: "cli-test-secret",
    UPSTREAM_SERVICE: {
      fetch: async (_url, init) => {
        observedRedirects.push(init?.redirect);
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "pc.system_status" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    },
  });
  const { access_token } = await issueTokens(env);

  const mcpRes = await worker.fetch(
    new Request("https://gw.example/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    env,
  );
  assert.equal(mcpRes.status, 200);

  const cliRes = await worker.fetch(
    new Request("https://gw.example/cli/tools", {
      method: "GET",
      headers: { Authorization: "Bearer cli-test-secret" },
    }),
    env,
  );
  assert.equal(cliRes.status, 200);
  assert.deepEqual(observedRedirects, ["manual", "manual"]);
});

test("M2M client_credentials rejects empty string client_id instead of skipping sub check", async () => {
  const { privateKey, publicJwk } = await generateEs256KeyPair("vm-empty-cid", "gemini-task-vm");
  const env = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ keys: [publicJwk] }) });
  const nowSec = Math.floor(Date.now() / 1000);
  const jwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-empty-cid" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-empty-cid01" },
  );

  const form = new FormData();
  form.set("grant_type", "client_credentials");
  form.set("client_id", "");
  form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  form.set("client_assertion", jwt);

  const res = await worker.fetch(new Request("https://gw.example/token", { method: "POST", body: form }), env);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal((await res.json()).error, "invalid_client");
});

test("/authorize filters arbitrary hidden inputs and rejects whitespace-only client_id or code_challenge", async () => {
  const env = makeEnv();

  const getRes = await worker.fetch(
    new Request(
      "https://gw.example/authorize?response_type=code&client_id=mcp-1&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&injected=evil_val",
    ),
    env,
  );
  assert.equal(getRes.status, 200);
  const html = await getRes.text();
  assert.match(html, /name="client_id" value="mcp-1"/);
  assert.doesNotMatch(html, /name="injected"/);
  assert.doesNotMatch(html, /evil_val/);

  const wsClientForm = new FormData();
  wsClientForm.set("approval", env.APPROVAL_CODE);
  wsClientForm.set("response_type", "code");
  wsClientForm.set("client_id", "   ");
  wsClientForm.set("redirect_uri", "https://client.example/cb");
  wsClientForm.set("code_challenge", "dummy-challenge");
  const wsClientRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: wsClientForm }),
    env,
  );
  assert.equal(wsClientRes.status, 400);

  const wsChallengeForm = new FormData();
  wsChallengeForm.set("approval", env.APPROVAL_CODE);
  wsChallengeForm.set("response_type", "code");
  wsChallengeForm.set("client_id", "mcp-1");
  wsChallengeForm.set("redirect_uri", "https://client.example/cb");
  wsChallengeForm.set("code_challenge", "   ");
  const wsChallengeRes = await worker.fetch(
    new Request("https://gw.example/authorize", { method: "POST", body: wsChallengeForm }),
    env,
  );
  assert.equal(wsChallengeRes.status, 400);
});

test("/mcp and /cli/* error responses include Cache-Control: no-store", async () => {
  const env = makeEnv({ CLI_TOKEN: "cli-test-secret" });

  const mcpUnauth = await worker.fetch(
    new Request("https://gw.example/mcp", { method: "POST", body: "{}" }),
    env,
  );
  assert.equal(mcpUnauth.status, 401);
  assert.equal(mcpUnauth.headers.get("cache-control"), "no-store");

  const cliUnauth = await worker.fetch(
    new Request("https://gw.example/cli/tools", { method: "GET" }),
    env,
  );
  assert.equal(cliUnauth.status, 401);
  assert.equal(cliUnauth.headers.get("cache-control"), "no-store");

  const cliBlocked = await worker.fetch(
    new Request("https://gw.example/cli/call", {
      method: "POST",
      headers: { Authorization: "Bearer cli-test-secret", "Content-Type": "application/json" },
      body: JSON.stringify({ name: "forbidden.tool", arguments: {} }),
    }),
    env,
  );
  assert.equal(cliBlocked.status, 403);
  assert.equal(cliBlocked.headers.get("cache-control"), "no-store");
});

test("parseM2mJwks logs m2m_jwks_invalid_json / m2m_jwks_invalid_format separately from unconfigured", async () => {
  const { privateKey } = await generateEs256KeyPair("vm-badjson", "gemini-task-vm");
  const nowSec = Math.floor(Date.now() / 1000);
  const jwt = await signEs256Jwt(
    privateKey,
    { alg: "ES256", typ: "JWT", kid: "vm-badjson" },
    { iss: "gemini-task-vm", sub: "gemini-task-vm", aud: "https://gw.example", iat: nowSec, exp: nowSec + 60, jti: "jti-badjson-0001" },
  );

  const makeReq = () => {
    const f = new FormData();
    f.set("grant_type", "client_credentials");
    f.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    f.set("client_assertion", jwt);
    return new Request("https://gw.example/token", { method: "POST", body: f });
  };

  const origWarn = console.warn;
  const logs = [];
  console.warn = (msg) => logs.push(String(msg));
  try {
    const invalidJsonEnv = makeEnv({ M2M_CLIENT_JWKS: "{not-valid-json" });
    const res1 = await worker.fetch(makeReq(), invalidJsonEnv);
    assert.equal(res1.status, 401);
    const parsedLogs1 = logs.map((l) => JSON.parse(l));
    assert.ok(parsedLogs1.some((e) => e.reason === "m2m_jwks_invalid_json"));
    assert.ok(!parsedLogs1.some((e) => e.reason === "m2m_jwks_unconfigured"));

    logs.length = 0;
    const invalidFmtEnv = makeEnv({ M2M_CLIENT_JWKS: JSON.stringify({ notKeys: true }) });
    const res2 = await worker.fetch(makeReq(), invalidFmtEnv);
    assert.equal(res2.status, 401);
    const parsedLogs2 = logs.map((l) => JSON.parse(l));
    assert.ok(parsedLogs2.some((e) => e.reason === "m2m_jwks_invalid_format"));
    assert.ok(!parsedLogs2.some((e) => e.reason === "m2m_jwks_unconfigured"));

    logs.length = 0;
    const unconfiguredEnv = makeEnv({ M2M_CLIENT_JWKS: "" });
    const res3 = await worker.fetch(makeReq(), unconfiguredEnv);
    assert.equal(res3.status, 401);
    const parsedLogs3 = logs.map((l) => JSON.parse(l));
    assert.ok(parsedLogs3.some((e) => e.reason === "m2m_jwks_unconfigured"));
  } finally {
    console.warn = origWarn;
  }
});

test("refresh_token enforces single-use jti rotation, requires client_id when cid is present, and rejects missing jti", async () => {
  const counts = new Map();
  const statefulLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async (urlStr) => {
        const limit = Number(new URL(urlStr).searchParams.get("limit") || 120);
        const next = (counts.get(name) || 0) + 1;
        counts.set(name, next);
        return Response.json({ allowed: next <= limit });
      },
    }),
  };
  const env = makeEnv({ RATE_LIMITER: statefulLimiter });
  const initial = await issueTokens(env);

  // Omitting client_id when payload.cid exists must fail with invalid_grant and not consume jti
  const omitClientForm = new FormData();
  omitClientForm.set("grant_type", "refresh_token");
  omitClientForm.set("refresh_token", initial.refresh_token);
  const omitRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: omitClientForm }),
    env,
  );
  assert.equal(omitRes.status, 400);
  assert.equal((await omitRes.json()).error, "invalid_grant");

  // First valid refresh succeeds and rotates refresh_token
  const firstForm = new FormData();
  firstForm.set("grant_type", "refresh_token");
  firstForm.set("refresh_token", initial.refresh_token);
  firstForm.set("client_id", "mcp-client-1");
  const firstRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: firstForm }),
    env,
  );
  assert.equal(firstRes.status, 200);
  const rotated = await firstRes.json();
  assert.ok(rotated.refresh_token);
  assert.notEqual(rotated.refresh_token, initial.refresh_token);

  // Replaying the initial refresh_token must be rejected
  const replayForm = new FormData();
  replayForm.set("grant_type", "refresh_token");
  replayForm.set("refresh_token", initial.refresh_token);
  replayForm.set("client_id", "mcp-client-1");
  const replayRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: replayForm }),
    env,
  );
  assert.equal(replayRes.status, 400);
  assert.equal((await replayRes.json()).error, "invalid_grant");

  // Rotated refresh_token works once and then cannot be replayed
  const secondForm = new FormData();
  secondForm.set("grant_type", "refresh_token");
  secondForm.set("refresh_token", rotated.refresh_token);
  secondForm.set("client_id", "mcp-client-1");
  const secondRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: secondForm }),
    env,
  );
  assert.equal(secondRes.status, 200);

  const secondReplayForm = new FormData();
  secondReplayForm.set("grant_type", "refresh_token");
  secondReplayForm.set("refresh_token", rotated.refresh_token);
  secondReplayForm.set("client_id", "mcp-client-1");
  const secondReplayRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: secondReplayForm }),
    env,
  );
  assert.equal(secondReplayRes.status, 400);

  // Token without jti is rejected
  const noJtiRt = await signTestToken(env.TOKEN_SECRET, {
    t: "rt",
    v: "1",
    cid: "mcp-client-1",
    exp: Date.now() + 60_000,
  });
  const noJtiForm = new FormData();
  noJtiForm.set("grant_type", "refresh_token");
  noJtiForm.set("refresh_token", noJtiRt);
  noJtiForm.set("client_id", "mcp-client-1");
  const noJtiRes = await worker.fetch(
    new Request("https://gw.example/token", { method: "POST", body: noJtiForm }),
    env,
  );
  assert.equal(noJtiRes.status, 400);
  assert.equal((await noJtiRes.json()).error, "invalid_grant");
});

test("refresh_token rate limit and jti consumption fail closed on RATE_LIMITER failure", async () => {
  const baseEnv = makeEnv();
  const initial = await issueTokens(baseEnv);

  const makeRefreshReq = () => {
    const f = new FormData();
    f.set("grant_type", "refresh_token");
    f.set("refresh_token", initial.refresh_token);
    f.set("client_id", "mcp-client-1");
    return new Request("https://gw.example/token", { method: "POST", body: f });
  };

  // refresh:<ip> rate limiter failure -> 429 fail-closed
  const throwingRefreshLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async () => {
        if (String(name).startsWith("refresh:")) throw new Error("DO unavailable");
        return Response.json({ allowed: true });
      },
    }),
  };
  const resRefreshErr = await worker.fetch(makeRefreshReq(), makeEnv({ RATE_LIMITER: throwingRefreshLimiter }));
  assert.equal(resRefreshErr.status, 429);
  assert.equal((await resRefreshErr.json()).error, "temporarily_unavailable");

  // rt:<jti> rate limiter failure -> 400 invalid_grant fail-closed
  const throwingRtLimiter = {
    idFromName: (name) => name,
    get: (name) => ({
      fetch: async () => {
        if (String(name).startsWith("rt:")) return new Response("error", { status: 500 });
        return Response.json({ allowed: true });
      },
    }),
  };
  const resRtErr = await worker.fetch(makeRefreshReq(), makeEnv({ RATE_LIMITER: throwingRtLimiter }));
  assert.equal(resRtErr.status, 400);
  assert.equal((await resRtErr.json()).error, "invalid_grant");

  // Missing RATE_LIMITER binding -> 429 fail-closed
  const resMissing = await worker.fetch(makeRefreshReq(), makeEnv({ RATE_LIMITER: undefined }));
  assert.equal(resMissing.status, 429);
});
