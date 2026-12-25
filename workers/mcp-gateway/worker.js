// mcp-gateway: OAuth 2.1 + ツール許可リスト付きの汎用 MCP 中継。
// env:
//   UPSTREAM_URL             転送先 MCP エンドポイント（UPSTREAM_SERVICE 利用時は任意、既定 https://internal/mcp）
//   UPSTREAM_SERVICE         (任意) Cloudflare Workers Service Binding（Worker 間通信で静的トークン不要化）
//   UPSTREAM_HEADERS         転送時に付与するヘッダ（JSON 文字列）
//   ALLOWED_TOOLS            許可するツール名（JSON 配列）
//   APPROVAL_CODE            承認コード
//   TOKEN_SECRET             HMAC 鍵
//   TOKEN_VERSION            (任意) トークン世代番号（既定 "1"。値を上げると旧トークンを一括失効）
//   ALLOWED_REDIRECT_ORIGINS (任意) 許可する OAuth redirect_uri オリジン（JSON 配列またはカンマ区切り）
//   MAX_REFRESH_AGE_DAYS     (任意) refresh_token の絶対最大寿命（日数、既定 90）。
//                            ※ abs_exp 未付与の旧 refresh_token は初回リフレッシュ時に now + MAX_REFRESH_AGE_DAYS が付与される。
//                            ※ 値を引き下げても既発行トークンの abs_exp は短縮されないため、即時失効には TOKEN_VERSION を上げる。
//   M2M_CLIENT_JWKS          (任意) SEP-1046 client_credentials + RFC 7523 private_key_jwt (ES256) 用公開鍵 JWKS（JSON）
//   M2M_ACCESS_TOKEN_TTL_SECS (任意) M2M 短命アクセストークン寿命（秒、既定 900 = 15分、範囲 60..3600）
//   CLI_TOKEN                (任意・移行用) Bearer 認証で /cli/* を有効化する静的トークン（M2M_CLIENT_JWKS 設定時は短命 OAuth トークンでも利用可）
const enc = new TextEncoder();

function logReject(reason, detail = {}) {
  console.warn(JSON.stringify({ event: "mcp_gateway_reject", reason, ...detail }));
}

async function timingSafeEqualStr(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(sa)),
    crypto.subtle.digest("SHA-256", enc.encode(sb)),
  ]);
  let eq;
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    eq = crypto.subtle.timingSafeEqual(da, db);
  } else {
    const la = new Uint8Array(da);
    const lb = new Uint8Array(db);
    let diff = la.length ^ lb.length;
    for (let i = 0; i < la.length; i++) diff |= la[i] ^ lb[i];
    eq = diff === 0;
  }
  return Boolean(sa && sb) && eq;
}

function parseAllowedTools(env) {
  try {
    const parsed = JSON.parse(env?.ALLOWED_TOOLS || "[]");
    if (!Array.isArray(parsed)) {
      logReject("invalid_allowed_tools");
      return new Set();
    }
    return new Set(parsed.filter((item) => typeof item === "string"));
  } catch {
    logReject("invalid_allowed_tools");
    return new Set();
  }
}

function parseUpstreamHeaders(env) {
  try {
    const parsed = JSON.parse(env?.UPSTREAM_HEADERS || "{}");
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      logReject("invalid_upstream_headers");
      return null;
    }
    return parsed;
  } catch {
    logReject("invalid_upstream_headers");
    return null;
  }
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s) {
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const raw = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}

function currentTokenVersion(env) {
  const v = String(env?.TOKEN_VERSION || "1").trim();
  return v || "1";
}

function isTokenVersionValid(payload, expectedVersion) {
  if (payload.v === undefined || payload.v === null) {
    return expectedVersion === "1";
  }
  return String(payload.v) === expectedVersion;
}

async function signToken(secret, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  return `${body}.${await hmac(secret, body)}`;
}

async function verifyToken(secret, token, expectedVersion) {
  if (!secret || typeof secret !== "string") {
    logReject("missing_token_secret");
    return null;
  }
  if (!expectedVersion || typeof expectedVersion !== "string") {
    logReject("missing_expected_token_version");
    return null;
  }
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const expect = await hmac(secret, body);
  if (!(await timingSafeEqualStr(expect, sig))) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
    if (!payload || typeof payload !== "object") return null;
    const now = Date.now();
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || now > payload.exp) {
      return null;
    }
    if (payload.abs_exp !== undefined) {
      if (typeof payload.abs_exp !== "number" || !Number.isFinite(payload.abs_exp) || now > payload.abs_exp) {
        logReject("token_abs_exp_exceeded", { type: payload.t || "unknown" });
        return null;
      }
    }
    if (!isTokenVersionValid(payload, expectedVersion)) {
      logReject("token_version_mismatch", { type: payload.t || "unknown", expected: expectedVersion });
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function parseM2mJwks(env) {
  const raw = String(env?.M2M_CLIENT_JWKS || "").trim();
  if (!raw) return { status: "unconfigured", keys: [] };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    logReject("m2m_jwks_invalid_json");
    return { status: "invalid_json", keys: [] };
  }
  const rawKeys = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.keys) ? parsed.keys : null;
  if (!rawKeys) {
    logReject("m2m_jwks_invalid_format");
    return { status: "invalid_format", keys: [] };
  }
  const keys = rawKeys.filter(
    (k) =>
      k &&
      k.kty === "EC" &&
      k.crv === "P-256" &&
      typeof k.x === "string" &&
      typeof k.y === "string" &&
      typeof k.kid === "string" &&
      k.kid.trim().length > 0 &&
      typeof k.sub === "string" &&
      k.sub.trim().length > 0,
  );
  return { status: "ok", keys };
}

function m2mAccessTokenTtlSecs(env) {
  const raw = Number(env?.M2M_ACCESS_TOKEN_TTL_SECS);
  if (Number.isFinite(raw) && raw >= 60 && raw <= 3600) return Math.floor(raw);
  return 900; // 15m default for headless M2M tokens
}

async function verifyPrivateKeyJwt(assertion, origin, env, expectedClientId = null) {
  const jwks = parseM2mJwks(env);
  if (jwks.status !== "ok") {
    if (jwks.status === "unconfigured") logReject("m2m_jwks_unconfigured");
    return null;
  }
  const keys = jwks.keys;
  if (keys.length === 0) {
    logReject("m2m_jwks_unconfigured");
    return null;
  }
  const parts = String(assertion || "").split(".");
  if (parts.length !== 3) {
    logReject("m2m_jwt_malformed");
    return null;
  }
  const [hdrB64, payB64, sigB64] = parts;
  let header;
  let payload;
  let sigBytes;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(hdrB64)));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(payB64)));
    sigBytes = b64urlDecode(sigB64);
  } catch {
    logReject("m2m_jwt_decode_error");
    return null;
  }
  if (!header || typeof header !== "object" || Array.isArray(header) || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    logReject("m2m_jwt_malformed");
    return null;
  }
  if (header.alg !== "ES256") {
    logReject("m2m_jwt_bad_alg");
    return null;
  }
  if (typeof header.kid !== "string" || header.kid.trim().length === 0) {
    logReject("m2m_jwt_missing_kid");
    return null;
  }
  const jwk = keys.find((k) => k.kid === header.kid) || null;
  if (!jwk) {
    logReject("m2m_jwt_unknown_kid");
    return null;
  }
  try {
    const pubKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      sigBytes,
      enc.encode(`${hdrB64}.${payB64}`),
    );
    if (!valid) {
      logReject("m2m_jwt_bad_signature");
      return null;
    }
  } catch {
    logReject("m2m_jwt_verify_error");
    return null;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.iss !== "string" || !payload.iss || payload.iss !== payload.sub) {
    logReject("m2m_jwt_bad_sub");
    return null;
  }
  if (expectedClientId && payload.sub !== expectedClientId) {
    logReject("m2m_jwt_client_id_mismatch");
    return null;
  }
  if (payload.sub !== jwk.sub) {
    logReject("m2m_jwt_jwk_sub_mismatch");
    return null;
  }
  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audList.includes(origin) && !audList.includes(`${origin}/token`)) {
    logReject("m2m_jwt_bad_aud");
    return null;
  }
  if (!Number.isFinite(payload.exp) || !Number.isFinite(payload.iat)) {
    logReject("m2m_jwt_missing_exp_iat");
    return null;
  }
  if (nowSec > payload.exp || payload.exp <= payload.iat || payload.iat > nowSec + 30 || payload.exp - payload.iat > 120) {
    logReject("m2m_jwt_lifetime_invalid");
    return null;
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || nowSec + 30 < payload.nbf) {
      logReject("m2m_jwt_not_yet_valid");
      return null;
    }
  }
  if (typeof payload.jti !== "string" || payload.jti.trim().length < 8) {
    logReject("m2m_jwt_missing_jti");
    return null;
  }
  return payload;
}

function parseAllowedRedirectOrigins(env) {
  const raw = String(env?.ALLOWED_REDIRECT_ORIGINS || "").trim();
  if (!raw) return null;
  let items;
  if (raw.startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      items = Array.isArray(parsed) ? parsed : [];
    } catch {
      return new Set();
    }
  } else {
    items = raw.split(",");
  }
  const set = new Set();
  for (const item of items) {
    const trimmed = String(item || "").trim();
    if (!trimmed) continue;
    try {
      set.add(new URL(trimmed).origin);
    } catch {
      // ignore invalid origin entries
    }
  }
  return set;
}

function isLoopbackHost(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

function isAllowedRedirectUri(rawUri, env) {
  if (!rawUri || typeof rawUri !== "string") return false;
  if (rawUri.includes("#")) return false;
  let parsed;
  try {
    parsed = new URL(rawUri);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.hash) return false;
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
    return false;
  }
  const allowedOrigins = parseAllowedRedirectOrigins(env);
  if (allowedOrigins !== null) {
    return allowedOrigins.has(parsed.origin);
  }
  // ALLOWED_REDIRECT_ORIGINS 未設定時は既定で許可しない（fail-closed）。
  return false;
}

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function authServerMetadata(origin, env) {
  const hasM2m = parseM2mJwks(env).keys.length > 0;
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/authorize`,
    token_endpoint: `${origin}/token`,
    registration_endpoint: `${origin}/register`,
    response_types_supported: ["code"],
    grant_types_supported: hasM2m
      ? ["authorization_code", "refresh_token", "client_credentials"]
      : ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: hasM2m
      ? ["none", "client_secret_post", "private_key_jwt"]
      : ["none", "client_secret_post"],
    ...(hasM2m ? { token_endpoint_auth_signing_alg_values_supported: ["ES256"] } : {}),
    scopes_supported: ["mcp"],
    authorization_response_iss_parameter_supported: true,
  };
}

function protectedResourceMetadata(origin) {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    scopes_supported: ["mcp"],
    bearer_methods_supported: ["header"],
  };
}

const AUTHORIZE_HIDDEN_KEYS = new Set([
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "scope",
  "code_challenge",
  "code_challenge_method",
  "resource",
]);

function authorizePage(params, error = "") {
  const hidden = Object.entries(params)
    .filter(([k, v]) => AUTHORIZE_HIDDEN_KEYS.has(k) && typeof v === "string")
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("\n");
  return new Response(
    `<!doctype html><html lang="ja"><meta charset="utf-8">
<title>承認</title>
<style>body{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem}
input[type=password]{width:100%;padding:.6rem;font-size:1rem}
button{margin-top:1rem;padding:.6rem 1.2rem;font-size:1rem}</style>
<h1>接続の承認</h1>
<p>この MCP サーバへのアクセスを許可します。承認コードを入力してください。</p>
${error ? `<p style="color:#b00">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/authorize">
${hidden}
<label>承認コード <input type="password" name="approval" autofocus></label>
<button type="submit">許可する</button>
</form></html>`,
    {
      status: error ? 401 : 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      },
    },
  );
}

function guardRequest(message, allow) {
  if (Array.isArray(message)) {
    for (const m of message) {
      const err = guardRequest(m, allow);
      if (err) return err;
    }
    return null;
  }
  if (message?.method === "tools/call" && !allow.has(message.params?.name)) {
    return { jsonrpc: "2.0", id: message.id ?? null, error: { code: -32601, message: `tool not allowed: ${message.params?.name}` } };
  }
  return null;
}

function filterResponse(message, allow) {
  if (Array.isArray(message)) return message.map((m) => filterResponse(m, allow));
  if (message?.result?.tools) {
    message.result.tools = message.result.tools.filter((t) => allow.has(t.name));
  }
  return message;
}

function filterBody(text, contentType, allow) {
  if (contentType.includes("text/event-stream")) {
    return text
      .split("\n")
      .map((line) => {
        if (!line.startsWith("data: ")) return line;
        try {
          return `data: ${JSON.stringify(filterResponse(JSON.parse(line.slice(6)), allow))}`;
        } catch {
          return line;
        }
      })
      .join("\n");
  }
  try {
    return JSON.stringify(filterResponse(JSON.parse(text), allow));
  } catch {
    return text;
  }
}

function parseMcpRpcResponse(text, contentType) {
  if (contentType.includes("text/event-stream")) {
    let last = null;
    for (const line of text.split("\n")) {
      if (!line.startsWith("data: ")) continue;
      try {
        const msg = JSON.parse(line.slice(6));
        if (msg && (msg.result !== undefined || msg.error !== undefined)) last = msg;
      } catch {
        // ignore non-JSON SSE lines
      }
    }
    return last;
  }
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_ACCESS_TOKEN_TTL_SECS = 86400; // 24h (avoids 1h mid-session MCP disconnects)
const REFRESH_TOKEN_TTL_MS = 30 * 86400_000;
const TOKEN_NO_STORE_HEADERS = { "Cache-Control": "no-store", Pragma: "no-cache" };
const DEFAULT_MAX_REFRESH_AGE_DAYS = 90;
const AUTH_RATE_LIMIT = 10;
const AUTH_RATE_WINDOW_MS = 5 * 60_000;
const REFRESH_RATE_LIMIT = 30;
const REFRESH_RATE_WINDOW_MS = 60_000;
const M2M_RATE_LIMIT = 30;
const M2M_RATE_WINDOW_MS = 60_000;
const M2M_JTI_WINDOW_MS = 180_000; // >= 120s max lifetime + 30s iat skew
const IDEMPOTENT_MCP_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "tools/list",
  "ping",
]);

function accessTokenTtlSecs(env) {
  const raw = Number(env?.ACCESS_TOKEN_TTL_SECS);
  if (Number.isFinite(raw) && raw >= 300 && raw <= 7 * 86400) return Math.floor(raw);
  return DEFAULT_ACCESS_TOKEN_TTL_SECS;
}

function maxRefreshAgeMs(env) {
  const raw = Number(env?.MAX_REFRESH_AGE_DAYS);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 365) return Math.floor(raw) * 86400_000;
  return DEFAULT_MAX_REFRESH_AGE_DAYS * 86400_000;
}

function isIdempotentMcpPayload(bodyText) {
  if (!bodyText) return false;
  try {
    const parsed = JSON.parse(bodyText);
    const items = Array.isArray(parsed) ? parsed : [parsed];
    return items.length > 0 && items.every((m) => typeof m?.method === "string" && IDEMPOTENT_MCP_METHODS.has(m.method));
  } catch {
    return false;
  }
}

function upstreamFetcher(env) {
  if (env?.UPSTREAM_SERVICE && typeof env.UPSTREAM_SERVICE.fetch === "function") {
    return (u, i) => env.UPSTREAM_SERVICE.fetch(u, i);
  }
  return fetch;
}

function upstreamTargetUrl(env, search = "") {
  const base = env?.UPSTREAM_URL || (env?.UPSTREAM_SERVICE ? "https://internal/mcp" : "");
  return base + search;
}

const DEFAULT_UPSTREAM_TIMEOUT_MS = 25000;
const LONG_UPSTREAM_TIMEOUT_MS = 100000;
const LONG_RUNNING_TOOL_NAMES = new Set(["pc.dsh_ask"]);

// INVARIANT: pc.dsh_ask は上流 (pc-bridge-mcp) で最大 90 秒かかる同期実行のため、
// ゲートウェイ側の上限はそれを上回る必要がある。25 秒のままでは AbortSignal が
// upstream fetch を打ち切り、クライアントには 502 として見える。
export function upstreamTimeoutMsForBody(bodyText) {
  if (!bodyText) return DEFAULT_UPSTREAM_TIMEOUT_MS;
  try {
    const parsed = JSON.parse(bodyText);
    const items = Array.isArray(parsed) ? parsed : [parsed];
    const longRunning = items.some(
      (m) => m?.method === "tools/call" && LONG_RUNNING_TOOL_NAMES.has(m?.params?.name),
    );
    return longRunning ? LONG_UPSTREAM_TIMEOUT_MS : DEFAULT_UPSTREAM_TIMEOUT_MS;
  } catch {
    return DEFAULT_UPSTREAM_TIMEOUT_MS;
  }
}

async function fetchUpstreamWithRetry(
  url,
  init,
  { idempotent = false, retries = 2, timeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS, fetcher = fetch } = {},
) {
  const maxAttempts = idempotent ? 1 + retries : 1;
  let lastErr = null;
  let lastResp = null;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt > 0) {
      await new Promise((r) => setTimeout(r, 250 * attempt));
    }
    try {
      const reqInit = { redirect: "manual", ...init, signal: init?.signal ?? AbortSignal.timeout(timeoutMs) };
      const resp = await fetcher(url, reqInit);
      if (!idempotent || (resp.status !== 502 && resp.status !== 503 && resp.status !== 504)) {
        if (lastResp) await lastResp.body?.cancel().catch(() => {});
        return resp;
      }
      if (lastResp) await lastResp.body?.cancel().catch(() => {});
      lastResp = resp;
    } catch (err) {
      if (err?.name === "TimeoutError") logReject("upstream_timeout", { timeout_ms: timeoutMs });
      lastErr = err;
    }
  }
  if (lastResp) return lastResp;
  throw lastErr || new Error("upstream fetch failed");
}

async function callUpstreamMcpRpc(env, rpcBody) {
  const headers = new Headers({
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  });
  const upstreamHeaders = parseUpstreamHeaders(env);
  if (!upstreamHeaders) {
    return { status: 500, parsed: null };
  }
  for (const [k, v] of Object.entries(upstreamHeaders)) {
    headers.set(k, String(v));
  }
  const bodyText = JSON.stringify(rpcBody);
  try {
    const upstream = await fetchUpstreamWithRetry(
      upstreamTargetUrl(env),
      { method: "POST", headers, body: bodyText },
      {
        idempotent: isIdempotentMcpPayload(bodyText),
        timeoutMs: upstreamTimeoutMsForBody(bodyText),
        fetcher: upstreamFetcher(env),
      },
    );
    const ctype = upstream.headers.get("content-type") || "";
    const text = await upstream.text();
    return { status: upstream.status, parsed: parseMcpRpcResponse(text, ctype) };
  } catch {
    return { status: 502, parsed: null };
  }
}

export class RateLimiter {
  constructor(state) {
    this.state = state;
    this._lock = Promise.resolve();
  }
  fetch(request) {
    const run = this._lock.then(() => this._handle(request));
    this._lock = run.catch(() => {});
    return run;
  }
  async _handle(request) {
    const url = new URL(request.url);
    const rawLimit = url.searchParams.get("limit");
    const rawWindow = url.searchParams.get("window");
    const limit = rawLimit === null ? 120 : Number(rawLimit);
    const windowMs = rawWindow === null ? 10000 : Number(rawWindow);
    if (!Number.isFinite(limit) || limit < 1 || !Number.isFinite(windowMs) || windowMs < 1) {
      return Response.json({ allowed: false }, { status: 400 });
    }
    const now = Date.now();
    let rec = await this.state.storage.get("rec");
    if (!rec || now - rec.start >= windowMs) rec = { start: now, count: 0 };
    rec.count += 1;
    await this.state.storage.put("rec", rec);
    return Response.json({ allowed: rec.count <= limit });
  }
}

async function checkRate(env, key, { limit = 120, windowMs = 10000, failClosed = false } = {}) {
  if (!env?.RATE_LIMITER) {
    if (failClosed) logReject("rate_limiter_binding_missing", { key_prefix: key.split(":")[0] });
    return !failClosed;
  }
  try {
    const stub = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(key));
    const res = await stub.fetch(`https://rate/check?limit=${limit}&window=${windowMs}`);
    if (!res.ok) {
      if (failClosed) logReject("rate_limiter_non_ok", { status: res.status });
      return !failClosed;
    }
    return Boolean((await res.json()).allowed);
  } catch {
    if (failClosed) logReject("rate_limiter_error");
    return !failClosed;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!(await checkRate(env, ip))) {
      logReject("global_rate_limited");
      return new Response("too many requests", { status: 429 });
    }

    const tokVer = currentTokenVersion(env);

    if (url.pathname === "/.well-known/oauth-authorization-server") return json(authServerMetadata(origin, env));
    if (url.pathname === "/.well-known/oauth-protected-resource" || url.pathname === "/.well-known/oauth-protected-resource/mcp") {
      return json(protectedResourceMetadata(origin));
    }

    if (url.pathname === "/register" && request.method === "POST") {
      const meta = await request.json().catch(() => ({}));
      const rawUris = Array.isArray(meta.redirect_uris) ? meta.redirect_uris : [];
      if (rawUris.some((u) => !isAllowedRedirectUri(u, env))) {
        logReject("invalid_redirect_uri", { path: "/register" });
        return json({ error: "invalid_redirect_uri" }, 400);
      }
      return json(
        {
          client_id: `mcp-${crypto.randomUUID()}`,
          client_secret: crypto.randomUUID().replace(/-/g, ""),
          client_id_issued_at: Math.floor(Date.now() / 1000),
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          redirect_uris: rawUris,
          scope: "mcp",
        },
        201,
      );
    }

    if (url.pathname === "/authorize") {
      let params;
      if (request.method === "POST") {
        try {
          params = Object.fromEntries(await request.formData());
        } catch {
          logReject("invalid_authorize_form");
          return new Response("invalid request", { status: 400 });
        }
      } else {
        params = Object.fromEntries(url.searchParams);
      }
      if (params.redirect_uri && !isAllowedRedirectUri(params.redirect_uri, env)) {
        logReject("invalid_redirect_uri", { path: "/authorize", method: request.method });
        return new Response("invalid redirect_uri", { status: 400 });
      }
      if (request.method === "GET") return authorizePage(params);
      if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
      if (!(await checkRate(env, `auth:${ip}`, { limit: AUTH_RATE_LIMIT, windowMs: AUTH_RATE_WINDOW_MS, failClosed: true }))) {
        logReject("authorize_rate_limited");
        return new Response("too many authorization attempts", { status: 429 });
      }
      const approval = typeof params.approval === "string" ? params.approval : "";
      if (!env.APPROVAL_CODE || !(await timingSafeEqualStr(approval, env.APPROVAL_CODE))) return authorizePage(params, "承認コードが違います");
      const clientId = typeof params.client_id === "string" ? params.client_id.trim() : "";
      const codeChallenge = typeof params.code_challenge === "string" ? params.code_challenge.trim() : "";
      const codeChallengeMethod = typeof params.code_challenge_method === "string" ? params.code_challenge_method : "";
      if (
        params.response_type !== "code" ||
        !clientId ||
        !isAllowedRedirectUri(params.redirect_uri, env) ||
        !codeChallenge ||
        (params.code_challenge_method !== undefined && typeof params.code_challenge_method !== "string") ||
        (codeChallengeMethod && codeChallengeMethod !== "S256")
      ) {
        logReject("invalid_authorize_request");
        return new Response("invalid request", { status: 400, headers: TOKEN_NO_STORE_HEADERS });
      }
      if (!env.TOKEN_SECRET || typeof env.TOKEN_SECRET !== "string") {
        logReject("missing_token_secret");
        return new Response("gateway misconfigured", { status: 500, headers: TOKEN_NO_STORE_HEADERS });
      }
      const code = await signToken(env.TOKEN_SECRET, {
        t: "code",
        v: tokVer,
        jti: crypto.randomUUID(),
        cid: clientId,
        ru: params.redirect_uri,
        cc: codeChallenge,
        exp: Date.now() + AUTH_CODE_TTL_MS,
      });
      const to = new URL(params.redirect_uri);
      to.searchParams.set("code", code);
      if (typeof params.state === "string" && params.state) to.searchParams.set("state", params.state);
      to.searchParams.set("iss", origin);
      return new Response(null, {
        status: 302,
        headers: {
          Location: to.toString(),
          ...TOKEN_NO_STORE_HEADERS,
          "Referrer-Policy": "no-referrer",
        },
      });
    }

    if (url.pathname === "/token" && request.method === "POST") {
      let form;
      try {
        form = await request.formData();
      } catch {
        logReject("invalid_token_form");
        return json({ error: "invalid_request" }, 400, TOKEN_NO_STORE_HEADERS);
      }
      const grant = form.get("grant_type");
      const secret = env.TOKEN_SECRET;
      if (grant === "authorization_code") {
        const payload = await verifyToken(secret, form.get("code"), tokVer);
        if (payload?.t !== "code") return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        if (typeof payload.jti !== "string" || payload.jti.trim().length < 8) {
          logReject("auth_code_missing_jti");
          return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        if (payload.cid !== form.get("client_id")) return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        if (payload.ru !== form.get("redirect_uri")) return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        const codeVerifier = String(form.get("code_verifier") || "");
        if (!codeVerifier) return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        const digest = b64url(await crypto.subtle.digest("SHA-256", enc.encode(codeVerifier)));
        if (!(await timingSafeEqualStr(digest, payload.cc))) return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        if (!(await checkRate(env, `code:${payload.jti}`, { limit: 1, windowMs: AUTH_CODE_TTL_MS + 60_000, failClosed: true }))) {
          logReject("auth_code_replayed");
          return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        const now = Date.now();
        const ttlSecs = accessTokenTtlSecs(env);
        const absExp = now + maxRefreshAgeMs(env);
        return json(
          {
            access_token: await signToken(secret, { t: "at", v: tokVer, cid: payload.cid, exp: now + ttlSecs * 1000 }),
            token_type: "Bearer",
            expires_in: ttlSecs,
            refresh_token: await signToken(secret, {
              t: "rt",
              v: tokVer,
              jti: crypto.randomUUID(),
              cid: payload.cid,
              exp: Math.min(now + REFRESH_TOKEN_TTL_MS, absExp),
              abs_exp: absExp,
            }),
            scope: "mcp",
          },
          200,
          TOKEN_NO_STORE_HEADERS,
        );
      }
      if (grant === "refresh_token") {
        if (!(await checkRate(env, `refresh:${ip}`, { limit: REFRESH_RATE_LIMIT, windowMs: REFRESH_RATE_WINDOW_MS, failClosed: true }))) {
          logReject("refresh_rate_limited");
          return json({ error: "temporarily_unavailable" }, 429, TOKEN_NO_STORE_HEADERS);
        }
        const payload = await verifyToken(secret, form.get("refresh_token"), tokVer);
        if (payload?.t !== "rt") return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        if (typeof payload.jti !== "string" || payload.jti.trim().length < 8) {
          logReject("refresh_missing_jti");
          return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        const clientId = form.get("client_id");
        if (payload.cid) {
          if (typeof clientId !== "string" || payload.cid !== clientId) {
            logReject("refresh_client_id_mismatch");
            return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
          }
        }
        const now = Date.now();
        const ttlSecs = accessTokenTtlSecs(env);
        const absExp = typeof payload.abs_exp === "number" ? payload.abs_exp : now + maxRefreshAgeMs(env);
        if (now > absExp) {
          logReject("refresh_abs_exp_exceeded");
          return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        const rtReplayWindowMs = Math.max(60_000, Math.min(REFRESH_TOKEN_TTL_MS + 60_000, Math.ceil(payload.exp - now) + 60_000));
        if (!(await checkRate(env, `rt:${payload.jti}`, { limit: 1, windowMs: rtReplayWindowMs, failClosed: true }))) {
          logReject("refresh_token_replayed");
          return json({ error: "invalid_grant" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        return json(
          {
            access_token: await signToken(secret, { t: "at", v: tokVer, cid: payload.cid, exp: now + ttlSecs * 1000 }),
            token_type: "Bearer",
            expires_in: ttlSecs,
            refresh_token: await signToken(secret, {
              t: "rt",
              v: tokVer,
              jti: crypto.randomUUID(),
              cid: payload.cid,
              exp: Math.min(now + REFRESH_TOKEN_TTL_MS, absExp),
              abs_exp: absExp,
            }),
            scope: "mcp",
          },
          200,
          TOKEN_NO_STORE_HEADERS,
        );
      }
      if (grant === "client_credentials") {
        if (!(await checkRate(env, `m2m:${ip}`, { limit: M2M_RATE_LIMIT, windowMs: M2M_RATE_WINDOW_MS, failClosed: true }))) {
          logReject("m2m_rate_limited");
          return json({ error: "temporarily_unavailable" }, 429, TOKEN_NO_STORE_HEADERS);
        }
        if (form.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") {
          logReject("m2m_bad_assertion_type");
          return json({ error: "invalid_client" }, 401, TOKEN_NO_STORE_HEADERS);
        }
        const assertion = form.get("client_assertion");
        const rawClientId = form.get("client_id");
        if (rawClientId !== null && (typeof rawClientId !== "string" || rawClientId.trim().length === 0)) {
          logReject("m2m_jwt_client_id_mismatch");
          return json({ error: "invalid_client" }, 401, TOKEN_NO_STORE_HEADERS);
        }
        const verified = await verifyPrivateKeyJwt(assertion, origin, env, rawClientId);
        if (!verified) return json({ error: "invalid_client" }, 401, TOKEN_NO_STORE_HEADERS);
        if (!(await checkRate(env, `jti:${verified.sub}:${verified.jti}`, { limit: 1, windowMs: M2M_JTI_WINDOW_MS, failClosed: true }))) {
          logReject("m2m_jwt_replayed", { sub: verified.sub });
          return json({ error: "invalid_client" }, 401, TOKEN_NO_STORE_HEADERS);
        }
        if (!secret || typeof secret !== "string") {
          logReject("missing_token_secret");
          return json({ error: "server_error" }, 500, TOKEN_NO_STORE_HEADERS);
        }
        const now = Date.now();
        const ttlSecs = m2mAccessTokenTtlSecs(env);
        return json(
          {
            access_token: await signToken(secret, { t: "at", v: tokVer, cid: verified.sub, m2m: true, exp: now + ttlSecs * 1000 }),
            token_type: "Bearer",
            expires_in: ttlSecs,
            scope: "mcp",
          },
          200,
          TOKEN_NO_STORE_HEADERS,
        );
      }
      return json({ error: "unsupported_grant_type" }, 400, TOKEN_NO_STORE_HEADERS);
    }

    if (url.pathname === "/mcp") {
      const auth = request.headers.get("Authorization") || "";
      const payload = await verifyToken(env.TOKEN_SECRET, auth.startsWith("Bearer ") ? auth.slice(7) : "", tokVer);
      if (payload?.t !== "at") {
        const hasBearer = auth.startsWith("Bearer ") && auth.length > 7;
        const wwwAuth = hasBearer
          ? `Bearer error="invalid_token", resource_metadata="${origin}/.well-known/oauth-protected-resource"`
          : `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`;
        return json({ error: "unauthorized" }, 401, {
          "WWW-Authenticate": wwwAuth,
          ...TOKEN_NO_STORE_HEADERS,
        });
      }

      const allow = parseAllowedTools(env);
      const upstreamHeaders = parseUpstreamHeaders(env);
      if (!upstreamHeaders) {
        return json(
          { jsonrpc: "2.0", id: null, error: { code: -32603, message: "gateway misconfigured" } },
          500,
          TOKEN_NO_STORE_HEADERS,
        );
      }
      const headers = new Headers();
      for (const h of ["content-type", "accept", "mcp-session-id", "mcp-protocol-version"]) {
        const v = request.headers.get(h);
        if (v) headers.set(h, v);
      }
      for (const [k, v] of Object.entries(upstreamHeaders)) headers.set(k, String(v));

      const init = { method: request.method, headers };
      if (!["GET", "HEAD"].includes(request.method)) {
        const bodyText = await request.text();
        if (bodyText.trim().length > 0) {
          let parsedBody;
          try {
            parsedBody = JSON.parse(bodyText);
          } catch {
            logReject("mcp_invalid_json");
            return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400, TOKEN_NO_STORE_HEADERS);
          }
          const blocked = guardRequest(parsedBody, allow);
          if (blocked) return json(blocked, 200, TOKEN_NO_STORE_HEADERS);
        }
        init.body = bodyText;
      }

      const idempotent = request.method === "POST" && isIdempotentMcpPayload(init.body);
      let upstream;
      try {
        upstream = await fetchUpstreamWithRetry(upstreamTargetUrl(env, url.search), init, {
          idempotent,
          timeoutMs: upstreamTimeoutMsForBody(init.body),
          fetcher: upstreamFetcher(env),
        });
      } catch {
        return json(
          { jsonrpc: "2.0", id: null, error: { code: -32000, message: "upstream unavailable" } },
          502,
          TOKEN_NO_STORE_HEADERS,
        );
      }
      const ctype = upstream.headers.get("content-type") || "";
      const text = await upstream.text();
      const out = new Headers();
      out.set("Content-Type", ctype || "application/json");
      out.set("Cache-Control", "no-store");
      const sid = upstream.headers.get("Mcp-Session-Id");
      if (sid) out.set("Mcp-Session-Id", sid);
      return new Response(filterBody(text, ctype, allow), { status: upstream.status, headers: out });
    }

    if (url.pathname.startsWith("/cli/")) {
      const hasM2m = parseM2mJwks(env).keys.length > 0;
      if (!env.CLI_TOKEN && !hasM2m) return new Response("not found", { status: 404 });
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      const staticOk = Boolean(env.CLI_TOKEN && (await timingSafeEqualStr(token, env.CLI_TOKEN)));
      const oauthPayload = !staticOk && token ? await verifyToken(env.TOKEN_SECRET, token, tokVer) : null;
      const oauthOk = Boolean(oauthPayload && oauthPayload.t === "at" && oauthPayload.m2m === true);
      if (!staticOk && !oauthOk) {
        return json({ error: "unauthorized" }, 401, TOKEN_NO_STORE_HEADERS);
      }
      const allow = parseAllowedTools(env);

      if (url.pathname === "/cli/tools" && request.method === "GET") {
        const { parsed } = await callUpstreamMcpRpc(env, { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
        if (!parsed || parsed.error || !Array.isArray(parsed.result?.tools)) {
          return json({ error: "upstream_error", detail: parsed?.error || null }, 502, TOKEN_NO_STORE_HEADERS);
        }
        return json({ tools: parsed.result.tools.filter((t) => allow.has(t.name)) }, 200, TOKEN_NO_STORE_HEADERS);
      }

      if (request.method === "POST") {
        let toolName = "";
        let args = {};
        const rawBody = (await request.text()).trim();
        if (url.pathname === "/cli/call") {
          let bodyObj;
          try {
            bodyObj = rawBody ? JSON.parse(rawBody) : {};
          } catch {
            return json({ error: "invalid JSON body" }, 400, TOKEN_NO_STORE_HEADERS);
          }
          if (!bodyObj || typeof bodyObj !== "object" || Array.isArray(bodyObj)) {
            return json({ error: "request body must be a JSON object" }, 400, TOKEN_NO_STORE_HEADERS);
          }
          toolName = typeof bodyObj.name === "string" ? bodyObj.name : "";
          args = bodyObj.arguments === undefined ? {} : bodyObj.arguments;
        } else {
          try {
            toolName = decodeURIComponent(url.pathname.slice("/cli/".length));
          } catch {
            return new Response("not found", { status: 404, headers: TOKEN_NO_STORE_HEADERS });
          }
          if (!toolName || toolName.includes("/")) return new Response("not found", { status: 404, headers: TOKEN_NO_STORE_HEADERS });
          if (rawBody) {
            try {
              args = JSON.parse(rawBody);
            } catch {
              return json({ error: "invalid JSON body" }, 400, TOKEN_NO_STORE_HEADERS);
            }
          }
        }
        if (!toolName || !allow.has(toolName)) {
          return json({ error: "tool not allowed", tool: toolName }, 403, TOKEN_NO_STORE_HEADERS);
        }
        if (!args || typeof args !== "object" || Array.isArray(args)) {
          return json({ error: "arguments must be a JSON object" }, 400, TOKEN_NO_STORE_HEADERS);
        }
        const { parsed } = await callUpstreamMcpRpc(env, {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: toolName, arguments: args },
        });
        if (!parsed) return json({ error: "upstream_invalid_response" }, 502, TOKEN_NO_STORE_HEADERS);
        if (parsed.error) return json({ ok: false, tool: toolName, error: parsed.error }, 502, TOKEN_NO_STORE_HEADERS);
        const result = parsed.result || {};
        const content = Array.isArray(result.content) ? result.content : [];
        const text = content
          .filter((c) => c && c.type === "text" && typeof c.text === "string")
          .map((c) => c.text)
          .join("\n");
        return json({ ok: !result.isError, tool: toolName, text, result }, 200, TOKEN_NO_STORE_HEADERS);
      }
      return json({ error: "method_not_allowed" }, 405, TOKEN_NO_STORE_HEADERS);
    }

    return new Response("not found", { status: 404 });
  },
};
