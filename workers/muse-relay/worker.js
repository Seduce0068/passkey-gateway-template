// muse-relay: Muse からの 1 本のトークンを受け、Access と HA の資格情報を注入して
// https://ha-api.example.invalid/api/* へ転送する。HA 側の二層認証はそのまま残す。
// 既定で /api/* の読み書き（POST 含む）を許可する。緊急時のみ ALLOW_WRITE=false で読み取り専用化できる。
// per-IP のレート制限は Durable Object で行う（Free プランの rate limit ルールは 1 本までで枯渇済み）。
const TARGET = "https://ha-api.example.invalid";
const RATE_LIMIT = 60; // requests
const RATE_WINDOW_MS = 10000; // per 10s per IP

const encoder = new TextEncoder();
const UPSTREAM_TIMEOUT_MS = 25000;

function hasControlChar(s) {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function isSafeApiPath(pathname) {
  if (!pathname.startsWith("/api/")) return false;
  // Reject encoded slashes, backslashes, dot-segments, or control characters that could escape /api/ upstream.
  if (/%2e|%2f|%5c|\\/i.test(pathname) || hasControlChar(pathname)) return false;
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return false;
  }
  if (!decoded.startsWith("/api/") || decoded.includes("\\") || hasControlChar(decoded)) return false;
  const segments = decoded.split("/");
  return !segments.some((seg) => seg === "." || seg === "..");
}

async function safeEqual(a, b) {
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(da, db);
  }
  const la = new Uint8Array(da);
  const lb = new Uint8Array(db);
  let diff = la.length ^ lb.length;
  for (let i = 0; i < la.length; i++) diff |= la[i] ^ lb[i];
  return diff === 0;
}

// 固定ウィンドウのカウンタ。IP ごとに 1 インスタンス。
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
    const limit = rawLimit === null ? RATE_LIMIT : Number(rawLimit);
    const windowMs = rawWindow === null ? RATE_WINDOW_MS : Number(rawWindow);
    if (!Number.isFinite(limit) || limit < 1 || !Number.isFinite(windowMs) || windowMs < 1) {
      return Response.json({ allowed: false, retryAfter: 1, count: 0 }, { status: 400 });
    }
    const now = Date.now();
    let rec = await this.state.storage.get("rec");
    if (!rec || now - rec.start >= windowMs) {
      rec = { start: now, count: 0 };
    }
    rec.count += 1;
    await this.state.storage.put("rec", rec);
    const retryAfter = Math.max(1, Math.ceil((rec.start + windowMs - now) / 1000));
    return Response.json({ allowed: rec.count <= limit, retryAfter, count: rec.count });
  }
}

async function checkRate(env, ip) {
  try {
    const stub = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(ip));
    const res = await stub.fetch(`https://rate/check?limit=${RATE_LIMIT}&window=${RATE_WINDOW_MS}`);
    return await res.json();
  } catch {
    // 制限側の障害で本経路を止めない（fail-open）
    return { allowed: true };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!isSafeApiPath(url.pathname)) {
      return new Response("not found", { status: 404 });
    }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const rl = await checkRate(env, ip);
    if (!rl.allowed) {
      return new Response("too many requests", {
        status: 429,
        headers: { "Retry-After": String(rl.retryAfter || 1) },
      });
    }

    const auth = request.headers.get("Authorization") || "";
    if (!env.RELAY_TOKEN || !(await safeEqual(auth, `Bearer ${env.RELAY_TOKEN}`))) {
      return new Response("unauthorized", { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
    }

    const readOnly = env.ALLOW_WRITE === "false";
    const method = request.method;
    const allowed = readOnly
      ? ["GET", "HEAD"]
      : ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
    if (!allowed.includes(method)) {
      return new Response("method not allowed", { status: 405 });
    }

    if (!env.ACCESS_CLIENT_ID || !env.ACCESS_CLIENT_SECRET || !env.HA_TOKEN) {
      return new Response("upstream not configured", { status: 500 });
    }

    const headers = new Headers();
    const ct = request.headers.get("Content-Type");
    if (ct) headers.set("Content-Type", ct);
    const accept = request.headers.get("Accept");
    if (accept) headers.set("Accept", accept);
    headers.set("CF-Access-Client-Id", env.ACCESS_CLIENT_ID);
    headers.set("CF-Access-Client-Secret", env.ACCESS_CLIENT_SECRET);
    headers.set("Authorization", `Bearer ${env.HA_TOKEN}`);

    const init = { method, headers, redirect: "manual", signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) };
    if (!["GET", "HEAD"].includes(method)) {
      init.body = await request.arrayBuffer();
    }

    let res;
    try {
      res = await fetch(TARGET + url.pathname + url.search, init);
    } catch {
      return new Response("bad gateway", { status: 502 });
    }
    const out = new Headers(res.headers);
    out.delete("set-cookie");
    out.delete("cf-access-jwt-assertion");
    out.set("Cache-Control", "no-store");
    return new Response(res.body, { status: res.status, headers: out });
  },
};
