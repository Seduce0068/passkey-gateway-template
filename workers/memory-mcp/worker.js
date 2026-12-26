// memory-mcp: 標準 memory MCP（9 ツール）を Durable Object で提供する。
// 認証: Authorization: Bearer <MEMORY_TOKEN>
// env:
//   MEMORY_TOKEN          Bearer 認証トークン
//   MEMORY                MemoryStore Durable Object バインディング
//   RATE_LIMITER          RateLimiter Durable Object バインディング
//   RATE_LIMIT_FAIL_OPEN  (任意) "true" の場合のみ RateLimiter 障害時に fail-open（既定は fail-closed）
const TOKEN_HEADER = "Authorization";
const AUTH_FAIL_RATE_LIMIT = 20;
const AUTH_FAIL_RATE_WINDOW_MS = 60_000;
const AUTHED_RATE_LIMIT = 120;
const AUTHED_RATE_WINDOW_MS = 10_000;

function logReject(reason, detail = {}) {
  console.warn(JSON.stringify({ event: "memory_mcp_reject", reason, ...detail }));
}

const encoder = new TextEncoder();

async function timingSafeEqualStr(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(sa)),
    crypto.subtle.digest("SHA-256", encoder.encode(sb)),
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

const TOOLS = [
  {
    name: "create_entities",
    description: "Create multiple new entities in the knowledge graph",
    inputSchema: {
      type: "object",
      properties: {
        entities: {
          type: "array",
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              entityType: { type: "string" },
              observations: { type: "array", items: { type: "string" } },
            },
            required: ["name", "entityType", "observations"],
          },
        },
      },
      required: ["entities"],
    },
  },
  {
    name: "create_relations",
    description: "Create multiple new relations between entities",
    inputSchema: {
      type: "object",
      properties: {
        relations: {
          type: "array",
          items: {
            type: "object",
            properties: {
              from: { type: "string" },
              to: { type: "string" },
              relationType: { type: "string" },
            },
            required: ["from", "to", "relationType"],
          },
        },
      },
      required: ["relations"],
    },
  },
  {
    name: "add_observations",
    description: "Add new observations to existing entities",
    inputSchema: {
      type: "object",
      properties: {
        observations: {
          type: "array",
          items: {
            type: "object",
            properties: {
              entityName: { type: "string" },
              contents: { type: "array", items: { type: "string" } },
            },
            required: ["entityName", "contents"],
          },
        },
      },
      required: ["observations"],
    },
  },
  {
    name: "delete_entities",
    description: "Delete entities and their relations",
    inputSchema: {
      type: "object",
      properties: { entityNames: { type: "array", items: { type: "string" } } },
      required: ["entityNames"],
    },
  },
  {
    name: "delete_observations",
    description: "Delete specific observations from entities",
    inputSchema: {
      type: "object",
      properties: {
        deletions: {
          type: "array",
          items: {
            type: "object",
            properties: {
              entityName: { type: "string" },
              observations: { type: "array", items: { type: "string" } },
            },
            required: ["entityName", "observations"],
          },
        },
      },
      required: ["deletions"],
    },
  },
  {
    name: "delete_relations",
    description: "Delete specific relations",
    inputSchema: {
      type: "object",
      properties: {
        relations: {
          type: "array",
          items: {
            type: "object",
            properties: {
              from: { type: "string" },
              to: { type: "string" },
              relationType: { type: "string" },
            },
            required: ["from", "to", "relationType"],
          },
        },
      },
      required: ["relations"],
    },
  },
  {
    name: "read_graph",
    description: "Read the entire knowledge graph",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "search_nodes",
    description: "Search for nodes by query",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string" } },
      required: ["query"],
    },
  },
  {
    name: "open_nodes",
    description: "Open specific nodes by name",
    inputSchema: {
      type: "object",
      properties: { names: { type: "array", items: { type: "string" } } },
      required: ["names"],
    },
  },
];

function emptyGraph() {
  return { entities: [], relations: [] };
}

function applyOp(graph, op, args) {
  const g = graph;
  const entities = g.entities;
  const relations = g.relations;

  const find = (name) => entities.find((e) => e.name === name);

  switch (op) {
    case "create_entities": {
      const created = [];
      for (const e of args.entities || []) {
        const cur = find(e.name);
        if (cur) {
          for (const o of e.observations || []) if (!cur.observations.includes(o)) cur.observations.push(o);
        } else {
          entities.push({ name: e.name, entityType: e.entityType, observations: [...(e.observations || [])] });
          created.push(e.name);
        }
      }
      return { created, total: entities.length };
    }
    case "create_relations": {
      const added = [];
      for (const r of args.relations || []) {
        const exists = relations.some((x) => x.from === r.from && x.to === r.to && x.relationType === r.relationType);
        if (!exists) {
          relations.push({ from: r.from, to: r.to, relationType: r.relationType });
          added.push(`${r.from}->${r.to}`);
        }
      }
      return { added };
    }
    case "add_observations": {
      const added = [];
      const missing = [];
      for (const o of args.observations || []) {
        const e = find(o.entityName);
        if (!e) {
          missing.push(o.entityName);
          continue;
        }
        for (const c of o.contents || []) {
          if (!e.observations.includes(c)) {
            e.observations.push(c);
            added.push({ entityName: o.entityName, content: c });
          }
        }
      }
      return { added, missing };
    }
    case "delete_entities": {
      const names = new Set(args.entityNames || []);
      g.entities = entities.filter((e) => !names.has(e.name));
      g.relations = relations.filter((r) => !names.has(r.from) && !names.has(r.to));
      return { deleted: [...names] };
    }
    case "delete_observations": {
      const removed = [];
      for (const d of args.deletions || []) {
        const e = find(d.entityName);
        if (!e) continue;
        const drop = new Set(d.observations || []);
        e.observations = e.observations.filter((o) => !drop.has(o));
        removed.push({ entityName: d.entityName, count: drop.size });
      }
      return { removed };
    }
    case "delete_relations": {
      let count = 0;
      for (const r of args.relations || []) {
        const before = g.relations.length;
        g.relations = g.relations.filter(
          (x) => !(x.from === r.from && x.to === r.to && x.relationType === r.relationType),
        );
        count += before - g.relations.length;
      }
      return { deleted: count };
    }
    case "read_graph":
      return g;
    case "search_nodes": {
      const q = String(args.query || "").toLowerCase();
      const matched = g.entities.filter(
        (e) =>
          e.name.toLowerCase().includes(q) ||
          String(e.entityType).toLowerCase().includes(q) ||
          e.observations.some((o) => String(o).toLowerCase().includes(q)),
      );
      const names = new Set(matched.map((e) => e.name));
      return {
        entities: matched,
        relations: g.relations.filter((r) => names.has(r.from) && names.has(r.to)),
      };
    }
    case "open_nodes": {
      const names = new Set(args.names || []);
      return {
        entities: g.entities.filter((e) => names.has(e.name)),
        relations: g.relations.filter((r) => names.has(r.from) && names.has(r.to)),
      };
    }
    default:
      throw new Error(`unknown op: ${op}`);
  }
}

const READ_ONLY_OPS = new Set(["read_graph", "search_nodes", "open_nodes"]);

export class MemoryStore {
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
    const body = await request.json();
    const graph = (await this.state.storage.get("graph")) || emptyGraph();
    const result = applyOp(graph, body.op, body.args || {});
    if (!READ_ONLY_OPS.has(body.op)) {
      await this.state.storage.put("graph", graph);
    }
    return Response.json({ ok: true, result });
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

function isRateLimitFailOpen(env) {
  return String(env?.RATE_LIMIT_FAIL_OPEN || "").trim().toLowerCase() === "true";
}

async function checkRate(env, key, { limit = AUTHED_RATE_LIMIT, windowMs = AUTHED_RATE_WINDOW_MS } = {}) {
  const failOpen = isRateLimitFailOpen(env);
  const keyPrefix = String(key || "").split(":")[0] || "unknown";
  if (!env?.RATE_LIMITER) {
    logReject("rate_limiter_binding_missing", { key_prefix: keyPrefix, fail_open: failOpen });
    return failOpen;
  }
  try {
    const stub = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(key));
    const res = await stub.fetch(`https://rate/check?limit=${limit}&window=${windowMs}`);
    if (!res.ok) {
      logReject("rate_limiter_non_ok", { status: res.status, key_prefix: keyPrefix, fail_open: failOpen });
      return failOpen;
    }
    return Boolean((await res.json()).allowed);
  } catch (err) {
    logReject("rate_limiter_error", {
      key_prefix: keyPrefix,
      fail_open: failOpen,
      message: String(err?.message || err),
    });
    return failOpen;
  }
}

function jsonRpc(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function textResult(payload, isError = false) {
  return { content: [{ type: "text", text: JSON.stringify(payload) }], ...(isError ? { isError: true } : {}) };
}

async function handle(message, env) {
  if (!message || typeof message !== "object" || Array.isArray(message)) {
    return jsonRpcError(null, -32600, "invalid request");
  }
  const { id, method, params } = message;
  if (method === "initialize") {
    return jsonRpc(id, {
      protocolVersion: params?.protocolVersion || "2025-06-18",
      capabilities: { tools: {} },
      serverInfo: { name: "memory-mcp", version: "1.0.0" },
    });
  }
  if (method === "notifications/initialized") return null;
  if (method === "ping") return jsonRpc(id, {});
  if (method === "tools/list") return jsonRpc(id, { tools: TOOLS });
  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};
    if (!TOOLS.some((t) => t.name === name)) {
      return jsonRpcError(id, -32601, `unknown tool: ${name}`);
    }
    try {
      const stub = env.MEMORY.get(env.MEMORY.idFromName("graph"));
      const res = await stub.fetch("https://memory/op", {
        method: "POST",
        body: JSON.stringify({ op: name, args }),
      });
      const data = await res.json();
      return jsonRpc(id, textResult(data.result));
    } catch (e) {
      return jsonRpc(id, textResult({ error: String(e) }, true));
    }
  }
  return jsonRpcError(id, -32601, `unknown method: ${method}`);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/mcp") return new Response("not found", { status: 404 });
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });

    const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
    const auth = request.headers.get(TOKEN_HEADER) || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const authenticated = Boolean(env.MEMORY_TOKEN && (await timingSafeEqualStr(token, env.MEMORY_TOKEN)));

    if (!authenticated) {
      const failKey = cfIp ? `authfail:ip:${cfIp}` : "authfail:no-ip";
      if (!(await checkRate(env, failKey, { limit: AUTH_FAIL_RATE_LIMIT, windowMs: AUTH_FAIL_RATE_WINDOW_MS }))) {
        logReject("auth_fail_rate_limited", { has_ip: Boolean(cfIp) });
        return new Response(JSON.stringify({ error: "too many requests" }), {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "60", "Cache-Control": "no-store" },
        });
      }
      return new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json", "WWW-Authenticate": "Bearer", "Cache-Control": "no-store" },
      });
    }

    const authedKey = cfIp ? `authed:ip:${cfIp}` : "authed:no-ip";
    if (!(await checkRate(env, authedKey, { limit: AUTHED_RATE_LIMIT, windowMs: AUTHED_RATE_WINDOW_MS }))) {
      logReject("authed_rate_limited", { has_ip: Boolean(cfIp) });
      return new Response(JSON.stringify({ error: "too many requests" }), {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": "10", "Cache-Control": "no-store" },
      });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify(jsonRpcError(null, -32700, "parse error")), {
        status: 400,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }
    if (Array.isArray(body) && body.length === 0) {
      return new Response(JSON.stringify(jsonRpcError(null, -32600, "empty batch")), {
        status: 400,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }
    const messages = Array.isArray(body) ? body : [body];
    const out = [];
    for (const m of messages) {
      const res = await handle(m, env);
      if (res) out.push(res);
    }
    if (out.length === 0) return new Response(null, { status: 202, headers: { "Cache-Control": "no-store" } });
    return new Response(JSON.stringify(Array.isArray(body) ? out : out[0]), {
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  },
};
