const SESSION_COOKIE = "fp_session";
const SESSION_TTL_SEC = 60 * 60 * 24 * 30; // 30 days
const SESSION_TTL_MS = SESSION_TTL_SEC * 1000;
const KEY_SALT = "finance-planner-2027-cf-session-v1";
const STATE_ROW_ID = "main";

const NO_STORE_HEADERS = {
  "cache-control": "no-store, no-cache, must-revalidate",
  pragma: "no-cache",
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...NO_STORE_HEADERS,
      ...extraHeaders,
    },
  });
}

function getConfiguredPin(env) {
  const raw = typeof env.APP_PIN === "string" ? env.APP_PIN.trim() : "";
  return raw.length > 0 ? raw : null;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256Bytes(value) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return new Uint8Array(digest);
}

async function verifyPin(inputPin, actualPin) {
  const [a, b] = await Promise.all([sha256Bytes(inputPin), sha256Bytes(actualPin)]);
  return constantTimeEqual(a, b);
}

async function hmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(`${KEY_SALT}:${secret}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

async function createSessionToken(pin) {
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const sig = await hmacHex(pin, `fp:${expiresAt}`);
  return `${expiresAt}.${sig}`;
}

function readCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return undefined;
}

async function verifySessionCookie(request, pin) {
  const cookieValue = readCookie(request, SESSION_COOKIE);
  if (!cookieValue) return false;
  const parts = cookieValue.split(".");
  if (parts.length !== 2) return false;
  const [expStr, sigHex] = parts;
  const expiresAt = Number(expStr);
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return false;
  const expectedSig = await hmacHex(pin, `fp:${expiresAt}`);
  const enc = new TextEncoder();
  return constantTimeEqual(enc.encode(sigHex), enc.encode(expectedSig));
}

function buildSetCookieHeader(request, token) {
  const isHttps = new URL(request.url).protocol === "https:";
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${SESSION_TTL_SEC}`,
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

function buildClearCookieHeader(request) {
  const isHttps = new URL(request.url).protocol === "https:";
  const attrs = [
    `${SESSION_COOKIE}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0",
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

function isValidPlannerState(value) {
  if (!value || typeof value !== "object") return false;
  return (
    Boolean(value.initialBalances) &&
    typeof value.initialBalances === "object" &&
    Boolean(value.initialAssets) &&
    typeof value.initialAssets === "object" &&
    Boolean(value.categories) &&
    typeof value.categories === "object" &&
    Array.isArray(value.transactions)
  );
}

async function ensureTable(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS planner_state (
        id TEXT PRIMARY KEY,
        data_json TEXT NOT NULL,
        etag TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`
    )
    .run();
}

async function handleAuth(request, env) {
  const pin = getConfiguredPin(env);

  if (request.method === "GET") {
    if (!pin) {
      return jsonResponse({ configured: false, authenticated: false });
    }
    const authenticated = await verifySessionCookie(request, pin);
    return jsonResponse({ configured: true, authenticated });
  }

  if (request.method === "DELETE") {
    return jsonResponse(
      { configured: Boolean(pin), authenticated: false },
      200,
      { "set-cookie": buildClearCookieHeader(request) }
    );
  }

  if (request.method === "POST") {
    if (!pin) {
      return jsonResponse(
        {
          error: "PIN_NOT_CONFIGURED",
          message: "Secret APP_PIN belum diatur di Cloudflare Workers.",
        },
        503
      );
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(
        { error: "INVALID_JSON", message: "Format permintaan tidak valid." },
        400
      );
    }

    const submitted = typeof body?.pin === "string" ? body.pin.trim() : "";
    if (!submitted) {
      return jsonResponse(
        { error: "PIN_REQUIRED", message: "Masukkan PIN terlebih dahulu." },
        400
      );
    }

    const ok = await verifyPin(submitted, pin);
    if (!ok) {
      return jsonResponse(
        { error: "INVALID_PIN", message: "PIN salah. Coba lagi." },
        401
      );
    }

    const token = await createSessionToken(pin);
    return jsonResponse(
      { configured: true, authenticated: true },
      200,
      { "set-cookie": buildSetCookieHeader(request, token) }
    );
  }

  return new Response("Method Not Allowed", { status: 405, headers: NO_STORE_HEADERS });
}

async function handleState(request, env) {
  const pin = getConfiguredPin(env);
  if (!pin) {
    return jsonResponse(
      {
        error: "PIN_NOT_CONFIGURED",
        message: "Secret APP_PIN belum diatur di Cloudflare Workers.",
      },
      503
    );
  }

  const authenticated = await verifySessionCookie(request, pin);
  if (!authenticated) {
    return jsonResponse(
      { error: "UNAUTHORIZED", message: "Silakan masukkan PIN Anda." },
      401
    );
  }

  if (!env.DB) {
    console.error(JSON.stringify({ event: "missing_d1_binding" }));
    return jsonResponse(
      { error: "DB_NOT_BOUND", message: "Binding database D1 (DB) belum terhubung." },
      500
    );
  }

  if (request.method === "GET") {
    let row;
    try {
      row = await env.DB.prepare(
        "SELECT data_json, etag, updated_at FROM planner_state WHERE id = ?"
      )
        .bind(STATE_ROW_ID)
        .first();
    } catch {
      await ensureTable(env.DB);
      row = null;
    }

    if (!row) {
      return jsonResponse({ exists: false, data: null, etag: null, updatedAt: null });
    }

    const clientEtag = request.headers.get("if-none-match") || "";
    if (clientEtag && clientEtag === row.etag) {
      return new Response(null, {
        status: 304,
        headers: { ...NO_STORE_HEADERS, etag: row.etag },
      });
    }

    return jsonResponse(
      {
        exists: true,
        data: JSON.parse(row.data_json),
        etag: row.etag,
        updatedAt: row.updated_at,
      },
      200,
      { etag: row.etag }
    );
  }

  if (request.method === "PUT") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse(
        { error: "INVALID_JSON", message: "Format data tidak valid." },
        400
      );
    }

    if (!isValidPlannerState(body?.data)) {
      return jsonResponse(
        { error: "INVALID_STATE", message: "Struktur data Finance Planner tidak valid." },
        400
      );
    }

    const serialized = JSON.stringify(body.data);
    const updatedAt = new Date().toISOString();
    const digestHex = bytesToHex(await sha256Bytes(serialized));
    const etag = `"${digestHex.slice(0, 24)}"`;

    try {
      await env.DB.prepare(
        `INSERT INTO planner_state (id, data_json, etag, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           data_json = excluded.data_json,
           etag = excluded.etag,
           updated_at = excluded.updated_at`
      )
        .bind(STATE_ROW_ID, serialized, etag, updatedAt)
        .run();
    } catch {
      await ensureTable(env.DB);
      await env.DB.prepare(
        `INSERT INTO planner_state (id, data_json, etag, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           data_json = excluded.data_json,
           etag = excluded.etag,
           updated_at = excluded.updated_at`
      )
        .bind(STATE_ROW_ID, serialized, etag, updatedAt)
        .run();
    }

    return jsonResponse({ ok: true, etag, updatedAt }, 200, { etag });
  }

  return new Response("Method Not Allowed", { status: 405, headers: NO_STORE_HEADERS });
}

const GITHUB_RAW_INDEX =
  "https://raw.githubusercontent.com/jeanicepath/Financial-Budget/main/public/index.html";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/api/auth") {
        return await handleAuth(request, env);
      }
      if (url.pathname === "/api/state") {
        return await handleState(request, env);
      }
      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }
      if (
        (request.method === "GET" || request.method === "HEAD") &&
        (url.pathname === "/" || url.pathname === "/index.html")
      ) {
        const upstream = await fetch(GITHUB_RAW_INDEX, {
          cf: { cacheEverything: true, cacheTtl: 60 },
        });
        if (!upstream.ok) {
          return new Response("Unable to load app UI", { status: 502 });
        }
        return new Response(request.method === "HEAD" ? null : upstream.body, {
          status: 200,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=60",
          },
        });
      }
      return new Response("Not Found", { status: 404 });
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "worker_error",
          path: url.pathname,
          method: request.method,
          error: err instanceof Error ? err.message : String(err),
        })
      );
      return jsonResponse(
        { error: "INTERNAL_ERROR", message: "Terjadi kesalahan pada server." },
        500
      );
    }
  },
};
