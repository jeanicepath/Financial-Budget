import { getStore } from "@netlify/blobs";
import type { Config, Context } from "@netlify/functions";
import {
  getConfiguredPin,
  NO_STORE_HEADERS,
  SESSION_COOKIE,
  verifySessionCookie,
} from "../lib/auth.mts";

const STATE_KEY = "planner-2027-state";

interface PlannerState {
  initialBalances: Record<string, number>;
  initialAssets: Record<string, number>;
  categories: Record<string, string[]>;
  transactions: Array<Record<string, unknown>>;
}

function isValidPlannerState(value: unknown): value is PlannerState {
  if (!value || typeof value !== "object") return false;
  const obj = value as Record<string, unknown>;
  return (
    Boolean(obj.initialBalances) &&
    typeof obj.initialBalances === "object" &&
    Boolean(obj.initialAssets) &&
    typeof obj.initialAssets === "object" &&
    Boolean(obj.categories) &&
    typeof obj.categories === "object" &&
    Array.isArray(obj.transactions)
  );
}

function openPlannerStore(context: Context) {
  const deployContext = context.deploy.context || "production";
  const safeContext = deployContext.replace(/[^a-zA-Z0-9_-]/g, "-");
  const storeName =
    safeContext === "production"
      ? "finance-planner-prod"
      : `finance-planner-${safeContext}`;
  return getStore({ name: storeName, consistency: "strong" });
}

export default async (req: Request, context: Context) => {
  const pin = getConfiguredPin();
  if (!pin) {
    return Response.json(
      {
        error: "PIN_NOT_CONFIGURED",
        message: "Environment variable APP_PIN belum diatur di Netlify.",
      },
      { status: 503, headers: NO_STORE_HEADERS }
    );
  }

  const authenticated = await verifySessionCookie(
    context.cookies.get(SESSION_COOKIE),
    pin
  );
  if (!authenticated) {
    return Response.json(
      { error: "UNAUTHORIZED", message: "Silakan masukkan PIN Anda." },
      { status: 401, headers: NO_STORE_HEADERS }
    );
  }

  const store = openPlannerStore(context);

  if (req.method === "GET") {
    const clientEtag = req.headers.get("if-none-match") || undefined;
    const entry = await store.getWithMetadata(STATE_KEY, {
      type: "json",
      etag: clientEtag,
    });

    if (entry === null) {
      return Response.json(
        { exists: false, data: null, etag: null, updatedAt: null },
        { status: 200, headers: NO_STORE_HEADERS }
      );
    }

    if (clientEtag && entry.etag === clientEtag) {
      return new Response(null, {
        status: 304,
        headers: {
          ...NO_STORE_HEADERS,
          etag: entry.etag,
        },
      });
    }

    const updatedAt =
      typeof entry.metadata?.updatedAt === "string"
        ? entry.metadata.updatedAt
        : null;

    return Response.json(
      {
        exists: true,
        data: entry.data,
        etag: entry.etag,
        updatedAt,
      },
      {
        status: 200,
        headers: {
          ...NO_STORE_HEADERS,
          ...(entry.etag ? { etag: entry.etag } : {}),
        },
      }
    );
  }

  if (req.method === "PUT") {
    let body: { data?: unknown };
    try {
      body = (await req.json()) as { data?: unknown };
    } catch {
      return Response.json(
        { error: "INVALID_JSON", message: "Format data tidak valid." },
        { status: 400, headers: NO_STORE_HEADERS }
      );
    }

    if (!isValidPlannerState(body.data)) {
      return Response.json(
        { error: "INVALID_STATE", message: "Struktur data Finance Planner tidak valid." },
        { status: 400, headers: NO_STORE_HEADERS }
      );
    }

    const updatedAt = new Date().toISOString();
    const result = await store.setJSON(STATE_KEY, body.data, {
      metadata: { updatedAt },
    });

    let etag = result.etag ?? null;
    if (!etag) {
      const meta = await store.getMetadata(STATE_KEY);
      etag = meta?.etag ?? null;
    }

    return Response.json(
      { ok: true, etag, updatedAt },
      {
        status: 200,
        headers: {
          ...NO_STORE_HEADERS,
          ...(etag ? { etag } : {}),
        },
      }
    );
  }

  return new Response("Method Not Allowed", {
    status: 405,
    headers: NO_STORE_HEADERS,
  });
};

export const config: Config = {
  path: "/api/state",
  method: ["GET", "PUT"],
};
