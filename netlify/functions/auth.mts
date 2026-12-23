import type { Config, Context } from "@netlify/functions";
import {
  clearSessionCookie,
  createSessionToken,
  getConfiguredPin,
  NO_STORE_HEADERS,
  SESSION_COOKIE,
  setSessionCookie,
  verifyPin,
  verifySessionCookie,
} from "../lib/auth.mts";

export default async (req: Request, context: Context) => {
  const pin = getConfiguredPin();

  if (req.method === "GET") {
    if (!pin) {
      return Response.json(
        { configured: false, authenticated: false },
        { status: 200, headers: NO_STORE_HEADERS }
      );
    }
    const authenticated = await verifySessionCookie(
      context.cookies.get(SESSION_COOKIE),
      pin
    );
    return Response.json(
      { configured: true, authenticated },
      { status: 200, headers: NO_STORE_HEADERS }
    );
  }

  if (req.method === "DELETE") {
    clearSessionCookie(context);
    return Response.json(
      { configured: Boolean(pin), authenticated: false },
      { status: 200, headers: NO_STORE_HEADERS }
    );
  }

  if (req.method === "POST") {
    if (!pin) {
      return Response.json(
        {
          error: "PIN_NOT_CONFIGURED",
          message: "Environment variable APP_PIN belum diatur di Netlify.",
        },
        { status: 503, headers: NO_STORE_HEADERS }
      );
    }

    let body: { pin?: unknown };
    try {
      body = (await req.json()) as { pin?: unknown };
    } catch {
      return Response.json(
        { error: "INVALID_JSON", message: "Format permintaan tidak valid." },
        { status: 400, headers: NO_STORE_HEADERS }
      );
    }

    const submitted = typeof body.pin === "string" ? body.pin.trim() : "";
    if (!submitted) {
      return Response.json(
        { error: "PIN_REQUIRED", message: "Masukkan PIN terlebih dahulu." },
        { status: 400, headers: NO_STORE_HEADERS }
      );
    }

    const ok = await verifyPin(submitted, pin);
    if (!ok) {
      return Response.json(
        { error: "INVALID_PIN", message: "PIN salah. Coba lagi." },
        { status: 401, headers: NO_STORE_HEADERS }
      );
    }

    const token = await createSessionToken(pin);
    setSessionCookie(req, context, token);
    return Response.json(
      { configured: true, authenticated: true },
      { status: 200, headers: NO_STORE_HEADERS }
    );
  }

  return new Response("Method Not Allowed", {
    status: 405,
    headers: NO_STORE_HEADERS,
  });
};

export const config: Config = {
  path: "/api/auth",
  method: ["GET", "POST", "DELETE"],
};
