import type { Context } from "@netlify/functions";

export const SESSION_COOKIE = "fp_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 30; // 30 days
const KEY_SALT = "finance-planner-2027-session-v1";

export const NO_STORE_HEADERS: Record<string, string> = {
  "cache-control": "no-store, no-cache, must-revalidate",
  pragma: "no-cache",
};

export function getConfiguredPin(): string | null {
  const raw = Netlify.env.get("APP_PIN");
  if (!raw) return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256(value: string): Promise<Uint8Array> {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return new Uint8Array(digest);
}

export async function verifyPin(inputPin: string, actualPin: string): Promise<boolean> {
  const [a, b] = await Promise.all([sha256(inputPin), sha256(actualPin)]);
  return constantTimeEqual(a, b);
}

async function hmacHex(secret: string, message: string): Promise<string> {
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

export async function createSessionToken(pin: string): Promise<string> {
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const sig = await hmacHex(pin, `fp:${expiresAt}`);
  return `${expiresAt}.${sig}`;
}

export async function verifySessionCookie(
  cookieValue: string | undefined,
  pin: string
): Promise<boolean> {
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

export function setSessionCookie(req: Request, context: Context, token: string): void {
  const isHttps = new URL(req.url).protocol === "https:";
  context.cookies.set({
    name: SESSION_COOKIE,
    value: token,
    httpOnly: true,
    secure: isHttps,
    sameSite: "Lax",
    path: "/",
    maxAge: Math.floor(SESSION_TTL_MS / 1000),
  });
}

export function clearSessionCookie(context: Context): void {
  context.cookies.delete({
    name: SESSION_COOKIE,
    path: "/",
  });
}
