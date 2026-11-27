import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";
import { getEnvConfig } from "./config";
import { decryptSecret, generateId } from "./crypto";
import { clearUserToken, getUserEncryptedToken, upsertUser } from "./db";
import type { SessionUser } from "./types";

export const SESSION_COOKIE_NAME = "deploydock_session";
export const OAUTH_STATE_COOKIE_NAME = "deploydock_oauth_state";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

function getJwtKey(): Uint8Array {
  const { sessionSecret } = getEnvConfig();
  return new TextEncoder().encode(sessionSecret);
}

export async function signSessionToken(user: SessionUser): Promise<string> {
  return new SignJWT({
    sub: user.id,
    githubId: user.githubId,
    login: user.login,
    name: user.name,
    avatarUrl: user.avatarUrl,
    mode: user.mode,
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${SESSION_TTL_SECONDS}s`)
    .sign(getJwtKey());
}

export async function verifySessionToken(token: string): Promise<SessionUser | null> {
  try {
    const { payload } = await jwtVerify(token, getJwtKey());
    if (!payload.sub || !payload.login || !payload.githubId) return null;
    return {
      id: String(payload.sub),
      githubId: String(payload.githubId),
      login: String(payload.login),
      name: String(payload.name || payload.login),
      avatarUrl: String(payload.avatarUrl || ""),
      mode: payload.mode === "demo" ? "demo" : "oauth",
    };
  } catch {
    return null;
  }
}

export async function getSessionUser(): Promise<SessionUser | null> {
  const cookieStore = await cookies();
  const raw = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!raw) return null;
  return verifySessionToken(raw);
}

export async function createSessionCookie(user: SessionUser): Promise<void> {
  const token = await signSessionToken(user);
  const cookieStore = await cookies();
  const { isProd } = getEnvConfig();
  cookieStore.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: isProd,
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
}

export async function destroySessionCookie(userId?: string): Promise<void> {
  if (userId) {
    clearUserToken(userId);
  }
  const cookieStore = await cookies();
  cookieStore.delete(SESSION_COOKIE_NAME);
  cookieStore.delete(OAUTH_STATE_COOKIE_NAME);
}

export function getGitHubTokenForUser(userId: string): string | null {
  const encrypted = getUserEncryptedToken(userId);
  if (!encrypted) return null;
  try {
    return decryptSecret(encrypted);
  } catch {
    return null;
  }
}

export async function getOrCreateDemoUser(): Promise<SessionUser> {
  const user = upsertUser({
    id: generateId("usr"),
    githubId: "demo-deploydock-user",
    login: "deploydock-demo",
    name: "Demo Security Engineer",
    avatarUrl: "https://avatars.githubusercontent.com/u/9919?v=4",
    mode: "demo",
    encryptedToken: null,
  });
  return user;
}
