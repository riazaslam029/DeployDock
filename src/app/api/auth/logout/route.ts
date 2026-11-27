import { NextResponse } from "next/server";
import { destroySessionCookie, getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";

export async function POST(request: Request) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }
  const user = await getSessionUser();
  await destroySessionCookie(user?.id);
  return NextResponse.json({ ok: true });
}
