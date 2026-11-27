import { NextResponse } from "next/server";
import { createSessionCookie, getOrCreateDemoUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";

export async function POST(request: Request) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }
  const user = await getOrCreateDemoUser();
  await createSessionCookie(user);
  return NextResponse.json({ user }, { status: 200 });
}
