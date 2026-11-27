import { NextResponse } from "next/server";
import { z } from "zod";
import { buildVerifiedDeploymentZip } from "@/engine/zip-export";
import { getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";
import { safeErrorMessage } from "@/lib/utils";

const ExportPayloadSchema = z.object({
  repoFullName: z.string().trim().min(1).max(200),
  configs: z.object({
    dockerfile: z.string(),
    dockerCompose: z.string(),
    nginxConf: z.string(),
    dockerignore: z.string(),
    envExample: z.string(),
    deploySh: z.string(),
    readmeMd: z.string(),
    validationNotes: z.array(z.string()),
  }),
});

export async function POST(request: Request) {
  if (!isOriginAllowed(request)) {
    return NextResponse.json({ detail: "Origin not allowed" }, { status: 403 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = ExportPayloadSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ detail: "Invalid deployment bundle payload" }, { status: 422 });
  }

  try {
    const pkg = await buildVerifiedDeploymentZip(parsed.data.repoFullName, parsed.data.configs);
    return new NextResponse(new Uint8Array(pkg.buffer), {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": `attachment; filename="${pkg.filename}"`,
        "Content-Length": String(pkg.byteLength),
        "X-DeployDock-SHA256": pkg.sha256,
        "X-DeployDock-Files": String(pkg.entries.length),
      },
    });
  } catch (error) {
    return NextResponse.json(
      { detail: safeErrorMessage(error, "Failed to generate deployment ZIP") },
      { status: 500 }
    );
  }
}
