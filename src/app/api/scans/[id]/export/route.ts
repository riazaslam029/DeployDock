import { NextResponse } from "next/server";
import { buildVerifiedDeploymentZip } from "@/engine/zip-export";
import { getSessionUser } from "@/lib/auth";
import { getScanById } from "@/lib/db";
import { safeErrorMessage } from "@/lib/utils";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { id } = await context.params;
  const scan = getScanById(id);
  if (!scan) {
    return NextResponse.json({ detail: "Scan not found" }, { status: 404 });
  }
  if (scan.userId !== user.id) {
    return NextResponse.json({ detail: "Forbidden" }, { status: 403 });
  }
  if (!scan.configs || scan.status !== "completed") {
    return NextResponse.json(
      { detail: "Deployment package is only available after scan completes." },
      { status: 409 }
    );
  }

  try {
    const pkg = await buildVerifiedDeploymentZip(scan.repoFullName, scan.configs);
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
