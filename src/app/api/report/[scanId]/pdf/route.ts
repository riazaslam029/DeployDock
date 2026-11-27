import { NextResponse } from "next/server";
import { generateScorecardPdf } from "@/engine/pdf-report";
import { getSessionUser } from "@/lib/auth";
import { getScanById } from "@/lib/db";
import { safeErrorMessage } from "@/lib/utils";

export async function GET(
  _request: Request,
  context: { params: Promise<{ scanId: string }> }
) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ detail: "Authentication required" }, { status: 401 });
  }

  const { scanId } = await context.params;
  const scan = getScanById(scanId);
  if (!scan) {
    return NextResponse.json({ detail: "Scan not found" }, { status: 404 });
  }
  if (scan.userId !== user.id) {
    return NextResponse.json({ detail: "Forbidden" }, { status: 403 });
  }
  if (!scan.scorecard || scan.status !== "completed") {
    return NextResponse.json({ detail: "Scan is not completed yet" }, { status: 409 });
  }

  try {
    const pdf = await generateScorecardPdf(scan);
    return new NextResponse(new Uint8Array(pdf.buffer), {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": `attachment; filename="${pdf.filename}"`,
        "Content-Length": String(pdf.buffer.byteLength),
      },
    });
  } catch (error) {
    return NextResponse.json(
      { detail: safeErrorMessage(error, "Failed to generate PDF report") },
      { status: 500 }
    );
  }
}
