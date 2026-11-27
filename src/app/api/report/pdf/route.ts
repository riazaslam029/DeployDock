import { NextResponse } from "next/server";
import { z } from "zod";
import { generateScorecardPdf } from "@/engine/pdf-report";
import { getSessionUser } from "@/lib/auth";
import { isOriginAllowed } from "@/lib/cors";
import type { ScanRecord } from "@/lib/types";
import { safeErrorMessage } from "@/lib/utils";

const PdfPayloadSchema = z.object({
  scan: z.record(z.unknown()),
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
    return NextResponse.json({ detail: "Invalid JSON payload" }, { status: 400 });
  }

  const parsed = PdfPayloadSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ detail: "Invalid scan payload" }, { status: 422 });
  }

  const scan = parsed.data.scan as unknown as ScanRecord;
  if (!scan.repoFullName || !scan.scorecard) {
    return NextResponse.json({ detail: "Completed scan scorecard required for PDF export" }, { status: 422 });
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
