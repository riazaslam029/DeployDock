import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import type { ScanRecord } from "@/lib/types";

function wrapText(text: string, maxChars: number): string[] {
  const words = text.replace(/\s+/g, " ").trim().split(" ");
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    if ((current + " " + word).trim().length <= maxChars) {
      current = (current + " " + word).trim();
    } else {
      if (current) lines.push(current);
      current = word.slice(0, maxChars);
    }
  }
  if (current) lines.push(current);
  return lines;
}

export async function generateScorecardPdf(scan: ScanRecord): Promise<{
  buffer: Buffer;
  filename: string;
}> {
  const doc = await PDFDocument.create();
  const fontRegular = await doc.embedFont(StandardFonts.Helvetica);
  const fontBold = await doc.embedFont(StandardFonts.HelveticaBold);
  const fontMono = await doc.embedFont(StandardFonts.Courier);

  let page = doc.addPage([612, 792]); // US Letter
  let y = 744;

  const ensureSpace = (needed: number) => {
    if (y - needed < 56) {
      page = doc.addPage([612, 792]);
      y = 744;
    }
  };

  const drawTextLine = (
    text: string,
    opts: { x?: number; size?: number; bold?: boolean; mono?: boolean; color?: [number, number, number] } = {}
  ) => {
    const { x = 48, size = 10, bold = false, mono = false, color = [0.12, 0.16, 0.23] } = opts;
    ensureSpace(size + 8);
    // Strip non-WinAnsi characters safely so pdf-lib never throws
    const safe = text.replace(/[^\x20-\x7E]/g, "-");
    page.drawText(safe, {
      x,
      y,
      size,
      font: mono ? fontMono : bold ? fontBold : fontRegular,
      color: rgb(color[0], color[1], color[2]),
    });
    y -= size + 6;
  };

  // Header Banner
  page.drawRectangle({
    x: 0,
    y: 716,
    width: 612,
    height: 76,
    color: rgb(0.04, 0.07, 0.13),
  });
  page.drawText("DEPLOYDOCK SECURITY SCORECARD", {
    x: 48,
    y: 756,
    size: 16,
    font: fontBold,
    color: rgb(0.38, 0.65, 0.98),
  });
  page.drawText(`${scan.repoFullName} (${scan.branch})  |  Generated ${new Date().toISOString().slice(0, 10)}`, {
    x: 48,
    y: 734,
    size: 10,
    font: fontMono,
    color: rgb(0.75, 0.82, 0.92),
  });

  y = 688;

  // Overall Score Summary
  const score = scan.scorecard?.overallScore ?? 0;
  const grade = scan.scorecard?.grade ?? "N/A";
  drawTextLine(`OVERALL SECURITY SCORE: ${score}/100  (Grade ${grade})`, {
    size: 14,
    bold: true,
    color: [0.06, 0.25, 0.58],
  });
  if (scan.analysis) {
    drawTextLine(
      `Stack: ${scan.analysis.frameworkLabel} (${scan.analysis.primaryLanguage})  |  Dependencies: ${scan.analysis.dependencies.length}  |  Files Scanned: ${scan.analysis.filesScanned}`,
      { size: 10, color: [0.3, 0.35, 0.45] }
    );
  }
  y -= 6;

  // Category Breakdown
  if (scan.scorecard) {
    drawTextLine("WEIGHTED CATEGORY BREAKDOWN", { size: 12, bold: true });
    for (const cat of scan.scorecard.categories) {
      drawTextLine(
        `- ${cat.label} (${cat.weight}% weight): ${cat.score}/100 (${cat.weightedContribution} pts)`,
        { size: 10, mono: true }
      );
      for (const ded of cat.deductions.slice(0, 2)) {
        for (const line of wrapText(`  * ${ded}`, 86)) {
          drawTextLine(line, { x: 60, size: 9, color: [0.45, 0.48, 0.55] });
        }
      }
    }
    y -= 8;
  }

  // Vulnerabilities
  drawTextLine(`OSV VULNERABILITIES (${scan.vulnerabilities.length})`, { size: 12, bold: true });
  if (scan.vulnerabilities.length === 0) {
    drawTextLine("No known dependency vulnerabilities reported by Google OSV.", { size: 10 });
  } else {
    for (const v of scan.vulnerabilities.slice(0, 20)) {
      const cve = v.aliases.find((a) => a.startsWith("CVE-")) || v.osvId;
      drawTextLine(
        `[${v.severity}] ${v.packageName}@${v.installedVersion} (${cve})${v.fixedVersion ? ` -> Fix: ${v.fixedVersion}` : ""}`,
        { size: 9.5, bold: true }
      );
      for (const line of wrapText(v.summary, 90)) {
        drawTextLine(line, { x: 60, size: 9, color: [0.32, 0.36, 0.44] });
      }
    }
  }
  y -= 8;

  // Redacted Secrets
  drawTextLine(`EXPOSED SECRETS AUDIT (${scan.secrets.length})`, { size: 12, bold: true });
  if (scan.secrets.length === 0) {
    drawTextLine("No exposed secrets detected.", { size: 10 });
  } else {
    for (const s of scan.secrets.slice(0, 15)) {
      drawTextLine(
        `[${s.severity}] ${s.category} at ${s.filePath}:${s.lineNumber} (${s.redactedMatch})`,
        { size: 9.5, mono: true, color: [0.68, 0.12, 0.2] }
      );
      for (const line of wrapText(s.recommendation, 90)) {
        drawTextLine(line, { x: 60, size: 9, color: [0.32, 0.36, 0.44] });
      }
    }
  }
  y -= 8;

  // Remediations
  drawTextLine(`TOP REMEDIATIONS (${scan.remediations.length})`, { size: 12, bold: true });
  for (const r of scan.remediations.slice(0, 10)) {
    drawTextLine(`[${r.severity}] ${r.title}`, { size: 9.5, bold: true });
    for (const line of wrapText(r.recommendedFix, 90)) {
      drawTextLine(line, { x: 60, size: 9, color: [0.32, 0.36, 0.44] });
    }
    if (r.upgradeCommand) {
      drawTextLine(`Command: ${r.upgradeCommand}`, { x: 60, size: 9, mono: true, color: [0.1, 0.35, 0.7] });
    }
  }

  const bytes = await doc.save();
  const slug = scan.repoFullName.replace(/[^A-Za-z0-9_.-]+/g, "-");
  return {
    buffer: Buffer.from(bytes),
    filename: `${slug}-security-scorecard.pdf`,
  };
}
