import { test, expect } from "@playwright/test";
import JSZip from "jszip";

test.describe("DeployDock End-to-End User Journey", () => {
  test("Landing -> Demo Auth -> Repo Search -> Scan -> Scorecard -> Studio -> ZIP -> History -> Logout -> 404", async ({
    page,
    request,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const serverFailures: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
    page.on("response", (res) => {
      if (res.status() >= 500) {
        serverFailures.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Health endpoint
    const healthRes = await request.get("/api/health");
    expect(healthRes.status()).toBe(200);
    const healthJson = await healthRes.json();
    expect(healthJson.status).toBe("healthy");

    // 2. Landing page (Desktop 1440x900) + page load timing check
    await page.setViewportSize({ width: 1440, height: 900 });
    const navStart = Date.now();
    await page.goto("/");
    const loadMs = Date.now() - navStart;
    expect(loadMs).toBeLessThan(2000);
    await expect(page.getByRole("heading", { name: /From Repository to Deployment/i })).toBeVisible();

    // Zero horizontal overflow on desktop
    const desktopOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth
    );
    expect(desktopOverflow).toBe(false);

    // 3. Launch Demo Workspace
    const launchBtn = page.getByRole("button", { name: /Launch Demo|Try Demo Workspace/i }).first();
    await launchBtn.click();
    await page.waitForURL("**/dashboard");
    await expect(page.getByRole("heading", { name: /Repository Security Dashboard/i })).toBeVisible();

    // 4. Repository search & filtering
    await expect(page.getByRole("heading", { name: "nimbus-commerce-web" })).toBeVisible();
    const searchInput = page.getByLabel("Search repositories");
    await searchInput.fill("pulse-ml");
    await expect(page.getByRole("heading", { name: "pulse-ml-gateway" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "nimbus-commerce-web" })).toBeHidden();
    await searchInput.fill("");

    // 5. Trigger real scan on nimbus-commerce-web (first repo card)
    await page.getByRole("button", { name: "Scan Repository" }).first().click();

    await page.waitForURL("**/scans/scn_*");
    await expect(page.getByText("Weighted Category Breakdown")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(/Pipeline Status:\s*completed/i)).toBeVisible({ timeout: 30_000 });

    // 6. Verify Secrets redaction (never shows raw AKIA key)
    await page.getByRole("tab", { name: /Secrets/i }).click();
    await expect(page.getByText(/REDACTED/i).first()).toBeVisible();
    const bodyText = await page.locator("body").innerText();
    expect(bodyText).not.toContain("AKIAIOSFODNN7EXAMPLE");

    // 7. Verify Remediation & Deployment Studio tabs
    await page.getByRole("tab", { name: /Remediation/i }).click();
    await expect(page.getByText(/Actionable Remediation Plan/i)).toBeVisible();

    await page.getByRole("tab", { name: /Deployment Studio/i }).click();
    await expect(page.getByText("Deployment Configuration Studio")).toBeVisible();
    await expect(page.getByRole("button", { name: "docker-compose.yml" })).toBeVisible();
    await page.getByRole("button", { name: "docker-compose.yml" }).click();
    await expect(page.getByText(/no-new-privileges:true/)).toBeVisible();

    // 8. Test in-browser editing, PDF export, and ZIP download integrity
    await page.getByRole("button", { name: "Edit Config" }).click();
    const editor = page.getByLabel("Edit docker-compose.yml");
    await expect(editor).toBeVisible();
    await page.getByRole("button", { name: "Preview" }).click();

    const pdfPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: /Export PDF Report/i }).click();
    const pdfDownload = await pdfPromise;
    expect(pdfDownload.suggestedFilename()).toContain("-security-scorecard.pdf");

    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: /Download ZIP/i }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toContain("-deploydock.zip");
    const path = await download.path();
    expect(path).toBeTruthy();
    const fs = await import("node:fs");
    const zipBuffer = fs.readFileSync(path!);
    const zip = await JSZip.loadAsync(zipBuffer);
    const entries = Object.keys(zip.files).filter((k) => !zip.files[k].dir);
    expect(entries.length).toBe(7);

    // 9. Mobile responsive check (390x844) on scan workspace
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth
    );
    expect(mobileOverflow).toBe(false);

    // 10. Scan History page
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/scans");
    await expect(page.getByRole("heading", { name: /Scan History/i })).toBeVisible();
    await expect(page.getByText("deploydock-demo/nimbus-commerce-web").first()).toBeVisible();

    // 11. Logout
    await page.goto("/dashboard");
    await page.getByRole("button", { name: /Sign out/i }).click();
    await page.waitForURL("**/");

    // Verify zero console/page/server errors across all normal flows
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(serverFailures).toEqual([]);

    // 12. Unknown route -> 404
    await page.goto("/this-route-does-not-exist");
    await expect(page.getByText(/404 — Route Not Found/i)).toBeVisible();
  });
});
