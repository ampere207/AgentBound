import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import { demoApprovals, demoAudit, demoGraph } from "../lib/demo.ts";

const base = "http://127.0.0.1:3171";
const server = spawn("python3", ["-m", "http.server", "3171", "--bind", "127.0.0.1", "--directory", "out"], { stdio: "ignore" });
let browser;
try {
  for (let attempt = 0; ; attempt++) {
    if (server.exitCode !== null || attempt === 40) throw new Error("Static dashboard server did not start. Run npm run build first.");
    const response = await fetch(base, { signal: AbortSignal.timeout(500) }).catch(() => null);
    if (response?.ok) break;
    await delay(250);
  }

  browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  page.setDefaultTimeout(8000);
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await page.goto(base);
  await page.getByRole("heading", { name: "Security overview" }).waitFor();
  await page.getByLabel("Interactive capability path diagram").getByText("model/local").waitFor();
  if (process.env.DASHBOARD_SCREENSHOT) await page.screenshot({ path: process.env.DASHBOARD_SCREENSHOT });
  await page.getByRole("button", { name: "Next path" }).click();
  await page.getByText("2 of 4").waitFor();

  const file = page.getByLabel("Evidence file");
  const upload = (name, text) => file.setInputFiles({ name, mimeType: "application/json", buffer: Buffer.from(text) });
  await upload("broken.json", "{");
  await page.getByRole("alert").getByText(/valid AgentBound/).waitFor();
  await page.getByText("Demo evidence").waitFor();

  await upload("graph.json", JSON.stringify({ ...demoGraph, agent: "imported-agent" }));
  await page.getByRole("heading", { name: "Risk paths" }).waitFor();
  await page.getByText("imported-agent").waitFor();
  await upload("after.json", JSON.stringify({ ...demoGraph, agent:"imported-agent", findings:demoGraph.findings.slice(1) }));
  await page.getByText("0 added · 1 removed").waitFor();
  await page.getByText("Removed", { exact: true }).waitFor();

  await upload("trace.jsonl", demoAudit.map((event) => JSON.stringify(event)).join("\n"));
  await page.getByLabel("Decision", { exact: true }).selectOption("deny");
  await page.getByRole("row").filter({ hasText: "flow_confidentiality" }).waitFor();
  assert.equal(await page.getByRole("row").filter({ hasText: "flow_model" }).count(), 0);

  await upload("review.json", JSON.stringify(demoApprovals[0]));
  await page.getByRole("heading", { name: "Approval records" }).waitFor();
  await page.getByRole("cell", { name: "pending" }).waitFor();
  await page.getByRole("button", { name: "Use demo" }).click();
  await page.getByRole("heading", { name: "Security overview" }).waitFor();

  await page.route("**/v1/ops/snapshot?*", route => route.fulfill({json: {role: "observer", at: new Date().toISOString(), events: demoAudit}}));
  await page.getByRole("button", {name:"Live operations"}).click();
  await page.getByLabel("Operator token").fill("synthetic");
  await page.getByRole("button",{name:"Connect",exact:true}).click();
  await page.getByText(/Live · observer/).waitFor();
  await page.getByRole("button",{name:"Disconnect"}).click();
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  assert.deepEqual(pageErrors, []);
  console.log("Dashboard browser smoke check passed");
} finally {
  if (browser) await browser.close();
  server.kill();
}
