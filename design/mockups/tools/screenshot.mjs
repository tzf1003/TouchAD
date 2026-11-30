// Renders every mockup screen in dark and light and writes PNGs to
// design/screenshots/. Usage:
//   npm run shots                 # all screens
//   npm run shots -- 06 07        # only screens whose name starts with 06 or 07
// Needs a local Chrome/Chromium; set CHROME_PATH if it is not auto-detected.
import { chromium } from "playwright-core";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(root, "../screenshots");
mkdirSync(outDir, { recursive: true });

const chromePath =
  process.env.CHROME_PATH ||
  [
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  ].find(existsSync);

// name → page + query. `platform` defaults to mac, `mode` to rw (write enabled).
export const SHOTS = [
  { name: "01-shell-macos-readonly", page: "overview.html", q: { platform: "mac", mode: "ro" } },
  { name: "01-shell-windows", page: "overview.html", q: { platform: "win" } },
  { name: "01-shell-global-search", page: "overview.html", q: { dialog: "search" } },
  { name: "01-shell-scope-switcher", page: "overview.html", q: { dialog: "scope" } },
  { name: "02-overview", page: "overview.html" },
  { name: "03-domains", page: "domains.html" },
  { name: "03-domains-connection-form", page: "domains.html", q: { dialog: "connection" } },
  { name: "03-domains-connection-diagnostics", page: "domains.html", q: { dialog: "connection", view: "failed" } },
  { name: "03-domains-plaintext-refused", page: "domains.html", q: { dialog: "connection", view: "refused" } },
  { name: "03-domains-transport-exceptions", page: "domains.html", q: { view: "allowed", alert: "plaintext" } },
  { name: "03-domains-connection-plaintext-allowed", page: "domains.html", q: { dialog: "connection", view: "allowed", alert: "plaintext" } },
  { name: "04-ldap-explorer", page: "ldap-explorer.html" },
  { name: "04-ldap-explorer-ldif-import", page: "ldap-explorer.html", q: { dialog: "ldif" } },
  { name: "05-computers", page: "computers.html" },
  { name: "05-computers-grouped-selection", page: "computers.html", q: { view: "grouped" } },
  { name: "06-computer-overview", page: "computer-detail.html", q: { view: "overview" } },
  { name: "06-computer-properties", page: "computer-detail.html", q: { view: "properties" } },
  { name: "06-computer-terminal", page: "computer-detail.html", q: { view: "terminal" } },
  { name: "06-computer-files", page: "computer-detail.html", q: { view: "files" } },
  { name: "06-computer-processes", page: "computer-detail.html", q: { view: "processes" } },
  { name: "06-computer-services", page: "computer-detail.html", q: { view: "services" } },
  { name: "06-computer-event-logs", page: "computer-detail.html", q: { view: "events" } },
  { name: "06-computer-task-history", page: "computer-detail.html", q: { view: "history" } },
  { name: "07-tasks", page: "tasks.html" },
  { name: "07-tasks-batch-confirm", page: "tasks.html", q: { view: "batch" } },
  { name: "07-tasks-high-risk-confirm", page: "tasks.html", q: { view: "batch", dialog: "risk" } },
  { name: "07-tasks-system-confirm", page: "tasks.html", q: { view: "batch", dialog: "native" } },
  { name: "07-tasks-system-confirm-windows", page: "tasks.html", q: { view: "batch", dialog: "native", platform: "win" } },
  { name: "07-tasks-approvals", page: "tasks.html", q: { view: "approvals" } },
  { name: "08-audit-logs", page: "audit-logs.html" },
  { name: "08-credentials", page: "credentials.html" },
  { name: "08-mcp-server", page: "mcp-server.html" },
  { name: "08-settings", page: "settings.html" },
  { name: "09-states", page: "states.html", fullPage: true },
  { name: "09-states-offline-host", page: "computer-detail.html", q: { view: "terminal", state: "offline" } },
];

const only = process.argv.slice(2);
const shots = only.length ? SHOTS.filter((s) => only.some((p) => s.name.startsWith(p))) : SHOTS;

const browser = await chromium.launch({ executablePath: chromePath, args: ["--force-color-profile=srgb"] });
const viewport = { width: 1440, height: 900 };

for (const theme of ["dark", "light"]) {
  const context = await browser.newContext({ viewport, deviceScaleFactor: 1, colorScheme: theme });
  const page = await context.newPage();
  page.on("console", (m) => {
    if (m.type() === "warning" || m.type() === "error") console.log(`  [${m.type()}] ${m.text()}`);
  });
  page.on("pageerror", (e) => console.log(`  [pageerror] ${e.message}`));
  for (const shot of shots) {
    const url = pathToFileURL(join(root, shot.page));
    const q = { theme, platform: "mac", mode: "rw", shot: "1", ...(shot.q || {}) };
    for (const [k, v] of Object.entries(q)) url.searchParams.set(k, v);
    await page.goto(url.href);
    await page.evaluate(() => document.fonts.ready);
    if (shot.fullPage) {
      // The shell is a fixed-height app window; grow the window to fit the page content.
      const height = await page.evaluate(() => {
        const main = document.querySelector("#page");
        const scroller = main.querySelector("[data-scroll]") || main;
        return Math.ceil(scroller.scrollHeight + (window.innerHeight - scroller.clientHeight));
      });
      await page.setViewportSize({ width: viewport.width, height: Math.max(height, viewport.height) });
    }
    await page.addStyleTag({ content: "*,*::before,*::after{animation:none!important;transition:none!important}" });
    const file = join(outDir, `${shot.name}-${theme}.png`);
    await page.screenshot({ path: file });
    if (shot.fullPage) await page.setViewportSize(viewport);
    console.log(`${shot.name}-${theme}.png`);
  }
  await context.close();
}
await browser.close();
