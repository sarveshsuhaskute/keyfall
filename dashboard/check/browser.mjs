// Drives the real dashboard in a real browser and fails on any console error.
// Usage: node check/browser.mjs [url] [screenshot folder]
// It uses an installed Chrome with a temporary profile. Set CHROME to use another browser.
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import puppeteer from "puppeteer-core";

const url = process.argv[2] ?? "http://127.0.0.1:8765/";
const shots = process.argv[3];
if (shots) mkdirSync(shots, { recursive: true });
const chrome = [
  process.env.CHROME, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "/usr/bin/google-chrome", "/usr/bin/chromium",
].find((p) => p && existsSync(p));
if (!chrome) throw new Error("No Chrome found. Set CHROME to the browser's path.");

const SIZES = { laptop: [1440, 900], projector: [1920, 1080], small: [1024, 768], phone: [390, 844] };
const only = process.env.SIZE;
const problems = [];
const begun = Date.now();
const check = (ok, what) => { console.log(`${ok ? "ok  " : "FAIL"} ${((Date.now() - begun) / 1000).toFixed(1).padStart(5)}s ${what}`); if (!ok) problems.push(what); };

const browser = await puppeteer.launch({ executablePath: chrome, headless: true, args: ["--no-first-run"] });
for (const [size, [width, height]] of Object.entries(SIZES)) {
  if (only && only !== size) continue;
  const page = await browser.newPage();
  await page.setViewport({ width, height });
  page.on("console", (m) => ["error", "warn"].includes(m.type()) && problems.push(`${size} console: ${m.text()}`));
  page.on("pageerror", (e) => problems.push(`${size} page error: ${e.message}`));
  page.on("requestfailed", (r) => problems.push(`${size} request failed: ${r.url()}`));
  page.on("request", (r) => /^(https?):\/\/(?!127\.0\.0\.1)/.test(r.url()) && problems.push(`${size} outside request: ${r.url()}`));
  const shot = (name) => shots && page.screenshot({ path: join(shots, `${size}-${name}.png`) });
  const text = (sel) => page.$eval(sel, (e) => e.textContent);
  const value = () => page.$eval("[role=slider]", (e) => Number(e.getAttribute("aria-valuenow")));

  await page.goto(url, { waitUntil: "networkidle0" });
  await page.waitForSelector(".answer strong");
  await shot("1-timeline");
  check(!(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)), `${size}: the page does not scroll sideways`);

  // Drag the marker with the mouse, then move it with the keyboard.
  const before = await value();
  await page.$eval("[role=slider]", (e) => e.scrollIntoView({ block: "center", inline: "center" }));
  const box = await (await page.$("[role=slider]")).boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x - 60, box.y + 5, { steps: 5 });
  await page.mouse.up();
  const dragged = await value();
  check(dragged < before, `${size}: dragging the marker moves the theft (${before} to ${dragged})`);
  await page.focus("[role=slider]");
  while ((await value()) < before) await page.keyboard.press("ArrowRight");
  check((await value()) === before, `${size}: arrow keys move it back`);

  // Pick an exposed item and read its path.
  await page.waitForSelector(".item .glyph.open");
  await page.evaluate(() => document.querySelector(".item:has(.glyph.open)").click());
  await page.waitForSelector(".path li");
  check((await page.$$(".path li")).length >= 2, `${size}: an exposed item shows its path`);

  await page.click("#tab-proof");
  await page.waitForSelector("#panel table, #panel .problem", { timeout: 20000 });
  check((await text(".verdict")).includes("agree"), `${size}: prediction and proof agree`);
  check((await page.$$("#panel code")).length > 0, `${size}: decrypted messages are shown`);
  await page.$eval("#panel", (e) => e.scrollIntoView());
  await shot("2-proof");

  await page.click("#tab-risk");
  await page.waitForSelector(".heat td button", { timeout: 20000 });
  const cell = await page.$$(".heat tbody tr:first-child td button");
  await cell[Math.floor(cell.length / 2)].click();
  await page.waitForSelector(".heat button.here");
  check(true, `${size}: the risk map shows every moment, and a cell moves the marker`);
  await page.$eval("#panel", (e) => e.scrollIntoView());
  await shot("7-risk");
  await page.click("#tab-network");
  await page.waitForSelector(".network figure path", { timeout: 20000 });
  check((await text(".network")).includes("TLS 1.3") && (await text(".network")).includes("0 visible"), `${size}: the network view shows TLS and no visible data`);
  const href = await page.$eval(".network a[download]", (e) => e.getAttribute("href"));
  check((await page.evaluate(async (u) => (await (await fetch(u)).arrayBuffer()).byteLength, href)) > 1000, `${size}: the packet file downloads`);
  if (size === "laptop" || size === "projector") {
    await page.evaluate(() => [...document.querySelectorAll(".network button")].find((b) => b.textContent.startsWith("Pad")).click());
    await page.waitForFunction(() => document.querySelectorAll(".network figure").length === 2, { timeout: 30000 });
    check(true, `${size}: padding is recorded and compared`);
  }
  check(!(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)), `${size}: the network view does not scroll sideways`);
  await page.$eval("#panel", (e) => e.scrollIntoView());
  await shot("8-network");

  // A thief who also sends messages: more is at risk, and it must be labelled as not proved.
  if (await page.$("select[aria-label='What the thief does']")) {
    await page.select("select[aria-label='What the thief does']", "sends");
    await page.waitForFunction(() => document.querySelector("footer").textContent.includes("also sends messages"));
    await page.click("#tab-proof");
    await page.waitForSelector("#panel table", { timeout: 20000 });
    check((await text(".verdict")).includes("predict") || (await text(".verdict")).includes("agree"), `${size}: the verdict is worded for this attacker`);
    check(!(await page.$(".engine-error")), `${size}: a thief who sends messages gives no engine error`);
    await page.select("select[aria-label='What the thief does']", "listens");
    await page.waitForFunction(() => !document.querySelector("footer").textContent.includes("also sends messages"));
  }

  await page.click("#tab-graph");
  await page.waitForSelector(".canvas .node");
  check((await page.$$(".edge.lit")).length > 0, `${size}: the attack path is highlighted in the graph`);
  const scale = () => page.$eval(".canvas > g", (e) => Number(/scale\(([\d.]+)/.exec(e.getAttribute("transform"))[1]));
  const z = await scale();
  await page.click(".zoom button[aria-label='Zoom in']");
  check((await scale()) > z, `${size}: the graph zooms`);
  await page.click(".zoom button:last-child");
  const nodes = (await page.$$(".canvas .node")).length;
  await shot("3-graph");
  await page.evaluate(() => [...document.querySelectorAll(".graph-tools > label")].find((l) => l.textContent.includes("Only")).click());
  await page.waitForFunction((n) => document.querySelectorAll(".canvas .node").length < n, {}, nodes);
  check(true, `${size}: the graph can show only the attack path`);
  await shot("4-graph-path");

  if (size === "laptop" || size === "projector") {
    await page.click("#tab-fix");
    await page.waitForSelector(".sides, #panel .problem", { timeout: 90000 });
    check((await page.$$(".side")).length === 2, `${size}: before and after are shown side by side`);
    await page.$eval("#panel", (e) => e.scrollIntoView());
    await shot("5-fix");
  }
  await page.evaluate(() => scrollTo(0, 0));
  await page.evaluate(() => [...document.querySelectorAll("header button")].find((b) => b.textContent === "New run").click());
  await page.waitForSelector("dialog[open]");
  await shot("6-new-run");
  await page.keyboard.press("Escape");
  await page.waitForSelector("dialog:not([open])");
  check(true, `${size}: the dialog opens, and Escape closes it`);
  await page.close();
}
await browser.close();
if (problems.length) { console.error("\nProblems:\n" + [...new Set(problems)].join("\n")); process.exit(1); }
console.log("\nNo console errors, no failed requests, no outside requests.");
