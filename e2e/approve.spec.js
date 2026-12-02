import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { $, browser, expect } from "@wdio/globals";

const WCAG_22_AA = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const axeSource = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
const BASE = "/approve?repo=oneloneraven/example-app&environment=production&run_attempt=1";
const WIDTHS = [1280, 375];

const STATES = [
  ["a waiting run is shown", `${BASE}&run_id=1`, true],
  ["a run that isn't waiting is refused", `${BASE}&run_id=2`, false],
  ["a run from an unallowed workflow is refused", `${BASE}&run_id=3`, false],
  ["a run that doesn't exist is refused", `${BASE}&run_id=99`, false],
  ["an uncovered environment is refused", `${BASE.replace("production", "infra")}&run_id=1`, false],
  ["a bad link is refused", `${BASE}&run_id=0`, false],
];

async function violations() {
  await browser.execute(axeSource);
  const result = await browser.execute(
    tags => window.axe.run(document, { runOnly: { type: "tag", values: tags } }),
    WCAG_22_AA,
  );
  return result.violations.map(v => `${v.id}: ${v.nodes.map(n => n.target.join(" ")).join(", ")}`);
}

async function resize(width, colorScheme) {
  if (!browser.isBidi) {
    // Safari speaks classic WebDriver only, which can't emulate a colour scheme or set the viewport.
    await browser.setWindowSize(width, 812);
    return;
  }
  await browser.setViewport({ width, height: 812 });
  if (colorScheme) await browser.emulate("colorScheme", colorScheme);
}

for (const colorScheme of ["light", "dark"]) {
  for (const width of WIDTHS) {
    describe(`approval page, ${colorScheme} theme at ${width}px @safari`, () => {
      before(async function () {
        if (!browser.isBidi && colorScheme === "dark") this.skip();
        await resize(width, colorScheme);
      });

      for (const [name, path, shown] of STATES) {
        it(`${name} and has no WCAG 2.2 AA violations`, async () => {
          await browser.url(path);
          await expect($("main")).toBeDisplayed();
          if (shown) {
            await expect($("button=Approve deploy")).toBeDisplayed();
            await expect($("dd=oneloneraven/example-app")).toBeDisplayed();
          } else {
            await expect($("button=Approve deploy")).not.toExist();
            await expect($("[role=alert]")).toBeDisplayed();
          }
          expect(await violations()).toEqual([]);
        });
      }

      it("a page with nothing at its address is in the shell and has no violations", async () => {
        await browser.url("/approve/nothing");
        await expect($("main.cs-main.cs-narrow")).toBeDisplayed();
        await expect($("h1=Not found")).toBeDisplayed();
        expect(await violations()).toEqual([]);
      });
    });
  }
}

describe("approval page in the Core Suite shell @safari", () => {
  before(async () => {
    await resize(1280);
  });

  it("loads the shared stylesheet, the body font and the favicon from fixed paths", async () => {
    await browser.url(`${BASE}&run_id=1`);
    const stylesheet = await browser.execute(async () => {
      const link = document.querySelector('link[rel="stylesheet"]');
      const response = await fetch(link.href);
      return { path: new URL(link.href).pathname, status: response.status, type: response.headers.get("content-type") };
    });
    expect(stylesheet).toEqual({ path: "/ui/core.css", status: 200, type: expect.stringContaining("text/css") });
    expect(await browser.execute(() => getComputedStyle(document.body).fontFamily)).toContain(
      "Atkinson Hyperlegible Next",
    );
    const loaded = await browser.execute(async () => {
      await document.fonts.load('14px "Atkinson Hyperlegible Next Variable"');
      return document.fonts.check('14px "Atkinson Hyperlegible Next Variable"');
    });
    expect(loaded).toBe(true);
    const favicon = await browser.execute(async () => {
      const link = document.querySelector('link[rel="icon"]');
      const response = await fetch(link.href);
      return { path: new URL(link.href).pathname, status: response.status, type: response.headers.get("content-type") };
    });
    expect(favicon).toEqual({ path: "/marks/c-32.png", status: 200, type: "image/png" });
  });

  it("has no script, no menu and no navigation", async () => {
    await browser.url(`${BASE}&run_id=1`);
    expect(await browser.execute(() => document.scripts.length)).toBe(0);
    await expect($(".cs-menu")).not.toExist();
    await expect($(".cs-nav")).not.toExist();
    await expect($("main.cs-main.cs-narrow")).toBeDisplayed();
    await expect($("h1=Approve a deploy")).toBeDisplayed();
    await expect($(".cs-pill")).toHaveText("Waiting for you");
    await expect($("h2=What deploys")).toBeDisplayed();
    await expect($("h2=Checks before approval")).toBeDisplayed();
  });

  it("draws the C mark and links to Engage and Guardian", async () => {
    await browser.url(`${BASE}&run_id=1`);
    const hrefs = await browser.execute(() =>
      Array.from(document.querySelectorAll(".cs-suite-link"), link => link.getAttribute("href")),
    );
    expect(hrefs).toEqual(["http://localhost:4173", "http://localhost:4175"]);
    const paint = await browser.execute(
      () => getComputedStyle(document.querySelector(".cs-brand .cs-mark svg rect")).fill,
    );
    expect(paint).toContain("fire-c");
    expect(await $(".cs-brand .cs-mark").getSize()).toEqual({ width: 26, height: 26 });
  });

  it("Approve deploy is a submit button of the form that carries the commit", async () => {
    await browser.url(`${BASE}&run_id=1`);
    const state = await browser.execute(() => {
      const button = [...document.querySelectorAll("button")].find(b => b.textContent === "Approve deploy");
      return {
        type: button.type,
        inForm: button.form === document.querySelector("form"),
        sha: button.form.elements.sha.value,
        attention: button.classList.contains("cs-attention"),
      };
    });
    expect(state).toEqual({
      type: "submit",
      inForm: true,
      sha: "0123456789abcdef0123456789abcdef01234567",
      attention: true,
    });
  });

  it("puts the two panels side by side at 1280px and stacks them at 375px, with no sideways scroll", async () => {
    await browser.url(`${BASE}&run_id=1`);
    const layout = () =>
      browser.execute(() => {
        const [a, b] = [...document.querySelectorAll(".cs-split > .cs-panel")].map(panel =>
          panel.getBoundingClientRect(),
        );
        return {
          side: b.left >= a.right - 1,
          stacked: b.top >= a.bottom - 1,
          scrolls: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
    expect(await layout()).toEqual({ side: true, stacked: false, scrolls: false });
    await resize(375);
    expect(await layout()).toEqual({ side: false, stacked: true, scrolls: false });
  });
});
