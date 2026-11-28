import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { $, browser, expect } from "@wdio/globals";

const WCAG_22_AA = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const axeSource = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
const BASE = "/approve?repo=example-owner/example-app&environment=production&run_attempt=1";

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

for (const colorScheme of ["light", "dark"]) {
  describe(`approval page, ${colorScheme} theme at phone width @safari`, () => {
    before(async function () {
      if (!browser.isBidi) {
        // Safari speaks classic WebDriver only, which can't emulate a colour scheme or set the viewport.
        if (colorScheme === "dark") this.skip();
        await browser.setWindowSize(375, 812);
        return;
      }
      await browser.setViewport({ width: 375, height: 812 });
      await browser.emulate("colorScheme", colorScheme);
    });

    for (const [name, path, shown] of STATES) {
      it(`${name} and has no WCAG 2.2 AA violations`, async () => {
        await browser.url(path);
        await expect($("main")).toBeDisplayed();
        if (shown) {
          await expect($("button=Approve")).toBeDisplayed();
          await expect($("dd=example-owner/example-app")).toBeDisplayed();
        } else {
          await expect($("button=Approve")).not.toExist();
          await expect($("[role=alert]")).toBeDisplayed();
        }
        expect(await violations()).toEqual([]);
      });
    }
  });
}
