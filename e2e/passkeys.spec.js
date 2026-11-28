import { $, $$, browser, expect } from "@wdio/globals";

describe("passkeys page @safari", () => {
  it("offers the first passkey with the registration code", async () => {
    await browser.url("/passkeys");
    await expect($("#code")).toBeDisplayed();
    await expect($("#submit")).toHaveText("Register first passkey");
    await expect($("#empty")).toBeDisplayed();
  });

  it("serves the page under its content security policy, without inline script", async () => {
    await browser.url("/passkeys");
    const policy = await browser.execute(async () => (await fetch("/passkeys")).headers.get("Content-Security-Policy"));
    expect(policy).toContain("script-src 'self'");
    expect(await $$("script:not([src])")).toHaveLength(0);
  });
});
