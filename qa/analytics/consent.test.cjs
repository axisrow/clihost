const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../..");
const mirrors = ["clihost.etopro.com", "clihost.axisrow.ru"];
let browser;
before(async () => {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
});
after(() => browser.close());

async function landing(t, address, privacy) {
  const page = await browser.newPage({ serviceWorkers: "block" });
  page.setDefaultTimeout(5000);
  t.after(() => page.close());
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  // Serve the real document and its core scripts. No requests leave Chromium.
  await page.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin !== new URL(address).origin) return route.abort();
    if (route.request().isNavigationRequest()) return route.fulfill({ path: path.join(root, "index.html") });
    if (["/landing.js", "/analytics.js", "/style.css", "/desk-pilot.js",
         "/macbook-3d/landing-model.js", "/portrait-3d/app/main.js",
         "/macbook-3d/landing-model.css", "/portrait-3d/backdrop.css", "/desk-pilot.css"].includes(url.pathname)) {
      return route.fulfill({ path: path.join(root, url.pathname) });
    }
    return route.abort();
  });
  await page.addInitScript(flag => {
    if (flag) Object.defineProperty(navigator, flag, { value: flag === "doNotTrack" ? "1" : true });
    window.events = [];
    window.collect = event => window.events.push(event);
    // Keep real clicks local, and verify that the landing left navigation alone.
    window.addEventListener("click", event => {
      if (event.target.closest("a")) {
        if (event.defaultPrevented) throw Error("CTA was blocked");
        event.preventDefault();
      }
    });
  }, privacy);
  await page.goto(address);
  return page;
}

for (const hostname of mirrors) {
  test(hostname + " sends only consented, minimal events once", async t => {
    const page = await landing(t, 'https://' + hostname + '/?lang=en&code=fake#private');
    const join = page.locator(".primary span[data-i18n=waitlistAction]");
    assert.equal(await page.locator(".primary").getAttribute("href"),
      "https://clihost.etopro.com/auth/github/waitlist?lang=en");
    await join.click();
    await page.evaluate(() => cliHostAnalytics.setConsent("true", collect));
    await join.click();
    await page.evaluate(() => cliHostAnalytics.setConsent(true));
    await join.click();
    assert.deepEqual(await page.evaluate(() => events), []);
    await page.addScriptTag({ url: "/analytics.js" });
    await page.evaluate(() => {
      cliHostAnalytics.setConsent(true, collect);
      cliHostAnalytics.setConsent(true, collect);
      document.querySelector(".primary").click();
    });
    for (const choice of ["flight", "desk", "ride"]) {
      await page.locator('.choices [data-i18n="' + choice + '"]').click();
    }
    await join.click();
    await page.locator("#waitlist").press("Enter");
    await page.locator(".self span").click();
    await page.locator('[data-i18n=install]').click();
    await page.locator("nav .nav-link").first().click();
    await page.locator("nav .nav-link").last().click();
    await page.evaluate(() => cliHostAnalytics.setConsent(false));
    await join.click();
    await page.evaluate(() => cliHostAnalytics.setConsent(true, collect));
    assert.deepEqual(await page.evaluate(() => events), [
      { name: "page_view", hostname },
      ...["waitlist", "waitlist", "quick_start", "quick_start", "docs"]
        .map(cta => ({ name: "cta_click", hostname, cta }))
    ]);
  });
}

for (const [address, privacy] of [
  ["https://axisrow.github.io/clihost/"], ["http://localhost/"],
  ["http://clihost.etopro.com/"], ["https://clihost.axisrow.ru:8080/"],
  ["https://clihost.etopro.com/auth/github/callback?code=fake"],
  ["https://clihost.axisrow.ru/", "globalPrivacyControl"],
  ["https://clihost.etopro.com/", "doNotTrack"]
]) {
  test("exclude " + (privacy || address), async t => {
    const page = await landing(t, address, privacy);
    await page.evaluate(() => window.cliHostAnalytics?.setConsent(true, collect));
    await page.locator(".primary").click();
    assert.deepEqual(await page.evaluate(() => events), []);
  });
}

test("adapter failures leave navigation and scenarios usable", async t => {
  const page = await landing(t, "https://clihost.etopro.com/");
  await page.evaluate(() => cliHostAnalytics.setConsent(true, event => {
    collect(event);
    if (event.name === "page_view") throw Error("unavailable");
    return Promise.reject(Error("offline"));
  }));
  await page.locator(".primary").click();
  await page.locator(".choices [data-i18n=flight]").click();
  assert.equal(await page.locator(".choices [data-i18n=flight]").getAttribute("aria-pressed"), "true");
  assert.equal(await page.evaluate(() => events.length), 2);
});
