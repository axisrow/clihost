"""Run python -m http.server 8174 -b 127.0.0.1 at the site root first.
Requires Python Playwright with Firefox installed.
"""

import re

from playwright.sync_api import sync_playwright

SITE = "http://127.0.0.1:8174/"


def without_webp(route):
    # Simulate decode failure for data URLs and interrupt external upgrades.
    if route.request.url.endswith(".webp") or ".webp?" in route.request.url:
        return route.abort()
    if route.request.resource_type == "document":
        response = route.fetch()
        html = re.sub('data:image/webp;base64,[^"]+', 'data:image/webp;base64,AAAA', response.text())
        return route.fulfill(response=response, body=html)
    route.continue_()


with sync_playwright() as playwright:
    browser = playwright.firefox.launch(firefox_user_prefs={"webgl.disabled": True})
    for scripts, query, laptop, upgrade in [
        (False, "", "ThinkPad", None),
        (True, "", "MacBook Air", "mac.webp"),
        (True, "?platform=windows", "ThinkPad", "pc.webp"),
    ]:
        page = browser.new_page(java_script_enabled=scripts, viewport={"width": 1280, "height": 844})
        page.route("**/*", without_webp)
        page.add_init_script("Object.defineProperty(navigator, 'platform', {value: 'MacIntel'})")
        if scripts:
            with page.expect_event("requestfailed", predicate=lambda req: req.url == SITE + upgrade):
                page.goto(SITE + query)
            page.evaluate("() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
        else:
            page.goto(SITE)

        hero = page.locator("#device")
        assert hero.is_visible() and hero.get_attribute("alt") == laptop
        assert page.locator("#viewer").is_hidden()
        assert page.locator("#desk img").is_visible()
        widths = page.locator("#device, .scene img").evaluate_all("imgs => imgs.map(i => i.naturalWidth)")
        assert all(widths), (laptop, widths)
        print(browser.version, laptop, "scripts", scripts, widths)
        page.close()
    browser.close()
