"""Two independent tabs on a disposable loopback project with delegated default policy."""
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

project = int(os.environ["QALA_TEST_PROJECT"])
key = Path(os.environ["QALA_TEST_KEY_FILE"]).read_text().strip()
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    first = browser.new_page()
    second = browser.new_page(viewport={"width": 390, "height": 844})
    for page in (first, second):
        page.set_default_timeout(8000)
        page.goto(f"http://127.0.0.1:8080/p/{project}/admin")
        page.fill("#key", key)
        page.click("#login-form button")
        expect(page.locator(".card")).to_have_count(4)
        page.click('[data-tab="settings"]')
        expect(page.get_by_role("spinbutton")).to_have_value("15")
        expect(page.get_by_role("checkbox")).to_be_checked()
        expect(page.get_by_text("Kaydet", exact=True)).to_be_enabled()

    first.get_by_role("spinbutton").fill("25")
    first.get_by_role("checkbox").uncheck()
    first.get_by_text("Kaydet", exact=True).click()
    expect(first.get_by_role("status")).to_contain_text("kaydedildi")
    second.get_by_text("Kaydet", exact=True).click()
    expect(second.get_by_role("status")).to_contain_text("son sürümü")
    expect(second.get_by_text("Kaydet", exact=True)).to_be_disabled()
    second.click("#refresh")
    expect(second.get_by_role("spinbutton")).to_have_value("25")
    expect(second.get_by_role("checkbox")).not_to_be_checked()
    assert second.evaluate("document.documentElement.scrollWidth <= innerWidth")
    second.get_by_role("spinbutton").fill("15")
    second.get_by_role("checkbox").check()
    second.get_by_text("Kaydet", exact=True).click()
    expect(second.get_by_role("status")).to_contain_text("kaydedildi")
    for page in (first, second):
        page.click("#logout")
    browser.close()
