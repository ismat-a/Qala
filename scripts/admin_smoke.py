"""Run against a dedicated local project with an existing 'files' bucket."""
import os
import uuid
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

url = "http://127.0.0.1:8080/p/" + str(int(os.environ["QALA_TEST_PROJECT"])) + "/admin"
key = Path(os.environ["QALA_TEST_KEY_FILE"]).read_text().strip()
filename = f"smoke-{uuid.uuid4()}.txt"
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(6000)
    page.goto(url)
    page.fill("#key", key)
    page.click("#login-form button")
    expect(page.locator(".card")).to_have_count(4)
    for tab in ("tables", "users", "forms", "usage", "hooks", "settings"):
        page.click(f'[data-tab="{tab}"]')
        expect(page.locator("#view")).not_to_contain_text("Yükleniyor…")
        expect(page.locator("#view .error")).to_have_count(0)
    page.set_viewport_size({"width": 390, "height": 844})
    page.click('[data-tab="storage"]')
    page.get_by_role("button", name="files", exact=True).click()
    page.locator("input[type=file]").set_input_files(
        {"name": filename, "mimeType": "text/plain", "buffer": b"Qala test"}
    )
    page.get_by_text("Yükle", exact=True).click()
    row = page.locator("tr").filter(has_text=filename)
    expect(row).to_have_count(1)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    with page.expect_download() as result:
        row.get_by_text("İndir").click()
    assert result.value.path().read_bytes() == b"Qala test"
    page.once("dialog", lambda d: d.accept())
    row.get_by_text("Sil").click()
    expect(row).to_have_count(0)
    expect(page.locator("input[type=file]")).to_be_visible()
    page.click("#logout")
    expect(page.locator("#view")).to_be_empty()
    expect(page.locator("#key")).to_have_value("")
    assert page.evaluate("!localStorage.length && !sessionStorage.length")
    assert not errors, errors
    browser.close()
