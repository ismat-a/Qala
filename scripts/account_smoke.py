"""End-to-end browser test. Use a disposable local project, a publishable key and a local SMTP sink."""
import os
import queue
import secrets
import socketserver
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

codes = queue.Queue()


class Sink(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        self.wfile.write(b"220 localhost\r\n")
        for verb in (b"HELO", b"MAIL", b"RCPT", b"DATA"):
            assert self.rfile.readline(1024).startswith(verb)
            self.wfile.write(b"354 ready\r\n" if verb == b"DATA" else b"250 ok\r\n")
        while True:
            line = self.rfile.readline(1024)
            assert line
            if line == b".\r\n":
                break
            if len(line.strip()) == 43 and b" " not in line:
                codes.put(line.strip().decode("ascii"))
        self.wfile.write(b"250 ok\r\n")


project = int(os.environ["QALA_TEST_PROJECT"])
key = Path(os.environ["QALA_TEST_KEY_FILE"]).read_text().strip()
assert key.startswith("qala_pk_")
email = secrets.token_hex(8) + "@example.org"
with socketserver.TCPServer(("127.0.0.1", 25250), Sink) as smtp, sync_playwright() as pw:
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.set_default_timeout(10000)
    page.goto(f"http://127.0.0.1:8081/p/{project}/account")

    def action(text):
        page.get_by_role("button", name=text, exact=True).click()

    def identify():
        page.fill("#key", key)
        page.fill("#email", email)

    action("Yeni hesap")
    identify()
    page.fill("#password", secrets.token_urlsafe(25))
    action("Hesap oluştur")
    action("Doğrulama kodu iste")
    page.fill("#code", codes.get(timeout=10))
    action("Kodu doğrula")
    expect(page.locator("#title")).to_have_text("E-posta doğrulandı")
    action("Oturumu kapat")
    expect(page.locator("#message")).to_be_empty()
    action("Parolamı unuttum")
    identify()
    action("Kurtarma kodu iste")
    password = secrets.token_urlsafe(25)
    page.fill("#password", password)
    page.fill("#code", codes.get(timeout=10))
    action("Yeni parolayı kaydet")
    expect(page.locator("#message")).to_contain_text("Parola güncellendi")
    page.fill("#password", password)
    action("Giriş yap")
    expect(page.locator("#title")).to_have_text("E-posta doğrulandı")
    action("Oturumu kapat")
    expect(page.locator("#key")).to_have_value("")
    assert page.evaluate("!localStorage.length && !sessionStorage.length")
    browser.close()
    smtp.shutdown()
