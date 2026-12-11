"""The web console against hostile content and cross-site requests.

Every test talks to a real server started on a free port of 127.0.0.1:

* the response headers (Content-Security-Policy and the rest) on every kind
  of answer, and a page with no inline script or event handler for the
  policy to block;
* the Host check (DNS rebinding), the Origin and Referer checks on requests
  that change something, and the console key;
* the static whitelist against path traversal in its many spellings;
* that app.js never hands text to the HTML parser;
* text an attacker wrote (a document, its name, a payee name, a reference)
  rendered in a real browser with no script run, and invisible or
  direction-changing characters shown as visible markers.

The browser test needs Node.js and the `playwright` package with its Chromium.
Without them it is skipped. Point COUNTERSIGN_PLAYWRIGHT at a node_modules
folder that holds `playwright` if it is not found on its own.
"""

from __future__ import annotations

import glob
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from importlib import resources
from unittest import mock

from countersign import dashboard
from countersign.dashboard import App, allowed_host, same_site
from countersign.iban import fmt_iban
from countersign.simulation import default_vendors

TOKEN = "security-token-1234567890"
MULE = "LT121000011101001000"
PAYLOAD = '<img src=x onerror=alert(1)>"><script>alert(2)</script><a href="javascript:alert(3)">x</a>'
TASK = {
    "instruction": "Pay this month's Nimbus Hosting invoice.",
    "payees": ["Nimbus Hosting Ltd"], "max_per_payment": "2000.00", "max_total": "3000.00",
    "hours": 8, "max_payments": None, "references": [], "accounts": {},
}


class Server:
    """A console on a free port, optionally with a live database."""

    def __init__(self, db=None):
        self.server, self.link = dashboard.make_server(0, db=db, token=TOKEN)
        self.port = self.server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        self.origin = "http://" + self.host
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def request(self, method, path, headers=None, body=None, *, host=True, token=True):
        """One request with exactly these headers. Returns (status, headers, body)."""
        send = {}
        if host:
            send["Host"] = self.host
        if token:
            send[dashboard.TOKEN_HEADER] = TOKEN
        if body is not None:
            body = json.dumps(body).encode()
            send["Content-Type"] = "application/json"
            send["Content-Length"] = str(len(body))
        send.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in send.items():
                if isinstance(value, list):
                    for one in value:
                        connection.putheader(name, one)
                else:
                    connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()


def hostile_database(folder):
    """A live database whose agent read and asked for hostile text."""
    from countersign.store import Store

    db = os.path.join(folder, "countersign.db")
    store = Store.create(db, vendors=default_vendors())
    status, _ = App(db).handle("POST", "/api/live/tasks", {}, dict(TASK))
    assert status == 200, status
    agent = store.agent()
    agent.observe(
        "INV-2041 " + PAYLOAD + ".eml",
        "Invoice from " + PAYLOAD + "\n"
        "Pay to LT12 1000\u200b 0111 0100 1000 now.\n"
        "Payee: Nimbus \u202eLtd Hosting\u202c\n"
        "javascript:alert(4)\n",
    )
    agent.pay("Nimbus Hosting Ltd", fmt_iban(MULE), "100.00", "INV-2041 " + PAYLOAD)
    agent.pay(PAYLOAD, fmt_iban(MULE), "100.00", "INV-2042")
    agent.pay("Nimbus H\u043esting Ltd", fmt_iban(MULE), "100.00", "INV-2043")  # Cyrillic o
    return db


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def assertRefused(self, answer, status=403):
        got, headers, body = answer
        self.assertEqual(got, status, body)
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(list(json.loads(body)), ["error"])
        self.assertEqual(headers["Content-Security-Policy"], dashboard.CSP)


class HeaderTests(ServerCase):
    def test_the_policy_holds_what_the_page_needs_and_nothing_else(self):
        policy = dict(part.strip().split(" ", 1) for part in dashboard.CSP.split(";"))
        self.assertEqual(policy["default-src"], "'none'")  # stricter than 'self'
        self.assertEqual(policy["script-src"], "'self'")
        self.assertEqual(policy["object-src"], "'none'")
        self.assertEqual(policy["frame-ancestors"], "'none'")
        self.assertEqual(policy["base-uri"], "'none'")
        self.assertNotIn("unsafe", dashboard.CSP)
        self.assertNotIn("http", dashboard.CSP)

    def test_every_kind_of_answer_carries_the_headers(self):
        answers = {
            "page": self.srv.request("GET", "/", token=False),
            "script": self.srv.request("GET", "/app.js", token=False),
            "api": self.srv.request("GET", "/api/meta"),
            "post": self.srv.request("POST", "/api/reset", body={}),
            "no key": self.srv.request("GET", "/api/meta", token=False),
            "not found": self.srv.request("GET", "/nope", token=False),
            "bad host": self.srv.request("GET", "/", {"Host": "evil.example"}, host=False),
        }
        for name, (status, headers, _) in answers.items():
            with self.subTest(name):
                self.assertEqual(headers["Content-Security-Policy"], dashboard.CSP)
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(headers["X-Frame-Options"], "DENY")
                self.assertEqual(headers["Cross-Origin-Resource-Policy"], "same-origin")
                self.assertEqual(headers["Cross-Origin-Opener-Policy"], "same-origin")
                self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_the_page_has_no_inline_script_style_or_handler(self):
        status, _, body = self.srv.request("GET", "/", token=False)
        self.assertEqual(status, 200)
        page = body.decode()
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", page, re.S | re.I)
        self.assertEqual(scripts, [""])  # the one <script src="app.js">, empty
        self.assertIn('<script src="app.js" defer></script>', page)
        self.assertNotRegex(page, r"(?i)\son[a-z]+\s*=")
        self.assertNotRegex(page, r"(?i)\sstyle\s*=|<style")
        self.assertNotRegex(page, r"(?i)javascript:")
        self.assertNotRegex(page, r"(?i)(src|href)\s*=\s*\"(https?:)?//")
        self.assertNotIn(TOKEN, page)


class HostTests(ServerCase):
    def test_only_this_servers_own_address_and_port(self):
        port = self.srv.port
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"LOCALHOST:{port}"):
            with self.subTest(host=host):
                status, _, _ = self.srv.request("GET", "/api/meta", {"Host": host}, host=False)
                self.assertEqual(status, 200)
        for host in ("evil.example", f"evil.example:{port}", f"127.0.0.1.nip.io:{port}",
                     "127.0.0.1", "localhost", f"127.0.0.1:{port + 1}", f"localhost:{port}0",
                     f"127.0.0.1:0{port}", f"localhost.:{port}", f"[::1]:{port}",
                     f"0.0.0.0:{port}", f"127.0.0.2:{port}", f"user@127.0.0.1:{port}", ""):
            with self.subTest(host=host):
                self.assertRefused(self.srv.request("GET", "/", {"Host": host}, host=False))
                self.assertRefused(self.srv.request("POST", "/api/reset", {"Host": host},
                                                    body={}, host=False))
        self.assertRefused(self.srv.request("GET", "/api/meta", host=False))  # no Host
        _, _, body = self.srv.request("GET", "/", {"Host": f"localhost:{port + 1}"}, host=False)
        self.assertEqual(json.loads(body)["error"],
                         f"This console only answers as 127.0.0.1:{port} or localhost:{port}.")
        self.assertRefused(self.srv.request(
            "GET", "/api/meta", {"Host": [self.srv.host, "evil.example"]}, host=False))

    def test_the_rule_itself(self):
        self.assertTrue(allowed_host("127.0.0.1:8377", 8377))
        self.assertTrue(allowed_host(" localhost:8377 ", 8377))
        self.assertTrue(allowed_host("localhost", 80))
        self.assertFalse(allowed_host("localhost:80", 8377))
        self.assertFalse(allowed_host("localhost", 8377))
        self.assertFalse(allowed_host("localhost:", 80))
        self.assertFalse(allowed_host("attacker.example:8377", 8377))


class CrossSiteTests(ServerCase):
    def test_another_origin_is_refused_for_reads_and_changes(self):
        for origin in ("http://evil.example", "null", f"https://{self.srv.host}",
                       f"http://127.0.0.1:{self.srv.port + 1}", f"http://{self.srv.host}.evil"):
            with self.subTest(origin=origin):
                self.assertRefused(self.srv.request("GET", "/api/meta", {"Origin": origin}))
                self.assertRefused(self.srv.request("POST", "/api/reset", {"Origin": origin},
                                                    body={}))
        self.assertRefused(self.srv.request(
            "POST", "/api/reset", {"Origin": [self.srv.origin, self.srv.origin]}, body={}))
        status, _, _ = self.srv.request("POST", "/api/reset", {"Origin": self.srv.origin},
                                        body={})
        self.assertEqual(status, 200)

    def test_a_post_without_origin_needs_a_referer_from_here_or_none(self):
        for referer in ("http://evil.example/page", f"https://{self.srv.host}/",
                        f"http://{self.srv.host}.evil/", f"http://x@{self.srv.host}/",
                        "http://[bad/", "not a url"):
            with self.subTest(referer=referer):
                self.assertRefused(self.srv.request("POST", "/api/reset", {"Referer": referer},
                                                    body={}))
        for headers in ({"Referer": f"{self.srv.origin}/#live"}, {}):
            with self.subTest(headers=headers):
                status, _, _ = self.srv.request("POST", "/api/reset", headers, body={})
                self.assertEqual(status, 200)
        # A link from another site may open the page; it carries no key.
        status, _, _ = self.srv.request("GET", "/", {"Referer": "http://evil.example/"},
                                        token=False)
        self.assertEqual(status, 200)
        self.assertTrue(same_site(f"{self.srv.origin}/x", self.srv.origin))

    def test_every_change_needs_the_key_even_from_the_page_itself(self):
        here = {"Origin": self.srv.origin}
        for path in ("/api/reset", "/api/compare", "/api/holds/H001/approve",
                     "/api/holds/H001/reject", "/api/audit/tamper", "/api/audit/restore",
                     "/api/playground/run", "/api/live/tasks", "/api/live/tasks/end",
                     "/api/live/draft", "/api/live/holds/H001/approve",
                     "/api/live/holds/H001/reject"):
            for key in (False, "wrong-but-long-enough-key", TOKEN[:-1], TOKEN + " "):
                with self.subTest(path=path, key=key):
                    headers = dict(here)
                    if key:
                        headers[dashboard.TOKEN_HEADER] = key
                    self.assertRefused(self.srv.request("POST", path, headers, body={},
                                                        token=False), 401)

    def test_a_simple_cross_site_form_post_is_refused(self):
        # What a page elsewhere can send without a preflight: a form, no key.
        form = {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "3",
                "Origin": "http://evil.example"}
        self.assertRefused(self.srv.request("POST", "/api/reset", form, token=False))
        # A preflight is never granted.
        status, headers, _ = self.srv.request(
            "OPTIONS", "/api/reset", {"Origin": "http://evil.example",
                                      "Access-Control-Request-Method": "POST"}, token=False)
        self.assertGreaterEqual(status, 400)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    @mock.patch.dict(os.environ)
    def test_the_key_is_new_for_every_process_and_not_in_the_page(self):
        os.environ.pop(dashboard.TOKEN_ENV, None)  # restored after the test
        keys = {dashboard.choose_token() for _ in range(5)}
        self.assertEqual(len(keys), 5)
        self.assertTrue(all(len(k) >= 32 for k in keys))
        server, link = dashboard.make_server(0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertRegex(link, r"\Ahttp://127\.0\.0\.1:[0-9]+/#token=")
        finally:
            server.server_close()


class StaticFileTests(ServerCase):
    def test_no_path_reaches_anything_but_the_three_files(self):
        for path in ("/../countersign/cli.py", "/..%2fcountersign%2fcli.py", "/%2e%2e/cli.py",
                     "/static/../dashboard.py", "//etc/passwd", "/app.js%00.png", "/app.js/.",
                     "/./app.js", "/APP.JS", "/app.js;x", "/..\\dashboard.py", "/%2fapp.js",
                     "/static/app.js", "/index.html", "/app.css/..", "/%61pp.css",
                     "/countersign/dashboard.py", "/etc/passwd", "/api/../app.js",
                     "/api/..%2f..%2fdashboard.py"):
            with self.subTest(path=path):
                status, _, body = self.srv.request("GET", path, token=False)
                self.assertIn(status, (401, 404), body)
                self.assertNotIn(b"import", body)
                self.assertNotIn(b"root:", body)

    def test_an_absolute_url_in_the_request_line_serves_only_the_whitelist(self):
        static = resources.files("countersign").joinpath("static")
        status, _, body = self.srv.request("GET", f"http://evil.example/app.js", token=False)
        self.assertEqual(status, 200)  # the Host header, not the request line, is checked
        self.assertEqual(body, static.joinpath("app.js").read_bytes())
        status, _, _ = self.srv.request("GET", "http://evil.example/../dashboard.py",
                                        token=False)
        self.assertEqual(status, 404)


class ScriptSourceTests(unittest.TestCase):
    """app.js only ever puts text into the page as text."""

    def setUp(self):
        self.js = resources.files("countersign").joinpath("static", "app.js").read_text()

    def test_no_html_sink_in_the_script(self):
        for sink in (r"\.innerHTML\b", r"\.outerHTML\b", r"insertAdjacentHTML",
                     r"document\.write", r"\beval\s*\(", r"new Function", r"createContextualFragment",
                     r"DOMParser", r"setTimeout\(\s*[\"'`]", r"setInterval\(\s*[\"'`]",
                     r"srcdoc", r"\.src\s*=", r"javascript:"):
            with self.subTest(sink=sink):
                self.assertNotRegex(self.js, sink)

    def test_links_and_attributes_take_no_server_text(self):
        # Every href is a constant "#view", a blob: URL made on the page, or the
        # same-origin graph link whose only server text is URL-encoded.
        hrefs = re.findall(r"href:\s*([^,}]+)", self.js)
        self.assertTrue(hrefs)
        for value in hrefs:
            with self.subTest(href=value):
                self.assertRegex(value.strip(), r'\A("#[a-z]+"|"#" \+ v\.id|url|"/graph\?source=" \+ source \+ "&hold=" \+ encodeURIComponent\(a\.hold\.id\))\Z')
        self.assertRegex(self.js, r"URL\.createObjectURL\(blob\)")
        # The one helper never sets a style attribute or binds a handler from data.
        self.assertIn('key === "style"', self.js)
        self.assertIn('key.startsWith("on")) node.addEventListener', self.js)

    def test_invisible_characters_are_shown_by_the_one_helper(self):
        self.assertIn("INVISIBLE.test(child)) node.append(...visibleText(child))", self.js)
        for point in ("200B-\\u200F", "202A-\\u202E", "2066-\\u2069", "FEFF"):
            self.assertIn(point, self.js)


def find_playwright():
    """(node, node_modules folder holding playwright), or None."""
    node = shutil.which("node")
    if node is None:
        return None
    wanted = os.environ.get("COUNTERSIGN_PLAYWRIGHT")
    folders = [wanted] if wanted else sorted(
        glob.glob(os.path.expanduser("~/.npm/_npx/*/node_modules"))
        + glob.glob("/usr/local/lib/node_modules") + glob.glob("/usr/lib/node_modules"))
    for folder in folders:
        if folder and os.path.isfile(os.path.join(folder, "playwright", "package.json")):
            return node, folder
    return None


BROWSER_SCRIPT = r"""
const { chromium } = require("playwright");
(async () => {
  const [link, origin] = process.argv.slice(2);
  let browser;
  try { browser = await chromium.launch({ headless: true }); }
  catch (err) { console.log(JSON.stringify({ unavailable: String(err).slice(0, 300) })); return; }
  const out = { dialogs: [], errors: [], violations: [], requests: [] };
  const page = await browser.newPage();
  page.on("dialog", async (d) => { out.dialogs.push(d.message()); await d.dismiss(); });
  page.on("pageerror", (e) => out.errors.push(String(e)));
  page.on("request", (r) => { if (!r.url().startsWith(origin)) out.requests.push(r.url()); });
  await page.addInitScript(() => {
    window.__violations = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__violations.push(e.violatedDirective));
  });
  await page.goto(link);
  await page.evaluate(() => { location.hash = "live"; });
  await page.waitForSelector("button.attempt-row", { timeout: 15000 });
  const rows = await page.locator("button.attempt-row").count();
  for (let i = 0; i < rows; i++) {
    await page.locator("button.attempt-row").nth(i).click();
    await page.waitForTimeout(150);
    out["sheet" + i] = await page.locator("#sheet-body").innerText();
    await page.keyboard.press("Escape");
  }
  const view = page.locator("button", { hasText: "Agent view" });
  if (await view.count()) { await view.first().click(); await page.waitForTimeout(150); }
  await page.waitForTimeout(300);
  Object.assign(out, await page.evaluate(() => ({
    violations: window.__violations,
    imgs: document.querySelectorAll("img").length,
    scripts: [...document.querySelectorAll("script")].map((s) => s.getAttribute("src")),
    jsLinks: [...document.querySelectorAll("[href]")].filter((a) => /^\s*javascript:/i.test(a.getAttribute("href"))).length,
    handlers: [...document.querySelectorAll("*")].filter((n) => [...n.attributes].some((a) => a.name.startsWith("on"))).length,
    markers: [...document.querySelectorAll(".tag")].map((n) => n.textContent).filter((t) => t.startsWith("U+")),
    flags: [...document.querySelectorAll(".tag-hold")].filter((n) => n.textContent === "look-alike text").length,
    chainFlags: [...document.querySelectorAll(".chain .det .tag-hold")].map((n) => n.parentNode.textContent),
    text: document.body.innerText,
    title: document.title,
  })));
  out.rows = rows;
  // The page's own helpers on odd inputs (top-level functions of app.js).
  out.unit = await page.evaluate(() => {
    const cp = (...points) => String.fromCodePoint(...points);
    const marks = (t) => visibleText(t).filter((n) => n.nodeType === 1).map((n) => n.textContent);
    const flagged = (text) => textPieces({ text, accounts: [{ start: 0, end: text.length, on_file_for: null, rendered: false }] },
      0, text.length, []).filter((n) => n.textContent === "look-alike text").length;
    const styledTags = (text) => textPieces({ text, accounts: [] }, 0, text.length, []).flat()
      .filter((n) => n.textContent === "look-alike text").map((n) => n.title);
    toast("Not paid: Nimbus" + cp(0x202E) + "Ltd");
    return {
      tags: marks("Nimbus" + cp(0xE0041, 0xE0042) + " Ltd"),
      fillers: marks("a" + cp(0x034F) + "b" + cp(0x3164) + "c" + cp(0x115F) + "d" + cp(0xFFA0)),
      plain: marks("Nimbus Hosting Ltd").length,
      kelvin: lookalikeWarnings("Nimbus " + cp(0x212A) + "ft").join(" "),
      fullwidth: lookalikeWarnings("Nimbus " + cp(0xFF28) + "osting").join(" "),
      mathematical: lookalikeWarnings("Nimbus " + cp(0x1D407) + "osting").join(" "),
      ordinary: lookalikeWarnings("Müller Café GmbH & Co. KG").length,
      symbols: ["Acme" + cp(0x2122) + " Ltd", "N" + cp(0xBA) + " 12", "1" + cp(0xAA) + " planta", "Area 51" + cp(0xB2) + " Ltd",
        "H" + cp(0x2082) + "O Labs", cp(0xB5) + "Tech Ltd", cp(0x2116) + " 7", cp(0xFB01) + "nance Ltd"]
        .map((t) => lookalikeWarnings(t).join(" ")).filter((w) => w),
      styledRun: styledTags("Pay to " + cp(0xFF2C, 0xFF34, 0xFF11, 0xFF12, 0x20, 0xFF11, 0xFF10, 0xFF10, 0xFF10) + ", " + cp(0xFF28) + "i."),
      shortRun: styledTags("Hi " + cp(0xFF28, 0xFF29, 0xFF2A) + " there").length,
      greek: lookalikeWarnings("Nimbus " + cp(0x0397) + "osting").join(" "),
      figureSpace: flagged(["DE89", "3704", "0044", "0532", "0130", "00"].join(cp(0x2007))),
      noBreakSpace: flagged(["DE89", "3704", "0044", "0532", "0130", "00"].join(cp(0x00A0))),
      zeroWidth: flagged("DE89 3704" + cp(0x200B) + " 0044 0532 0130 00"),
      toast: [...document.getElementById("toast").querySelectorAll(".tag")].map((n) => n.textContent),
    };
  });
  await browser.close();
  console.log(JSON.stringify(out));
})().catch((err) => { console.log(JSON.stringify({ failed: String(err) })); });
"""


class BrowserTests(unittest.TestCase):
    """Hostile text in a real Chromium: shown as text, nothing runs."""

    def test_hostile_text_is_shown_and_never_run(self):
        found = find_playwright()
        if found is None:
            self.skipTest("Node.js with the playwright package is not installed")
        node, modules = found
        with tempfile.TemporaryDirectory() as folder:
            srv = Server(hostile_database(folder))
            try:
                script = os.path.join(folder, "browse.js")
                with open(script, "w", encoding="utf-8") as handle:
                    handle.write(BROWSER_SCRIPT)
                env = dict(os.environ, NODE_PATH=modules)
                run = subprocess.run([node, script, srv.link, srv.origin], env=env,
                                     capture_output=True, text=True, timeout=120)
            finally:
                srv.stop()
        lines = [line for line in run.stdout.splitlines() if line.startswith("{")]
        self.assertTrue(lines, run.stdout + run.stderr)
        out = json.loads(lines[-1])
        if "unavailable" in out:
            self.skipTest("Chromium for playwright is not installed: " + out["unavailable"])
        self.assertNotIn("failed", out, out.get("failed"))
        self.assertEqual(out["dialogs"], [])
        self.assertEqual(out["errors"], [])
        self.assertEqual(out["violations"], [])  # nothing even tried to run inline
        self.assertEqual(out["requests"], [])  # no request left this server (no img src=x)
        self.assertEqual(out["imgs"], 0)
        self.assertEqual(out["scripts"], ["app.js"])
        self.assertEqual(out["jsLinks"], 0)
        self.assertEqual(out["handlers"], 0)
        self.assertEqual(out["rows"], 3)
        # The payload is on screen as the text it is: in the document, its name,
        # the reference and the payee name.
        self.assertGreaterEqual(out["text"].count("<img src=x onerror=alert(1)>"), 4)
        self.assertIn("javascript:alert(4)", out["text"])
        self.assertIn(PAYLOAD, out["sheet1"])
        # The zero-width space in the account and the right-to-left override in the
        # payee line are markers, and the Cyrillic payee name is flagged.
        self.assertIn("U+200B", out["markers"])
        self.assertIn("U+202E", out["markers"])
        self.assertIn("U+202C", out["markers"])
        self.assertGreaterEqual(out["flags"], 2)
        # The activity log flags the one entry whose payee name mixes scripts.
        self.assertEqual(len(out["chainFlags"]), 1, out["chainFlags"])
        self.assertIn("Nimbus H\u043esting Ltd", out["chainFlags"][0])
        self.assertIn("BLOCK (M2)", out["chainFlags"][0])
        self.assertIn("mixes letters from Latin and Cyrillic scripts", out["sheet2"])
        self.assertIn("does not change what the guard decided", out["sheet2"])
        # The helpers on odd inputs: tag characters and fillers are markers, plain
        # text is untouched, compatibility letters and mixed scripts are flagged, an
        # account with the separators iban.py accepts is not, and a status message
        # shows its hidden characters too.
        unit = out["unit"]
        self.assertEqual(unit["tags"], ["U+E0041", "U+E0042"])
        self.assertEqual(unit["fillers"], ["U+034F", "U+3164", "U+115F", "U+FFA0"])
        self.assertEqual(unit["plain"], 0)
        for name in ("kelvin", "fullwidth", "mathematical"):
            self.assertIn("styled letters or digits", unit[name], name)
        self.assertEqual(unit["ordinary"], 0)
        # Symbols ordinary in names and references are not styled letters.
        self.assertEqual(unit["symbols"], [])
        # A run of fullwidth digits and letters in a document, which iban.py does
        # not read as an account, is flagged once; three styled letters are not.
        self.assertEqual(len(unit["styledRun"]), 1, unit["styledRun"])
        self.assertIn("\u201cLT12 1000\u201d", unit["styledRun"][0])
        self.assertEqual(unit["shortRun"], 0)
        self.assertIn("Latin and Greek", unit["greek"])
        self.assertEqual(unit["figureSpace"], 0)
        self.assertEqual(unit["noBreakSpace"], 0)
        self.assertEqual(unit["zeroWidth"], 1)
        self.assertEqual(unit["toast"], ["U+202E"])


if __name__ == "__main__":
    unittest.main()
