#!/usr/bin/env python3
"""
render_pdfs.py — Markdown -> styled HTML -> PDF, with no external toolchain.

Pipeline:  .md  ->  python-markdown  ->  styled HTML  ->  Chrome DevTools
           Protocol Page.printToPDF  ->  .pdf

Why CDP and not `chrome --headless --print-to-pdf`:
    the CLI flag cannot pass header/footer templates, so you get no running
    header and no "Page N of M" footer. Page.printToPDF can, so we drive it
    over the DevTools protocol instead.

Usage:
    python tools/render_pdfs.py                      # default set: repo root + docs/
    python tools/render_pdfs.py docs/FOO.md          # one file
    python tools/render_pdfs.py --out-dir rendered/  # put PDFs elsewhere
    python tools/render_pdfs.py --pageno 3           # rasterise a page to PNG (debug)

Requires:
    pip install markdown websocket-client requests
    Google Chrome (or Chromium / Playwright's chromium) installed
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

import markdown
import requests
import websocket

# --------------------------------------------------------------------------- #
# Styling. A4, 15 mm side margins, print backgrounds on.
# --------------------------------------------------------------------------- #
CSS = """
@page { size: A4; margin: 13mm 15mm 15mm 15mm; }
* { box-sizing: border-box; }
body {
  font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif;
  font-size: 10pt; line-height: 1.52; color: #1b1f24; margin: 0; padding: 0;
}
.doc { padding: 2mm 0 0 0; }
h1 {
  font-size: 19pt; line-height: 1.2; color: #163a5f;
  margin: 0 0 6pt 0; padding-bottom: 6pt;
  border-bottom: 2.5px solid #2c5f8a;
  page-break-before: always; page-break-after: avoid;
}
h1:first-of-type { page-break-before: avoid; }
h2 {
  font-size: 13pt; color: #163a5f; margin: 18pt 0 6pt 0;
  padding-bottom: 3pt; border-bottom: 1px solid #d5dde6;
  page-break-after: avoid;
}
h3 { font-size: 11pt; color: #1f4a72; margin: 13pt 0 4pt 0; page-break-after: avoid; }
h4 { font-size: 10pt; color: #26557f; margin: 11pt 0 3pt 0; page-break-after: avoid; }
p { margin: 0 0 7pt 0; orphans: 3; widows: 3; }
ul, ol { margin: 0 0 8pt 0; padding-left: 18pt; }
li { margin-bottom: 3pt; }
li > p { margin-bottom: 3pt; }
strong { color: #10263d; }
a { color: #1f5f9e; text-decoration: none; }

code {
  font-family: Consolas, "Cascadia Mono", "Courier New", monospace;
  font-size: 8.6pt; background: #f2f5f8;
  padding: 1px 3px; border-radius: 2px; color: #8a2d1f;
}
pre {
  background: #f7f9fb; border: 1px solid #dde5ed; border-left: 3px solid #2c5f8a;
  padding: 7pt 9pt; margin: 6pt 0 10pt 0; border-radius: 2px;
  font-size: 8.1pt; line-height: 1.38;
  white-space: pre-wrap; word-break: break-word;
  page-break-inside: avoid;
}
pre code { background: none; padding: 0; color: #1b1f24; font-size: 8.1pt; }

table {
  width: 100%; border-collapse: collapse; margin: 7pt 0 11pt 0;
  font-size: 8.4pt; line-height: 1.32;
}
th {
  background: #eaf1f7; color: #163a5f; text-align: left;
  border: 1px solid #c6d3e0; padding: 4pt 5pt; font-weight: 600;
}
td { border: 1px solid #d3dde7; padding: 3.5pt 5pt; vertical-align: top; }
tr { page-break-inside: avoid; }
tbody tr:nth-child(even) td { background: #fafcfd; }

blockquote {
  margin: 7pt 0 10pt 0; padding: 6pt 10pt;
  background: #fbfcfd; border-left: 3px solid #93a8bd; color: #33404d;
  page-break-inside: avoid;
}
blockquote p:last-child { margin-bottom: 0; }
hr { border: 0; border-top: 1px solid #dde5ed; margin: 14pt 0; }
"""

TEMPLATE = (
    '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>{title}</title>\n'
    "<style>{css}</style></head>\n<body><div class=\"doc\">{body}</div></body></html>\n"
)

FENCE = re.compile(r"^(\s*)```(\w*)\s*$")


# --------------------------------------------------------------------------- #
# Markdown -> HTML
# --------------------------------------------------------------------------- #
def dedent_fences(text):
    """Pull fenced code blocks out to column zero.

    WHY THIS EXISTS — do not remove it.
    Python-Markdown does not treat a fence that is indented inside a list item
    as a fenced code block. A ```xml block nested under a numbered list is
    silently rendered as a paragraph containing a literal "```xml" string,
    which then lands in the PDF as inline code with escaped tags. Every fence
    is dedented here (by its own indentation) so it renders as a real <pre>.
    """
    lines = text.split("\n")
    out, i = [], 0
    while i < len(lines):
        m = FENCE.match(lines[i])
        if not m:
            out.append(lines[i])
            i += 1
            continue
        indent = len(m.group(1))
        block = [lines[i]]
        i += 1
        while i < len(lines) and not FENCE.match(lines[i]):
            block.append(lines[i])
            i += 1
        if i < len(lines):
            block.append(lines[i])
            i += 1
        for b in block:
            out.append(b[indent:] if len(b) >= indent else b.lstrip())
    return "\n".join(out)


def md_to_html(md_text, title):
    text = dedent_fences(md_text)
    body = markdown.Markdown(
        extensions=["tables", "fenced_code", "sane_lists", "attr_list"]
    ).convert(text)
    return TEMPLATE.format(title=title.replace("&", "&amp;").replace("<", "&lt;"), css=CSS, body=body)


def derive_title(md_path, md_text):
    for line in md_text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return os.path.splitext(os.path.basename(md_path))[0]


# --------------------------------------------------------------------------- #
# Chrome + CDP
# --------------------------------------------------------------------------- #
CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_chrome():
    env = os.environ.get("CHROME")
    if env and os.path.exists(env):
        return env
    for p in CHROME_CANDIDATES:
        if p and os.path.exists(p):
            return p
    for name in ("chrome", "google-chrome", "chromium", "chromium-browser", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    # Playwright's bundled chromium, if present
    base = os.path.expandvars(r"%LOCALAPPDATA%\ms-playwright")
    if os.path.isdir(base):
        for d in sorted(os.listdir(base)):
            if d.startswith("chromium-"):
                for exe in ("chrome-win64/chrome.exe", "chrome-win/chrome.exe",
                            "chrome-linux64/chrome", "chrome-linux/chrome"):
                    p = os.path.join(base, d, *exe.split("/"))
                    if os.path.exists(p):
                        return p
    raise RuntimeError("No Chrome/Chromium found. Set CHROME=/path/to/chrome.exe")


def chrome_profile_dir():
    """A profile path with no spaces.

    WHY THIS EXISTS (Windows): passing a space-containing --user-data-dir made
    Chrome exit immediately with no error, because Start-Process/`&` joins an
    argument array without quoting. We pass a LIST to Popen, which quotes
    correctly, but we still prefer a space-free base so that anyone
    reproducing this by hand does not hit the same silent failure.
    """
    for base in (r"C:\Windows\Temp", "/tmp", tempfile.gettempdir()):
        if base and os.path.isdir(base) and " " not in base and os.access(base, os.W_OK):
            return tempfile.mkdtemp(prefix="chrome_pdf_", dir=base)
    return tempfile.mkdtemp(prefix="chrome_pdf_")


class CDP:
    """Minimal DevTools protocol client."""

    def __init__(self, ws_url, timeout=120):
        # suppress_origin: Chrome rejects upgrade requests carrying an Origin header.
        self.ws = websocket.create_connection(ws_url, timeout=timeout, suppress_origin=True)
        self._id = 0
        self._events = []

    def send(self, method, params=None, timeout=180):
        self._id += 1
        mid = self._id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError("%s failed: %s" % (method, msg["error"]))
                return msg.get("result", {})
            if "method" in msg:
                self._events.append(msg["method"])
        raise TimeoutError("timed out waiting for " + method)

    def wait_event(self, name, timeout=20):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if name in self._events:
                self._events.remove(name)
                return
            try:
                self.ws.settimeout(max(0.2, deadline - time.time()))
                msg = json.loads(self.ws.recv())
                if "method" in msg:
                    self._events.append(msg["method"])
            except Exception:
                break
        # Events are advisory; navigation is also awaited via the print call.

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def launch_chrome(chrome, port):
    profile = chrome_profile_dir()
    args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--remote-debugging-port=%d" % port,
        "--user-data-dir=%s" % profile,
        "about:blank",
    ]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            requests.get("http://127.0.0.1:%d/json/version" % port, timeout=2).raise_for_status()
            return proc, profile
        except Exception:
            if proc.poll() is not None:
                raise RuntimeError("Chrome exited immediately (code %s)" % proc.returncode)
            time.sleep(0.4)
    raise RuntimeError("Chrome DevTools endpoint never came up on port %d" % port)


def shrink_tree(proc, profile):
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    shutil.rmtree(profile, ignore_errors=True)


def print_pdf(port, html_path, pdf_path, title, footer_left=None):
    url = "file:///" + urllib.parse.quote(os.path.abspath(html_path).replace("\\", "/"))
    target = requests.put(
        "http://127.0.0.1:%d/json/new?%s" % (port, urllib.parse.quote(url, safe="")), timeout=15
    ).json()

    cdp = CDP(target["webSocketDebuggerUrl"])
    try:
        cdp.send("Page.enable")
        cdp.send("Page.navigate", {"url": url})
        cdp.wait_event("Page.loadEventFired", timeout=25)
        time.sleep(0.6)  # let layout settle

        # NB: built by concatenation, not %-formatting — the CSS contains literal
        # percent signs ("width:100%;") which collide with % format specifiers.
        label = (footer_left or title).replace("&", "&amp;").replace("<", "&lt;")
        footer = (
            '<div style="width:100%;padding:0 15mm;font-family:Segoe UI,Arial,sans-serif;'
            'font-size:7pt;color:#7b8794;display:flex;justify-content:space-between;">'
            "<span>" + label + "</span>"
            '<span>Page <span class="pageNumber"></span> of '
            '<span class="totalPages"></span></span></div>'
        )
        header = (
            '<div style="width:100%;padding:0 15mm;font-family:Segoe UI,Arial,sans-serif;'
            'font-size:7pt;color:#9aa5b1;">GOAD Detection Engineering</div>'
        )

        res = cdp.send(
            "Page.printToPDF",
            {
                "printBackground": True,
                "displayHeaderFooter": True,
                "headerTemplate": header,
                "footerTemplate": footer,
                "preferCSSPageSize": True,
                "margin": {"top": "13mm", "bottom": "15mm", "left": "15mm", "right": "15mm"},
            },
            timeout=180,
        )
        with open(pdf_path, "wb") as fh:
            fh.write(base64.b64decode(res["data"]))
    finally:
        cdp.close()
        try:
            requests.get("http://127.0.0.1:%d/json/close/%s" % (port, target["id"]), timeout=5)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
def default_targets(root):
    """Every .md at the repo root and under docs/. .md is the source of truth;
    PDFs are generated output and are gitignored."""
    out = []
    for name in sorted(os.listdir(root)):
        if name.lower().endswith(".md"):
            out.append(os.path.join(root, name))
    docs = os.path.join(root, "docs")
    if os.path.isdir(docs):
        for name in sorted(os.listdir(docs)):
            if name.lower().endswith(".md"):
                out.append(os.path.join(docs, name))
    return out


def main():
    ap = argparse.ArgumentParser(description="Render Markdown to PDF via Chrome CDP.")
    ap.add_argument("files", nargs="*", help="Markdown files (default: repo root + docs/)")
    ap.add_argument("--out-dir", help="where to write PDFs (default: beside each .md)")
    ap.add_argument("--port", type=int, default=9222)
    ap.add_argument("--keep-html", action="store_true", help="keep the intermediate HTML")
    ap.add_argument("--pageno", type=int, help="debug: rasterise page N of each PDF to PNG")
    args = ap.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)

    files = args.files or default_targets(root)
    if not files:
        print("no markdown files found")
        return 1

    chrome = find_chrome()
    print("chrome:", chrome)
    proc, profile = launch_chrome(chrome, args.port)
    print("cdp   : port %d, profile %s\n" % (args.port, profile))

    tmpdir = tempfile.mkdtemp(prefix="mdhtml_")
    failures = 0
    try:
        for src in files:
            src = os.path.abspath(src)
            if not os.path.exists(src):
                print("  MISSING  %s" % src)
                failures += 1
                continue
            text = open(src, encoding="utf-8").read()
            title = derive_title(src, text)
            html = md_to_html(text, title)
            stem = os.path.splitext(os.path.basename(src))[0]
            html_path = os.path.join(tmpdir, stem + ".html")
            open(html_path, "w", encoding="utf-8").write(html)

            out_dir = os.path.abspath(args.out_dir) if args.out_dir else os.path.dirname(src)
            os.makedirs(out_dir, exist_ok=True)
            pdf_path = os.path.join(out_dir, stem + ".pdf")

            t0 = time.time()
            try:
                print_pdf(args.port, html_path, pdf_path, title)
                size = os.path.getsize(pdf_path)
                print("  %-52s %8d B  %.1fs" % (stem + ".pdf", size, time.time() - t0))
            except Exception as exc:
                print("  FAILED   %s: %s" % (stem, exc))
                failures += 1
    finally:
        shrink_tree(proc, profile)
        if args.keep_html:
            print("\nintermediate html kept in:", tmpdir)
        else:
            shutil.rmtree(tmpdir, ignore_errors=True)

    if args.pageno:
        rasterise(files, args)

    print("\n%d rendered, %d failed" % (len(files) - failures, failures))
    return 0 if failures == 0 else 1


def rasterise(files, args):
    """Debug helper: render page N of each PDF to PNG so it can be eyeballed."""
    try:
        import pymupdf
    except ImportError:
        print("\npymupdf not installed; skipping --pageno")
        return
    for src in files:
        stem = os.path.splitext(os.path.basename(os.path.abspath(src)))[0]
        pdf = os.path.join(args.out_dir or os.path.dirname(os.path.abspath(src)), stem + ".pdf")
        if not os.path.exists(pdf):
            continue
        doc = pymupdf.open(pdf)
        idx = min(args.pageno - 1, len(doc) - 1)
        png = os.path.splitext(pdf)[0] + "_p%d.png" % (idx + 1)
        doc[idx].get_pixmap(dpi=110).save(png)
        print("  page %d of %d -> %s" % (idx + 1, len(doc), os.path.basename(png)))
        doc.close()


if __name__ == "__main__":
    sys.exit(main())
