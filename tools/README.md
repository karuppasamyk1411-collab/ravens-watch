# tools/

Build tooling for the written deliverables.

## What this is

The Markdown files are the **source of truth**. The PDFs are **generated output**.

```
docs/*.md, ENGAGEMENT_REPORT.md      <- source, committed
        |
        v  python tools/render_pdfs.py
    styled HTML (temporary)
        |
        v  Chrome DevTools Protocol  Page.printToPDF
*.pdf                                <- build artefact, gitignored
```

Rendered PDFs are collected into `E:\Chain of Attack` alongside the rest of the
engagement deliverables. Nothing here needs the network, a Node install, or
pandoc.

## Requirements

```
pip install markdown websocket-client requests
```

Plus Google Chrome, Chromium, or Edge. The script finds it automatically; set
`CHROME=/path/to/chrome` to override. Playwright's bundled chromium is picked up
as a fallback if present.

## Usage

```bash
# everything: repo root *.md plus docs/*.md
python tools/render_pdfs.py

# one file, PDF written beside it
python tools/render_pdfs.py docs/TECHNICAL-WRITEUP.md

# collect all output in one directory
python tools/render_pdfs.py --out-dir rendered/

# keep the intermediate HTML (useful when chasing a layout problem)
python tools/render_pdfs.py docs/RULE-PATCHES.md --keep-html

# debug: rasterise page 3 of each PDF to PNG so you can actually look at it
python tools/render_pdfs.py docs/RULE-PATCHES.md --pageno 3
```

Options: `--out-dir`, `--port` (default 9222), `--keep-html`, `--pageno`.

## Why Chrome's DevTools protocol and not `chrome --print-to-pdf`

The CLI flag cannot pass header/footer templates. That means no running header
and no `Page N of M` footer — which is most of what makes the output look like a
document rather than a browser print. `Page.printToPDF` accepts
`headerTemplate` / `footerTemplate`, so the script drives Chrome over CDP
instead. It launches its own headless instance on a private profile, renders,
and shuts it down; it does not touch your normal browser profile.

`preferCSSPageSize: true` makes Chrome honour the `@page` rule in the stylesheet,
so page size and margins are defined in one place (A4, 15 mm sides).

---

## Two traps worth knowing

### 1. Fenced code blocks inside list items vanish

`dedent_fences()` exists because of this and should not be removed.

Python-Markdown does not treat a fence that is indented inside a list item as a
fenced code block. Given:

```markdown
2. **Rule 100500.** Child of the shipped rule 61655:

   ```xml
   <rule id="100500" level="13">
   ```
```

the `xml` block is silently rendered as a **paragraph** containing a literal
` ```xml ` string, followed by escaped tags as inline code. The PDF then shows
`<rule id="100500">` as body text instead of a styled code block.

The symptom is easy to misread: a count of `<pre>` elements comes back lower than
the number of fences in the source. The fix is to dedent every fence to column
zero before conversion, which is what `dedent_fences()` does.

The same document renders correctly on GitHub, because GitHub's parser handles
nested fences. Only the PDF pipeline needs the workaround.

### 2. A space in `--user-data-dir` makes Chrome exit silently (Windows)

Chrome exits immediately and prints nothing useful. The cause is argument
joining: PowerShell's `Start-Process -ArgumentList` (and `&` with an array)
joins the arguments with spaces **without quoting them**, so
`--user-data-dir=C:\Users\Some Name\profile` arrives as two arguments and Chrome
gives up.

Two defences in this script:

- Chrome is launched via `subprocess.Popen` with a **list**, which quotes
  correctly.
- The profile is still created under a space-free base (`C:\Windows\Temp`,
  `/tmp`) so that anyone reproducing the render by hand does not hit it.

If you ever launch Chrome from PowerShell by hand, quote the value yourself:

```powershell
# wrong - silently fails
Start-Process chrome -ArgumentList '--headless=new','--remote-debugging-port=9222','--user-data-dir=C:\Users\Some Name\p'

# right
Start-Process chrome -ArgumentList '--headless=new','--remote-debugging-port=9222','--user-data-dir="C:\Users\Some Name\p"'
```

## Verifying output

Three checks that catch the usual failures:

```bash
# page count and page size
python -c "import pymupdf,sys; d=pymupdf.open(sys.argv[1]); print(len(d), d[0].rect)" file.pdf

# margins really applied (15 mm = 42.5 pt from the left edge)
# compose the cm x tm matrix, do not read tm alone - print applies a scale
```

And `--pageno N` to rasterise a page, which is the only check that catches
visual problems like a table running past the margin or a code block inheriting
inline styling.

## Notes

- Intermediate HTML is written to a temp directory and deleted unless
  `--keep-html` is passed.
- The footer label defaults to the document's first `# ` heading.
- Rendering all 9 documents takes a few seconds; each PDF is roughly 1 s.
