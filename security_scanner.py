#!/usr/bin/env python3
"""
AI Security Scanner — prolazi kroz projekat i trazi security ranjivosti
preko Gemini API-ja. Generise results.json i report.html.

UPOTREBA:
    pip install -r requirements.txt
    setx GEMINI_API_KEY "tvoj_kljuc"      (Windows)
    export GEMINI_API_KEY="tvoj_kljuc"    (Linux)
    python security_scanner.py "C:/putanja/do/projekta"
"""

import os
import sys
import json
import time
import argparse
import datetime
from pathlib import Path

try:
    from google import genai
    from google.genai import types
except ImportError:
    sys.exit("Nije instaliran paket. Pokreni: pip install -r requirements.txt")

# ----------------------------- KONFIG -----------------------------

MODEL = "gemini-4-neon"             # zahtevan coding/analiza; jeftinija alt: gemini-4-hydrogen
MAX_FILE_CHARS = 120_000            # max velicina fajla koji se salje odjednom
CHUNK_CHARS = 60_000                # deli vece fajlove na ovoliko
MAX_RETRIES = 5
SLEEP_BETWEEN_FILES = 0.5           # pauza izmedju fajlova (postuj rate limit)

EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".cs", ".go",
    ".rb", ".html", ".htm", ".sql", ".c", ".cpp", ".h", ".hpp", ".rs",
    ".kt", ".swift", ".vue", ".yml", ".yaml", ".xml", ".sh", ".ps1",
}

SKIP_DIRS = {
    "node_modules", ".git", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", "vendor", "bin", "obj",
    ".idea", ".vscode", "target", "out", "coverage",
}

SYSTEM_INSTRUCTION = """Ti si ekspert za bezbednost softvera (application security).
Analiziras izvorni kod i trazis PRAVA bezbednosna rizika.

Trazi:
- Injection (SQL, NoSQL, OS command, LDAP, template injection)
- XSS i druge client-side injection napade
- Hardcoded tajne (API kljucevi, passwordi, tokeni, private key-evi)
- Nesigurna autentifikacija/autorizacija (nedostatak provere, IDOR, bypass)
- Path traversal i file inclusion ranjivosti
- Nesigurna deserijalizacija, SSRF, open redirect
- Slaba kriptografija (hardcoded kljucevi, MD5/SHA1 za hesiranje lozinki, neinicijalizovani IV)
- Nesigurne konfiguracije (debug mod u produkciji, wildcard CORS, eksplicitno iskljucena verifikacija SSL-a)

Pravila:
- NE prijavljuj teoretske probleme bez dokaza u kodu. Samo ono sto je stvarno eksploatise.
- Nemoj prijavljivati dependency ranjivosti (to nije posao staticke analize koda).
- Ako nema ranjivosti, vrati praznu listu.

VRATI ISKLJUCIVO JSON u ovom formatu (bez markdown okvira, bez objasnjenja van JSON-a):
{
  "findings": [
    {
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "title": "kratak naziv",
      "lines": "12-15",
      "description": "sta je problem i kako se eksploatise",
      "fix": "konkretan predlog ispravke"
    }
  ]
}"""

USER_PROMPT = """Pronadji bezbednosne ranjivosti u sledecem kodu.
Fajl: {path}
Deo: {part_info}

```{lang}
{code}
```"""

# ----------------------------- POMOCNE -----------------------------

def iter_files(root: Path):
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in EXTENSIONS or p.name == ".env":
            yield p


def lang_of(path: Path) -> str:
    return path.suffix.lstrip(".").lower() or "text"


def chunk_code(code: str, size: int):
    """Deli kod na delove, ali na granicama linija (ne preseca usred linije)."""
    chunks, cur, cur_len = [], [], 0
    for line in code.splitlines(keepends=True):
        if cur_len + len(line) > size and cur:
            chunks.append("".join(cur))
            cur, cur_len = [], 0
        cur.append(line)
        cur_len += len(line)
    if cur:
        chunks.append("".join(cur))
    return chunks


def get_line_ranges(chunks):
    """Vraca (start, end) redni broj za svaki chunk da bismo mogli mapirati 'lines'."""
    ranges, line_no = [], 1
    for ch in chunks:
        n = ch.count("\n")
        ranges.append((line_no, line_no + n))
        line_no += n
    return ranges


def analyze_chunk(client, file_path, code, part_info, retries=MAX_RETRIES):
    prompt = USER_PROMPT.format(path=file_path, part_info=part_info,
                                lang=lang_of(Path(file_path)), code=code)
    for attempt in range(retries):
        try:
            resp = client.models.generate_content(
                model=MODEL,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_INSTRUCTION,
                    temperature=0.1,
                    response_mime_type="application/json",
                    thinking_config=types.ThinkingConfig(thinking_level="high"),
                ),
            )
            text = resp.text.strip()
            if text.startswith("```"):
                text = text.strip("`")
                text = text[text.find("{"):]
            return json.loads(text).get("findings", [])
        except json.JSONDecodeError:
            return []          # model nije vratio validan JSON -> bez nalaza
        except Exception as e:
            msg = str(e)
            if "429" in msg or "500" in msg or "503" in msg or "UNAVAILABLE" in msg:
                wait = 2 ** attempt * 3
                print(f"      [rate limit/greska, cekam {wait}s] {msg[:100]}")
                time.sleep(wait)
                continue
            print(f"      [greska] {msg[:200]}")
            return []
    print("      [odustajem od ovog dela nakon retry-ja]")
    return []


def offset_lines(findings, base_line):
    """Povecava brojeve linija iz chunk-a za baznu liniju fajla."""
    for f in findings:
        try:
            if "-" in str(f.get("lines", "")):
                a, b = f["lines"].split("-")
                f["lines"] = f"{int(a)+base_line}-{int(b)+base_line}"
            elif f.get("lines"):
                f["lines"] = str(int(f["lines"]) + base_line)
        except (ValueError, TypeError):
            pass
    return findings


# ----------------------------- GLAVNI -----------------------------

def main():
    ap = argparse.ArgumentParser(description="AI Security Scanner (Gemini API)")
    ap.add_argument("path", help="folder projekta koji se skenira")
    ap.add_argument("--out", default="security_report", help="prefiks izlaznih fajlova")
    ap.add_argument("--max-files", type=int, default=0, help="ogranici broj fajlova (0 = sve)")
    args = ap.parse_args()

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        sys.exit("Nije postavljen GEMINI_API_KEY!")

    root = Path(args.path)
    if not root.is_dir():
        sys.exit(f"Folder ne postoji: {root}")

    client = genai.Client(api_key=api_key)
    files = list(iter_files(root))
    if args.max_files:
        files = files[: args.max_files]
    print(f"Pronadjeno {len(files)} fajlova za skeniranje.\n")

    all_results, t0 = [], time.time()

    for i, fp in enumerate(files, 1):
        rel = fp.relative_to(root)
        print(f"[{i}/{len(files)}] {rel}")
        try:
            code = fp.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            print(f"      [preskacem: {e}]")
            continue

        if len(code) > MAX_FILE_CHARS:
            print("      [veliki fajl — preskacem (povecaj MAX_FILE_CHARS ako treba)]")
            continue

        chunks = chunk_code(code, CHUNK_CHARS)
        ranges = get_line_ranges(chunks)
        file_findings = []

        for ci, chunk in enumerate(chunks):
            part_info = f"deo {ci+1}/{len(chunks)} (linije {ranges[ci][0]}-{ranges[ci][1]})" \
                        if len(chunks) > 1 else "ceo fajl"
            findings = analyze_chunk(client, rel, chunk, part_info)
            findings = offset_lines(findings, ranges[ci][0] - 1)
            file_findings.extend(findings)

        for f in file_findings:
            f["file"] = str(rel)
        all_results.extend(file_findings)
        sev = {}
        for f in file_findings:
            sev[f.get("severity", "?")] = sev.get(f.get("severity", "?"), 0) + 1
        if file_findings:
            print(f"      -> {len(file_findings)} nalaza: {sev}")
        time.sleep(SLEEP_BETWEEN_FILES)

    # sortiranje po ozbiljnosti
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_results.sort(key=lambda f: order.get(f.get("severity", ""), 9))

    # JSON
    report = {
        "scanned_at": datetime.datetime.now().isoformat(),
        "project": str(root),
        "model": MODEL,
        "files_scanned": len(files),
        "total_findings": len(all_results),
        "findings": all_results,
    }
    json_path = f"{args.out}.json"
    Path(json_path).write_text(json.dumps(report, indent=2, ensure_ascii=False),
                              encoding="utf-8")
    print(f"\nSacuvano: {json_path}")

    # HTML
    html_path = f"{args.out}.html"
    Path(html_path).write_text(build_html(report), encoding="utf-8")
    print(f"Sacuvano: {html_path}")

    dt = time.time() - t0
    print(f"\nGotovo za {dt/60:.1f} min. Ukupno nalaza: {len(all_results)}")


# ----------------------------- HTML -----------------------------

def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


COLORS = {"CRITICAL": "#b71c1c", "HIGH": "#e64a19", "MEDIUM": "#f9a825", "LOW": "#2e7d32"}


def build_html(r):
    rows = ""
    for f in r["findings"]:
        sev = f.get("severity", "?").upper()
        color = COLORS.get(sev, "#555")
        rows += f"""
        <div class="finding" style="border-left:6px solid {color}">
          <div class="head">
            <span class="badge" style="background:{color}">{esc(sev)}</span>
            <b>{esc(f.get('title',''))}</b>
            <span class="loc">{esc(f.get('file',''))} : linije {esc(f.get('lines','?'))}</span>
          </div>
          <p>{esc(f.get('description',''))}</p>
          <div class="fix"><b>Fix:</b> {esc(f.get('fix',''))}</div>
        </div>"""

    counts = {}
    for f in r["findings"]:
        s = f.get("severity", "?").upper()
        counts[s] = counts.get(s, 0) + 1
    chips = "".join(
        f'<span class="badge" style="background:{COLORS.get(s,"#555")}">{s}: {n}</span> '
        for s, n in sorted(counts.items(), key=lambda kv: order.get(kv[0], 9))
    )

    return f"""<!DOCTYPE html>
<html lang="sr"><head><meta charset="utf-8">
<title>Security izvestaj — {esc(r['project'])}</title>
<style>
 body{{font-family:Segoe UI,Arial,sans-serif;max-width:1000px;margin:30px auto;padding:0 16px;color:#222}}
 h1{{margin-bottom:4px}} .meta{{color:#666;font-size:14px;margin-bottom:20px}}
 .finding{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:14px 16px;margin:12px 0;
          box-shadow:0 1px 3px rgba(0,0,0,.08)}}
 .head{{margin-bottom:8px}} .loc{{color:#777;font-size:13px;margin-left:10px}}
 .badge{{color:#fff;padding:3px 10px;border-radius:12px;font-size:12px;font-weight:700}}
 .fix{{background:#f4f6f8;padding:10px;border-radius:6px;margin-top:8px;font-size:14px}}
 #summary{{margin:14px 0}}
</style></head><body>
<h1>🔒 AI Security izveštaj</h1>
<div class="meta">
  Projekat: {esc(r['project'])}<br>
  Datum: {esc(r['scanned_at'])}<br>
  Model: {esc(r['model'])} &nbsp;|&nbsp; Fajlova skenirano: {r['files_scanned']}
  &nbsp;|&nbsp; Ukupno nalaza: <b>{r['total_findings']}</b>
</div>
<div id="summary">{chips}</div>
{rows if rows else '<p>✅ Nije pronađena nijedna ranjivost.</p>'}
</body></html>"""


order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


if __name__ == "__main__":
    main()