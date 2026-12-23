#!/usr/bin/env python3
"""Generate safely escaped HTML and valid JSON from an audit text report."""
import datetime, html, json, pathlib, sys
def main():
    if len(sys.argv) != 5: raise SystemExit("usage: report.py INPUT.txt OUTPUT.html OUTPUT.json PLATFORM")
    source, html_path, json_path = map(pathlib.Path, sys.argv[1:4])
    platform = sys.argv[4]
    text = source.read_text(encoding="utf-8", errors="replace")
    sections, current, lines = {}, None, []
    for line in text.splitlines():
        if line.startswith("== "):
            if current is not None: sections[current] = "\\n".join(lines).strip()
            current, lines = line[3:].strip(), []
        elif current is not None: lines.append(line)
    if current is not None: sections[current] = "\\n".join(lines).strip()
    host = next((line[6:].strip() for line in text.splitlines() if line.startswith("Host: ")), "unknown")
    generated = datetime.datetime.now(datetime.timezone.utc).isoformat()
    title = platform + " IT Audit Report"
    payload = {"report": title, "generated": generated, "host": host, "sections": sections}
    pathlib.Path(json_path).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\\n", encoding="utf-8")
    parts = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
             "<title>" + html.escape(title) + "</title><style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;background:#f5f6f8;color:#20242a}main{max-width:1100px;margin:auto}.section{background:white;padding:1rem;margin:1rem 0;border-left:4px solid #3978b8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f5f6;padding:.75rem}</style></head><body><main>",
             "<h1>" + html.escape(title) + "</h1><p>Generated: " + html.escape(generated) + "</p><p>Host: " + html.escape(host) + "</p>"]
    for name, data in sections.items():
        parts.append("<section class=\"section\"><h2>" + html.escape(name) + "</h2><pre>" + html.escape(data) + "</pre></section>")
    parts.append("</main></body></html>")
    pathlib.Path(html_path).write_text("\\n".join(parts) + "\\n", encoding="utf-8")
if __name__ == "__main__": main()
