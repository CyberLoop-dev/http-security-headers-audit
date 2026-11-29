from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Iterable

CHECKS = (
    ("strict-transport-security", "HSTS", "Set Strict-Transport-Security on HTTPS responses."),
    ("content-security-policy", "CSP", "Define a Content-Security-Policy appropriate for the site."),
    ("x-content-type-options", "MIME sniffing", "Set X-Content-Type-Options: nosniff."),
    ("referrer-policy", "Referrer policy", "Set a deliberate Referrer-Policy."),
    ("permissions-policy", "Permissions policy", "Declare which browser features the page needs."),
)

def parse_headers(text: str) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("HTTP/"):
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if key:
            headers.setdefault(key, []).append(value.strip())
    return headers

def audit(headers: dict[str, list[str]]) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for key, label, advice in CHECKS:
        values = headers.get(key, [])
        status = "present" if values else "missing"
        detail = ", ".join(values) if values else advice
        if len(values) > 1:
            status = "duplicate"
            detail = f"{len(values)} values found; review which value the browser receives."
        if key == "strict-transport-security" and values:
            try:
                max_age = next((int(part.split("=", 1)[1]) for part in values[-1].split(";") if part.strip().lower().startswith("max-age=")), 0)
            except ValueError:
                max_age = 0
            if max_age < 15552000:
                status = "review"
                detail = "HSTS max-age is below 15552000 seconds or could not be parsed."
        if key == "content-security-policy" and values:
            csp = values[-1].lower()
            warnings = []
            if "'unsafe-inline'" in csp: warnings.append("contains unsafe-inline")
            if "'unsafe-eval'" in csp: warnings.append("contains unsafe-eval")
            if "default-src *" in csp: warnings.append("default-src allows wildcard sources")
            if warnings:
                status = "review"
                detail = "; ".join(warnings)
        results.append({"header": key, "label": label, "status": status, "detail": detail})
    has_frame_ancestors = any("frame-ancestors" in value.lower() for value in headers.get("content-security-policy", []))
    has_xfo = bool(headers.get("x-frame-options"))
    results.append({
        "header": "frame-protection",
        "label": "Clickjacking protection",
        "status": "present" if has_frame_ancestors or has_xfo else "missing",
        "detail": "CSP frame-ancestors or X-Frame-Options was found." if has_frame_ancestors or has_xfo else "Add CSP frame-ancestors or X-Frame-Options where framing is not required."
    })
    return results

def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit saved HTTP response headers without making network requests.")
    parser.add_argument("file", type=Path, help="text file containing response headers")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)
    try:
        headers = parse_headers(args.file.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        parser.error(str(exc))
    report = audit(headers)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report:
            print(f"{item['status'].upper():8} {item['label']}: {item['detail']}")
    return 1 if any(item["status"] in {"missing", "review", "duplicate"} for item in report) else 0

if __name__ == "__main__":
    raise SystemExit(main())
