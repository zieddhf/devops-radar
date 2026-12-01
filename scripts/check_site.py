#!/usr/bin/env python3
"""Check the generated DevOps Radar site before deployment.

The site must contain only HTML and ``.nojekyll``: no Markdown, templates,
stylesheets, scripts or images. Every local link must resolve to a file inside
the site, and every rendered page must keep the expected security baseline.
"""

from __future__ import annotations

import argparse
import html as html_module
import json
import re
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DIGESTS_DIR = ROOT / "digests"
DEFAULT_SITE = ROOT / "_site"

FORBIDDEN_TAGS = {
    "audio",
    "base",
    "embed",
    "form",
    "iframe",
    "img",
    "input",
    "object",
    "script",
    "source",
    "track",
    "video",
}
FORBIDDEN_SCHEMES = {"data", "javascript", "vbscript"}
PERSONAL_RE = re.compile(
    r"\b(why it matters for you|zied|dhouaifi|ankaboot|sousse)\b", re.IGNORECASE
)
SHORTENERS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: Counter[str] = Counter()
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.errors: list[str] = []
        self.has_title = False
        self.has_charset = False
        self.has_csp = False
        self.has_viewport = False
        self.lang = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        self.tags[tag] += 1
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag == "html":
            self.lang = attributes.get("lang", "")
        if tag == "title":
            self.has_title = True
        if tag == "meta":
            if attributes.get("charset", "").lower() == "utf-8":
                self.has_charset = True
            if attributes.get("name", "").lower() == "viewport":
                self.has_viewport = True
            if attributes.get("http-equiv", "").lower() == "content-security-policy":
                content = attributes.get("content", "").lower()
                if "default-src 'none'" in content:
                    self.has_csp = True
        if tag in FORBIDDEN_TAGS:
            self.errors.append(f"forbidden <{tag}> tag")
        if tag == "link":
            rel = attributes.get("rel", "").lower()
            href = attributes.get("href", "")
            if rel != "canonical":
                self.errors.append(f"only canonical <link> tags are allowed, found rel={rel!r}")
            elif not href.startswith(("http://", "https://")):
                self.errors.append(f"canonical link must be absolute: {href[:100]!r}")
        if "style" in attributes:
            self.errors.append(f"inline style attribute on <{tag}>")
        for key, value in attributes.items():
            if key.startswith("on"):
                self.errors.append(f"event handler attribute {key}= on <{tag}>")
            if key in ("href", "src", "action", "formaction"):
                scheme = urlsplit(value).scheme.lower()
                if scheme in FORBIDDEN_SCHEMES:
                    self.errors.append(f"unsafe {key} scheme: {value[:80]}")
        if tag == "a" and "href" in attributes:
            self.links.append(attributes["href"])
        if "id" in attributes:
            self.ids.add(attributes["id"])

    handle_startendtag = handle_starttag


def check_page(path: Path, site_root: Path) -> tuple[list[str], list[str], dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    errors: list[str] = []
    warnings: list[str] = []
    relative = path.relative_to(site_root)
    if not text.lstrip().lower().startswith("<!doctype html>"):
        errors.append("missing <!doctype html>")
    if "{{" in text or "}}" in text:
        errors.append("unreplaced template placeholder")
    if PERSONAL_RE.search(text):
        match = PERSONAL_RE.search(text)
        errors.append(f"personal framing found: {match.group(0)!r}" if match else "personal framing found")

    parser = PageParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception as exc:  # noqa: BLE001 - malformed HTML should be a check failure
        errors.append(f"HTML parse error: {exc}")
        return errors, warnings, {}

    if parser.lang.lower() != "en":
        errors.append(f'<html lang="en"> expected, found {parser.lang!r}')
    if not parser.has_title:
        errors.append("missing <title>")
    if not parser.has_charset:
        errors.append("missing UTF-8 charset meta")
    if not parser.has_viewport:
        warnings.append("missing viewport meta")
    if not parser.has_csp:
        errors.append("missing Content-Security-Policy meta with default-src 'none'")
    for message in parser.errors:
        errors.append(message)

    local_links = 0
    external_links = 0
    for href in parser.links:
        value = href.strip()
        if not value:
            continue
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme in FORBIDDEN_SCHEMES:
            errors.append(f"unsafe link: {value[:100]}")
            continue
        if scheme in ("http", "https"):
            external_links += 1
            host = (parts.hostname or "").lower()
            if host in SHORTENERS:
                errors.append(f"link shortener is not allowed: {value[:100]}")
            if scheme == "http":
                warnings.append(f"non-HTTPS external link: {value[:100]}")
            continue
        if scheme == "mailto":
            continue
        if scheme:
            errors.append(f"unsupported link scheme {scheme!r}: {value[:100]}")
            continue
        if value.startswith("//"):
            errors.append(f"protocol-relative link is not allowed: {value[:100]}")
            continue

        local_links += 1
        path_part = unquote(parts.path)
        if parts.fragment and not path_part:
            if parts.fragment not in parser.ids:
                errors.append(f"missing anchor target: #{parts.fragment}")
            continue
        if not path_part:
            continue
        if path_part.startswith("/"):
            target = (site_root / path_part.lstrip("/")).resolve()
        else:
            target = (path.parent / path_part).resolve()
        try:
            target.relative_to(site_root.resolve())
        except ValueError:
            errors.append(f"local link escapes the site: {value[:100]}")
            continue
        if not target.exists():
            errors.append(f"broken local link: {value[:100]} -> {target.relative_to(site_root.resolve())}")
            continue
        if target.is_dir():
            index = target / "index.html"
            if not index.exists():
                errors.append(f"local link points to a directory without index.html: {value[:100]}")
            continue
        if target.suffix.lower() != ".html":
            errors.append(f"local link points to a non-HTML file: {value[:100]}")
    if parser.tags.get("script"):
        warnings.append("script tag counted after forbidden-tag check")
    stats = {
        "local_links": local_links,
        "external_links": external_links,
        "tags": sum(parser.tags.values()),
    }
    return errors, warnings, stats


def check_site(site_root: Path) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    files: list[Path] = []
    if not site_root.exists():
        return {
            "ok": False,
            "errors": [f"site directory does not exist: {site_root}"],
            "warnings": [],
            "files": [],
        }
    for path in sorted(site_root.rglob("*")):
        if path.is_dir():
            continue
        files.append(path)
        relative = path.relative_to(site_root)
        if path.name == ".nojekyll":
            continue
        if path.suffix.lower() != ".html":
            errors.append(f"non-HTML file in site: {relative}")
            continue
        page_errors, page_warnings, _ = check_page(path, site_root)
        errors.extend(f"{relative}: {message}" for message in page_errors)
        warnings.extend(f"{relative}: {message}" for message in page_warnings)

    names = {path.name for path in files}
    if "index.html" not in names:
        errors.append("missing index.html")
    if "404.html" not in names:
        errors.append("missing 404.html")
    if ".nojekyll" not in names:
        errors.append("missing .nojekyll")

    for digest in sorted(DIGESTS_DIR.glob("*.md")):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", digest.stem):
            continue
        if f"{digest.stem}.html" not in names:
            errors.append(f"digest has no rendered page: {digest.name}")

    html_files = [path for path in files if path.suffix.lower() == ".html"]
    total_local = 0
    total_external = 0
    for path in html_files:
        page_errors, _, stats = check_page(path, site_root)
        if page_errors:
            continue
        total_local += int(stats.get("local_links", 0))
        total_external += int(stats.get("external_links", 0))

    return {
        "ok": not errors,
        "site": str(site_root),
        "files": [str(path.relative_to(site_root)) for path in files],
        "html_pages": len(html_files),
        "local_links": total_local,
        "external_links": total_external,
        "errors": errors,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", default=str(DEFAULT_SITE), help="Generated site directory")
    parser.add_argument("--json", action="store_true", help="Print a JSON report")
    args = parser.parse_args()

    report = check_site(Path(args.site).resolve())
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"Checked {report['html_pages']} HTML page(s) in {report['site']}")
        print(
            f"  local links: {report['local_links']} · external links: {report['external_links']}"
        )
        for error in report["errors"]:
            print(f"  ERROR: {error}")
        for warning in report["warnings"]:
            print(f"  WARN: {warning}")
        print("  OK" if report["ok"] else "  FAILED")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
