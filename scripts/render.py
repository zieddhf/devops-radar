#!/usr/bin/env python3
"""Render DevOps Radar Markdown editions into a static HTML site.

Markdown in ``digests/`` is the source of truth. This script writes only HTML
(plus ``.nojekyll``) to ``_site/`` so GitHub Pages never serves source files.
Rendered Markdown is sanitized with nh3 before it is inserted into a template.
"""

from __future__ import annotations

import argparse
import html
import re
import shutil
import sys
from datetime import date, datetime, time, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

try:
    import markdown
except ImportError:  # pragma: no cover - environment check
    raise SystemExit("Python Markdown is required: python3 -m pip install -r requirements.txt")

try:
    import nh3
except ImportError:  # pragma: no cover - environment check
    raise SystemExit("nh3 is required: python3 -m pip install -r requirements.txt")

ROOT = Path(__file__).resolve().parent.parent
DIGESTS_DIR = ROOT / "digests"
TEMPLATES_DIR = ROOT / "templates"
SITE_DIR = ROOT / "_site"
DEFAULT_BASE_URL = "https://zieddhf.github.io/devops-radar/"
TUNIS = ZoneInfo("Africa/Tunis")

ALLOWED_TAGS = {
    "a",
    "blockquote",
    "br",
    "code",
    "del",
    "em",
    "h2",
    "h3",
    "h4",
    "hr",
    "li",
    "ol",
    "p",
    "pre",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "ul",
}
ALLOWED_ATTRIBUTES = {
    "a": {"href", "title"},
    "code": {"class"},
    "h2": {"id"},
    "h3": {"id"},
    "h4": {"id"},
    "td": {"align"},
    "th": {"align"},
}

H1_RE = re.compile(r"^#\s+DevOps Radar\s+[—–-]\s+(\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE)
META_RE = re.compile(r"^\*\*Window:\*\*.*$", re.MULTILINE)
ITEMS_RE = re.compile(r"\*\*Items:\*\*\s*(\d+)", re.IGNORECASE)
MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def human_date(value: date) -> str:
    return f"{MONTHS[value.month - 1]} {value.day}, {value.year}"


def digest_paths() -> list[Path]:
    paths = [
        path
        for path in DIGESTS_DIR.glob("*.md")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", path.stem)
    ]
    return sorted(paths, key=lambda path: path.stem, reverse=True)


def strip_markdown(text: str) -> str:
    text = re.sub(r"\[([^\]]*)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    text = re.sub(r"__([^_]+)__", r"\1", text)
    text = re.sub(r"(?<!\w)[*_](\S.*?\S)[*_](?!\w)", r"\1", text)
    text = re.sub(r"^\s*#+\s*", "", text, flags=re.MULTILINE)
    text = re.sub(r"^\s*>\s?", "", text, flags=re.MULTILINE)
    return re.sub(r"\s+", " ", text).strip()


def truncate(text: str, limit: int = 200) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rstrip()
    sentence = max(cut.rfind(". "), cut.rfind("! "), cut.rfind("? "))
    if sentence >= int(limit * 0.55):
        return cut[: sentence + 1].strip()
    space = cut.rfind(" ")
    if space >= int(limit * 0.7):
        cut = cut[:space]
    return cut.rstrip(" ,;:-") + "…"


def section_body(raw: str, heading: str) -> str:
    match = re.search(rf"^##\s+{heading}\s*$", raw, re.MULTILINE | re.IGNORECASE)
    if not match:
        return ""
    rest = raw[match.end() :]
    next_heading = re.search(r"^##\s+", rest, re.MULTILINE)
    return rest[: next_heading.start()] if next_heading else rest


def tldr_bullets(raw: str) -> list[str]:
    body = section_body(raw, r"TL;?DR")
    bullets = re.findall(r"^\s*[-*]\s+(.+)$", body, re.MULTILINE)
    return [strip_markdown(bullet) for bullet in bullets]


def parse_digest(path: Path) -> dict:
    raw = read_text(path)
    try:
        digest_date = datetime.strptime(path.stem, "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValueError(f"{path.name}: filename is not a YYYY-MM-DD date") from exc

    h1 = H1_RE.search(raw)
    if not h1:
        raise ValueError(f"{path.name}: expected '# DevOps Radar — YYYY-MM-DD'")
    if h1.group(1) != path.stem:
        raise ValueError(f"{path.name}: H1 date {h1.group(1)} does not match filename")

    lines = raw.splitlines()
    title_index = next(
        index for index, line in enumerate(lines) if line.startswith("# ")
    )
    cursor = title_index + 1
    while cursor < len(lines) and not lines[cursor].strip():
        cursor += 1
    meta_raw = ""
    if cursor < len(lines) and lines[cursor].strip().startswith("**Window:**"):
        meta_raw = lines[cursor].strip()
        cursor += 1
    body = "\n".join(lines[cursor:]).strip() + "\n"

    items_match = ITEMS_RE.search(meta_raw)
    item_count = int(items_match.group(1)) if items_match else len(
        re.findall(r"^###\s+\d+\.", body, re.MULTILINE)
    )
    bullets = tldr_bullets(raw)
    summary = " · ".join(bullets[:2]) if bullets else ""
    if not summary:
        summary = f"DevOps Radar edition for {human_date(digest_date)}."

    return {
        "path": path,
        "stem": path.stem,
        "date": digest_date,
        "date_human": human_date(digest_date),
        "title": f"DevOps Radar — {human_date(digest_date)}",
        "meta_raw": meta_raw,
        "item_count": item_count,
        "summary": summary,
        "headline": truncate(bullets[0], 120) if bullets else "Daily edition",
        "bullets": bullets,
        "body": body,
        "raw": raw,
    }


def format_meta(data: dict) -> str:
    if not data["meta_raw"]:
        return f"<strong>Items:</strong> {data['item_count']}"
    escaped = html.escape(data["meta_raw"])
    return re.sub(r"\*\*([^*]+):\*\*", r"<strong>\1:</strong>", escaped)


def render_markdown(text: str) -> str:
    md = markdown.Markdown(
        extensions=["extra", "sane_lists", "toc"],
        extension_configs={"toc": {"permalink": False}},
    )
    rendered = md.convert(text)
    return nh3.clean(
        rendered,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        url_schemes={"http", "https", "mailto"},
        strip_comments=True,
        link_rel="noopener noreferrer",
    )


def apply_template(template: str, **values: str) -> str:
    result = template
    for key, value in values.items():
        result = result.replace("{{" + key + "}}", value)
    leftover = re.findall(r"\{\{[A-Z_]+\}\}", result)
    if leftover:
        raise ValueError(f"template placeholders were not replaced: {sorted(set(leftover))}")
    return result


def published_iso(day: date) -> str:
    local = datetime.combine(day, time(hour=6, minute=30), tzinfo=TUNIS)
    return local.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def render_digest(
    path: Path, *, css: str, template: str, base_url: str, site_dir: Path
) -> dict:
    data = parse_digest(path)
    content = render_markdown(data["body"])
    canonical = f"{base_url}{data['stem']}.html"
    description = truncate(data["summary"], 180)
    output = apply_template(
        template,
        CSS=css,
        TITLE=html.escape(data["title"]),
        DESCRIPTION=html.escape(description),
        CANONICAL=html.escape(canonical),
        PUBLISHED=html.escape(published_iso(data["date"])),
        KICKER="Daily edition · Africa/Tunis",
        META=format_meta(data),
        CONTENT=content,
        DATE_HUMAN=html.escape(data["date_human"]),
    )
    target = site_dir / f"{data['stem']}.html"
    write_text(target, output)
    return {
        "stem": data["stem"],
        "title": data["title"],
        "date": data["date_human"],
        "item_count": data["item_count"],
        "description": description,
        "headline": data["headline"],
        "summary": data["summary"],
        "target": target,
    }


def render_index(
    editions: list[dict], *, css: str, template: str, base_url: str, site_dir: Path
) -> Path:
    cards: list[str] = []
    for edition in editions:
        summary = truncate(edition["summary"], 220)
        cards.append(
            f"""<a class="card" href="./{html.escape(edition["stem"])}.html">
  <div class="date">{html.escape(edition["date"])}</div>
  <h2>{html.escape(edition["headline"])}</h2>
  <p>{html.escape(summary)}</p>
  <span class="count">{edition["item_count"]} items · read edition →</span>
</a>"""
        )
    if not cards:
        cards.append(
            '<div class="empty">No editions yet. The first daily edition will appear here.</div>'
        )
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    output = apply_template(
        template,
        CSS=css,
        CANONICAL=html.escape(base_url),
        COUNT=str(len(editions)),
        GENERATED_AT=html.escape(generated),
        CARDS="\n".join(cards),
    )
    target = site_dir / "index.html"
    write_text(target, output)
    return target


def render_404(*, css: str, template: str, base_url: str, site_dir: Path) -> Path:
    output = apply_template(
        template,
        CSS=css,
        CANONICAL=html.escape(f"{base_url}404.html"),
    )
    target = site_dir / "404.html"
    write_text(target, output)
    return target


def prepare_site(site_dir: Path) -> None:
    resolved = site_dir.resolve()
    expected = (ROOT / "_site").resolve()
    if resolved != expected:
        # A custom --site directory is only allowed outside the repository root
        # or under a clearly generated path; never delete the project itself.
        if resolved == ROOT.resolve() or ROOT.resolve() in resolved.parents and resolved.name != "_site":
            raise SystemExit(f"refusing to clean unexpected site directory: {resolved}")
    if site_dir.is_symlink():
        raise SystemExit(f"refusing to use a symlink as the output directory: {site_dir}")
    if site_dir.exists():
        shutil.rmtree(site_dir)
    site_dir.mkdir(parents=True, exist_ok=True)


def render_site(*, site_dir: Path, base_url: str) -> list[dict]:
    prepare_site(site_dir)
    css = read_text(TEMPLATES_DIR / "base.css")
    digest_template = read_text(TEMPLATES_DIR / "digest.tpl")
    index_template = read_text(TEMPLATES_DIR / "index.tpl")
    not_found_template = read_text(TEMPLATES_DIR / "404.tpl")

    editions: list[dict] = []
    for path in digest_paths():
        editions.append(
            render_digest(
                path,
                css=css,
                template=digest_template,
                base_url=base_url,
                site_dir=site_dir,
            )
        )
    render_index(
        editions,
        css=css,
        template=index_template,
        base_url=base_url,
        site_dir=site_dir,
    )
    render_404(
        css=css,
        template=not_found_template,
        base_url=base_url,
        site_dir=site_dir,
    )
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")

    # Guard against accidentally shipping source Markdown or templates.
    unexpected = [
        path.name
        for path in site_dir.iterdir()
        if path.is_file() and path.suffix.lower() not in ("", ".html")
    ]
    if unexpected:
        raise RuntimeError(f"unexpected non-HTML files in {site_dir}: {unexpected}")
    return editions


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        default=str(SITE_DIR),
        help="Output directory (default: _site)",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Canonical site URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Render every digest (the default; kept for explicit CI usage)",
    )
    args = parser.parse_args()

    base_url = args.base_url if args.base_url.endswith("/") else args.base_url + "/"
    site_dir = Path(args.site).resolve()
    try:
        editions = render_site(site_dir=site_dir, base_url=base_url)
    except (ValueError, RuntimeError) as exc:
        print(f"render failed: {exc}", file=sys.stderr)
        return 1

    print(f"Rendered {len(editions)} edition(s) to {site_dir}")
    for edition in editions:
        print(f"  {edition['stem']}.html · {edition['item_count']} items")
    print(f"  index.html · 404.html · .nojekyll")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
