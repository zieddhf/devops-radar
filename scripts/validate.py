#!/usr/bin/env python3
"""Validate a DevOps Radar edition before it is rendered or deployed.

The validator is intentionally strict about provenance: when a candidate pool is
provided, every numbered item must cite at least one known candidate ref. That
keeps the editor model from inventing stories or quietly drifting away from the
collected evidence.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from common import (
    DIGESTS_DIR,
    canonical_url,
    extract_links,
    fmt_date,
    jaccard,
    load_json,
    parse_date,
    read_text,
    recent_digests,
    strip_markdown,
    versions_in,
)

REQUIRED_SECTIONS = {
    "tldr": ("tldr", "tl;dr", "tl dr"),
    "act": ("act now",),
    "platform": ("platform, cloud & tooling", "platform, cloud and tooling", "core stack updates", "platform cloud tooling"),
    "ecosystem": ("ecosystem & industry", "ecosystem and industry", "ecosystem industry"),
    "priorities": ("this week's priorities", "this week's moves", "this weeks priorities", "this weeks moves", "priorities"),
    "sources": ("sources checked",),
}
OPTIONAL_SECTIONS = {
    "watch": ("worth watching", "worth watching / learning", "worth watching learning"),
    "community": ("community pulse",),
}
SECTION_LABELS = {
    "tldr": "TL;DR",
    "act": "Act now",
    "platform": "Platform, cloud & tooling",
    "ecosystem": "Ecosystem & industry",
    "watch": "Worth watching",
    "community": "Community pulse",
    "priorities": "This week's priorities",
    "sources": "Sources checked",
}

FIELD_RE = re.compile(
    r"^-\s+\*\*(Source|What happened|Why it matters|Action|Learning angle|Background):\*\*\s*",
    re.MULTILINE,
)
REF_RE = re.compile(r"<!--\s*ref:\s*([A-Z]\d{3}(?:\s*,\s*[A-Z]\d{3})*)\s*-->")
ITEM_HEADING_RE = re.compile(r"^###\s+(\d+)\.\s+(.+?)\s*$", re.MULTILINE)
META_WINDOW_RE = re.compile(
    r"\*\*Window:\*\*\s*(\d{4}-\d{2}-\d{2})\s*(?:→|->|–|-)\s*(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)
META_ITEMS_RE = re.compile(r"\*\*Items:\*\*\s*(\d+)", re.IGNORECASE)
META_SOURCES_RE = re.compile(r"\*\*Sources checked:\*\*\s*(\d+)", re.IGNORECASE)
H1_RE = re.compile(r"^#\s+DevOps Radar\s+[—–-]\s+(\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE)
DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")

JOB_PATTERNS = [
    re.compile(r"\bjob\s+(posting|postings|market|opening|openings|board|boards|offer|offers|interview|interviews|search)\b", re.I),
    re.compile(r"\b(hiring|recruiting|recruitment|layoff|layoffs|downsizing)\b", re.I),
    re.compile(r"\b(salary|salaries|compensation|pay\s+range)\b", re.I),
    re.compile(r"\b(career|careers|career\s+advice|promotion)\b", re.I),
    re.compile(r"\b(visa|relocation|work\s+permit)\b", re.I),
]
PERSONAL_PATTERNS = [
    re.compile(r"\bzied\b", re.I),
    re.compile(r"\bdhouaifi\b", re.I),
    re.compile(r"\bankaboot\b", re.I),
    re.compile(r"\bsousse\b", re.I),
    re.compile(r"\byour\s+(stack|cv|profile|career)\b", re.I),
    re.compile(r"\bwhy it matters for you\b", re.I),
]
SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\btvly-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
DANGEROUS_HTML_RE = re.compile(
    r"<\s*(script|iframe|object|embed|form)\b|"
    r"\bon(?:click|dblclick|load|error|mouseover|mouseout|mousedown|mouseup|"
    r"focus|blur|submit|change|input|keydown|keyup|keypress|touchstart|touchend|"
    r"scroll|wheel|drag|drop|paste|copy|cut|contextmenu)\s*=|"
    r"javascript:",
    re.I,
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


@dataclass
class Item:
    number: int
    title: str
    section: str
    fields: dict[str, str]
    refs: list[str]
    source_url: str
    source_date: date | None
    is_background: bool
    main_links: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class Report:
    path: str
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def error(self, message: str) -> None:
        self.ok = False
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def normalize_heading(value: str) -> str:
    value = re.sub(r"[^\w\s&,;:/\-']+", " ", value)
    value = value.lower().replace("&", "and")
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def section_key(heading: str) -> str | None:
    normalized = normalize_heading(heading)
    for key, aliases in {**REQUIRED_SECTIONS, **OPTIONAL_SECTIONS}.items():
        for alias in aliases:
            if normalized == normalize_heading(alias) or normalized.startswith(normalize_heading(alias) + " "):
                return key
    return None


def split_sections(text: str) -> tuple[str, list[tuple[str, str, str]]]:
    h1 = H1_RE.search(text)
    lines = text.splitlines()
    sections: list[tuple[str, str, str]] = []
    current_key = None
    current_heading = ""
    current_lines: list[str] = []
    for line in lines:
        if line.startswith("## "):
            if current_key:
                sections.append((current_key, current_heading, "\n".join(current_lines).strip()))
            current_heading = line[3:].strip()
            current_key = section_key(current_heading) or "unknown"
            current_lines = []
        elif current_key:
            current_lines.append(line)
    if current_key:
        sections.append((current_key, current_heading, "\n".join(current_lines).strip()))
    return h1.group(1) if h1 else "", sections


def parse_fields(block: str) -> dict[str, str]:
    matches = list(FIELD_RE.finditer(block))
    fields: dict[str, str] = {}
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(block)
        value = block[start:end]
        value = re.sub(r"\s+", " ", value).strip()
        value = value.strip(" -")
        fields[match.group(1)] = value
    return fields


def parse_items(section_key: str, text: str) -> list[Item]:
    matches = list(ITEM_HEADING_RE.finditer(text))
    items: list[Item] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        block = text[match.end() : end].strip()
        fields = parse_fields(block)
        refs: list[str] = []
        for ref_match in REF_RE.finditer(block):
            refs.extend(part.strip().upper() for part in ref_match.group(1).split(",") if part.strip())
        source = fields.get("Source", "")
        source_urls = re.findall(r"\[[^\]]*\]\((https?://[^)\s]+)\)", source)
        if not source_urls:
            source_urls = extract_links(source)
        date_match = DATE_RE.search(source)
        source_date = date.fromisoformat(date_match.group(1)) if date_match else None
        is_background = bool(refs and any(ref.startswith("B") for ref in refs)) or "background" in match.group(2).lower()
        items.append(
            Item(
                number=int(match.group(1)),
                title=match.group(2).strip(),
                section=section_key,
                fields=fields,
                refs=refs,
                source_url=source_urls[0] if source_urls else "",
                source_date=source_date,
                is_background=is_background,
                main_links=extract_links(block),
            )
        )
    return items


def check_url(url: str, report: Report, context: str, *, main: bool = False) -> bool:
    if not url.startswith(("http://", "https://")):
        report.error(f"{context}: unsupported URL scheme: {url[:80]}")
        return False
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if not host:
        report.error(f"{context}: URL has no host: {url[:80]}")
        return False
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(".local"):
        report.error(f"{context}: local URL is not allowed: {url[:80]}")
        return False
    try:
        address = ipaddress.ip_address(host)
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            report.error(f"{context}: private IP URL is not allowed: {url[:80]}")
            return False
    except ValueError:
        pass
    if host in SHORTENERS:
        report.error(f"{context}: URL shortener is not allowed: {url[:80]}")
        return False
    if main and parsed.scheme != "https":
        report.error(f"{context}: source link must use https: {url[:80]}")
        return False
    if not main and parsed.scheme == "http":
        report.warn(f"{context}: non-https link: {url[:80]}")
    return True


def check_forbidden(text: str, report: Report, context: str) -> None:
    for pattern in JOB_PATTERNS:
        match = pattern.search(text)
        if match:
            report.error(f"{context}: job-market language found: '{match.group(0)}'")
    for pattern in PERSONAL_PATTERNS:
        match = pattern.search(text)
        if match:
            report.error(f"{context}: personal framing found: '{match.group(0)}'")
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            report.error(f"{context}: possible secret or key found")
    if DANGEROUS_HTML_RE.search(text):
        report.error(f"{context}: raw HTML or script-like content found")


def validate(
    path: Path,
    *,
    candidates: dict[str, dict[str, Any]] | None,
    stats: dict[str, Any] | None,
    strict_dates: bool,
    recent_days: int,
    min_items: int,
    max_items: int,
    launch: bool,
) -> Report:
    report = Report(path=str(path))
    text = read_text(path)
    digest_date, sections = split_sections(text)
    if not digest_date:
        report.error("missing H1: expected '# DevOps Radar — YYYY-MM-DD'")
    elif digest_date != path.stem:
        report.error(f"H1 date {digest_date} does not match filename {path.stem}")

    section_map: dict[str, str] = {}
    for key, heading, body in sections:
        if key == "unknown":
            report.error(f"unknown H2 section: '{heading}'")
            continue
        if key in section_map:
            report.error(f"duplicate H2 section: '{heading}'")
            continue
        section_map[key] = body

    for key in REQUIRED_SECTIONS:
        if key not in section_map:
            report.error(f"missing required section: {SECTION_LABELS[key]}")

    meta_window = META_WINDOW_RE.search(text)
    meta_items = META_ITEMS_RE.search(text)
    meta_sources = META_SOURCES_RE.search(text)
    if not meta_window:
        report.error("meta line missing a window: **Window:** YYYY-MM-DD → YYYY-MM-DD")
    if not meta_items:
        report.error("meta line missing **Items:** N")
    if not meta_sources:
        report.error("meta line missing **Sources checked:** N")

    window_start = window_end = None
    if meta_window:
        try:
            window_start = date.fromisoformat(meta_window.group(1))
            window_end = date.fromisoformat(meta_window.group(2))
        except ValueError:
            report.error("meta window contains an invalid date")
    if window_start and window_end and window_start > window_end:
        report.error("meta window start is after window end")

    items: list[Item] = []
    for key in ("act", "platform", "ecosystem", "watch"):
        if key in section_map:
            items.extend(parse_items(key, section_map[key]))

    if meta_items:
        declared = int(meta_items.group(1))
        if declared != len(items):
            report.error(f"meta says {declared} items but {len(items)} numbered items were found")
    if len(items) < min_items:
        report.error(f"only {len(items)} items; minimum is {min_items}")
    if len(items) > max_items:
        report.error(f"{len(items)} items; maximum is {max_items}")

    expected = 1
    for item in items:
        if item.number != expected:
            report.error(f"item numbering: expected {expected}, found {item.number} ('{item.title}')")
        expected = item.number + 1

    if meta_sources:
        declared_sources = int(meta_sources.group(1))
        if declared_sources < 5:
            report.error(f"**Sources checked:** {declared_sources} is too low")
        if declared_sources > 300:
            report.error(f"**Sources checked:** {declared_sources} is implausibly high")
        if stats and stats.get("sources_checked"):
            actual = int(stats["sources_checked"])
            if abs(declared_sources - actual) > 10:
                report.warn(
                    f"**Sources checked:** {declared_sources} differs from collector count {actual}"
                )

    if "tldr" in section_map:
        bullets = re.findall(r"^\s*[-*]\s+(.+)$", section_map["tldr"], re.MULTILINE)
        if not 3 <= len(bullets) <= 5:
            report.error(f"TL;DR has {len(bullets)} bullets; expected 3-5")
        for bullet in bullets:
            if len(strip_markdown(bullet)) < 25:
                report.warn(f"TL;DR bullet is very short: '{strip_markdown(bullet)[:60]}'")

    if "priorities" in section_map:
        priorities = re.findall(r"^\s*\d+\.\s+(.+)$", section_map["priorities"], re.MULTILINE)
        if not 3 <= len(priorities) <= 5:
            report.error(f"This week's priorities has {len(priorities)} items; expected 3-5")

    if "sources" in section_map:
        sources = re.findall(r"^\s*[-*]\s+(.+)$", section_map["sources"], re.MULTILINE)
        if len(sources) < 5:
            report.error(f"Sources checked has {len(sources)} bullets; expected at least 5")

    if "community" in section_map:
        pulse = re.findall(r"^\s*[-*]\s+(.+)$", section_map["community"], re.MULTILINE)
        if len(pulse) > 3:
            report.error(f"Community pulse has {len(pulse)} bullets; maximum is 3")
        for bullet in pulse:
            if not re.search(r"\[[^\]]+\]\(https?://[^)]+\)", bullet):
                report.error(f"Community pulse bullet has no link: '{strip_markdown(bullet)[:80]}'")

    history = recent_digests(recent_days, before=date.fromisoformat(digest_date)) if digest_date else []
    history_urls: set[str] = set()
    history_titles: list[str] = []
    for old_path in history:
        old_text = read_text(old_path)
        history_urls.update(canonical_url(link) for link in extract_links(old_text))
        history_titles.extend(re.findall(r"^###\s+\d+\.\s+(.+?)\s*$", old_text, re.MULTILINE))

    seen_titles: list[str] = []
    seen_urls: set[str] = set()
    for item in items:
        context = f"item {item.number} ('{item.title}')"
        for field_name in ("What happened", "Why it matters", "Action"):
            if field_name not in item.fields:
                item.errors.append(f"missing **{field_name}:** field")
            elif len(item.fields[field_name]) < (30 if field_name != "Action" else 12):
                item.errors.append(f"**{field_name}:** is too short")
        if "Why it matters for you" in " ".join(item.fields):
            item.errors.append("use **Why it matters:**, not **Why it matters for you:**")
        if not item.source_url:
            item.errors.append("**Source:** has no link")
        else:
            check_url(item.source_url, report, context, main=True)
            key = canonical_url(item.source_url)
            if key in seen_urls:
                item.errors.append("duplicate source URL in this edition")
            seen_urls.add(key)
            if key in history_urls:
                best = max((jaccard(item.title, old) for old in history_titles), default=0)
                if best >= 0.72:
                    item.errors.append("looks like a repeat of a recent edition")
                else:
                    item.warnings.append("source URL appeared in a recent edition; confirm this is a follow-up")

        if item.source_date is None:
            item.errors.append("**Source:** has no YYYY-MM-DD date")
        elif strict_dates and not launch and window_start and window_end:
            if item.is_background:
                if item.source_date < window_end - timedelta(days=8):
                    item.errors.append(
                        f"background source date {fmt_date(item.source_date)} is older than 8 days"
                    )
            else:
                if item.source_date < window_start - timedelta(days=1):
                    item.errors.append(
                        f"source date {fmt_date(item.source_date)} is before the window start {fmt_date(window_start)}"
                    )
                if item.source_date > window_end + timedelta(days=1):
                    item.errors.append(
                        f"source date {fmt_date(item.source_date)} is after the window end {fmt_date(window_end)}"
                    )

        if item.is_background and item.section != "watch" and not launch:
            item.errors.append("background items may only appear in Worth watching")
        if item.section == "watch" and not item.is_background:
            # A recent item in Worth watching is fine; no action.
            pass

        for link in item.main_links:
            if not check_url(link, report, context):
                continue
        if len(item.main_links) < 1:
            item.errors.append("item has no links")

        if candidates is not None:
            if not item.refs:
                item.errors.append("missing <!-- ref: Cxxx --> candidate reference")
            for ref in item.refs:
                candidate = candidates.get(ref)
                if not candidate:
                    item.errors.append(f"unknown candidate ref {ref}")
                    continue
                if candidate.get("background") and item.section != "watch":
                    item.errors.append(f"background candidate {ref} may only be used in Worth watching")
                if candidate.get("source_type") in ("community", "forum") and item.section not in ("watch", "community"):
                    item.errors.append(f"community candidate {ref} cannot be a main evidence item")
                if item.source_url and candidate.get("url"):
                    if canonical_url(item.source_url) != canonical_url(candidate["url"]):
                        item.warnings.append(
                            f"source link differs from candidate {ref}; confirm it is the primary source"
                        )

        for old_title in seen_titles:
            if versions_in(item.title) and versions_in(old_title) and versions_in(item.title) != versions_in(old_title):
                continue
            if jaccard(item.title, old_title) >= 0.92:
                item.errors.append("duplicate item title in this edition")
                break
        seen_titles.append(item.title)

        check_forbidden(block_text(item), report, context)
        for message in item.errors:
            report.error(f"{context}: {message}")
        for message in item.warnings:
            report.warn(f"{context}: {message}")

    if candidates is not None and candidates:
        used_refs = {ref for item in items for ref in item.refs}
        if items and not used_refs:
            report.error("none of the numbered items cite a candidate ref")

    report.items = [
        {
            "number": item.number,
            "title": item.title,
            "section": item.section,
            "refs": item.refs,
            "source": item.source_url,
            "date": fmt_date(item.source_date),
            "background": item.is_background,
        }
        for item in items
    ]
    report.stats = {
        "date": digest_date,
        "items": len(items),
        "sections": sorted(section_map),
        "errors": len(report.errors),
        "warnings": len(report.warnings),
    }
    return report


def block_text(item: Item) -> str:
    return " ".join([item.title, *item.fields.values(), item.source_url])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("digest", help="Markdown digest to validate")
    parser.add_argument("--candidates", help="Candidate JSON produced by collect.py")
    parser.add_argument("--stats", default=str(Path("work") / "collect-stats.json"))
    parser.add_argument("--strict-dates", action="store_true")
    parser.add_argument("--recent-digests", type=int, default=7)
    parser.add_argument("--min-items", type=int, default=5)
    parser.add_argument("--max-items", type=int, default=12)
    parser.add_argument("--launch", action="store_true", help="Launch edition: allow up to 25 items and older sources")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    path = Path(args.digest)
    if not path.exists():
        path = DIGESTS_DIR / path.name
    if not path.exists():
        print(f"ERROR: digest not found: {args.digest}", file=sys.stderr)
        return 2

    candidate_map = None
    if args.candidates:
        payload = load_json(Path(args.candidates), [])
        if isinstance(payload, list):
            candidate_map = {str(item.get("id")): item for item in payload if item.get("id")}
    stats = load_json(Path(args.stats), {}) if args.stats else None

    min_items = 10 if args.launch else args.min_items
    max_items = 25 if args.launch else args.max_items
    report = validate(
        path,
        candidates=candidate_map,
        stats=stats if isinstance(stats, dict) else None,
        strict_dates=args.strict_dates,
        recent_days=args.recent_digests,
        min_items=min_items,
        max_items=max_items,
        launch=args.launch,
    )

    if args.json:
        print(json.dumps(report.__dict__, indent=2, ensure_ascii=False))
    else:
        print(f"Validated {path}")
        print(f"  items: {report.stats.get('items')} · errors: {len(report.errors)} · warnings: {len(report.warnings)}")
        for error in report.errors:
            print(f"  ERROR: {error}")
        for warning in report.warnings:
            print(f"  WARN: {warning}")
        print("  OK" if report.ok else "  FAILED")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
