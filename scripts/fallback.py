#!/usr/bin/env python3
"""Compile a conservative edition from the candidate pool without an LLM.

This is the last-resort path for CI: if every free model fails or produces an
invalid edition, the pipeline still publishes a factual, clearly generic digest
instead of silently skipping the day. Items are selected from collector
candidates only; nothing is invented.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
WORK_DIR = ROOT / "work"
DIGESTS_DIR = ROOT / "digests"

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import canonical_url, recent_history  # noqa: E402

MUTED_RE = re.compile(
    r"\b(job\s+(post|posting|opening|market|board|offer|interview|search)|"
    r"salary|salaries|compensation|hiring|recruit|layoff|downsizing|"
    r"career|visa|relocation|work\s+permit|crypto|bitcoin|web3|nft|"
    r"gaming|playstation|xbox|nintendo|iphone|smartwatch)\b",
    re.IGNORECASE,
)
PERSONAL_RE = re.compile(r"\b(zied|dhouaifi|ankaboot|sousse)\b", re.IGNORECASE)


def load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed


def day_of(value: Any) -> str:
    parsed = parse_dt(value)
    return parsed.date().isoformat() if parsed else ""


def truncate(text: str, limit: int = 700) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    cut = text[:limit].rstrip()
    sentence = max(cut.rfind(". "), cut.rfind("! "), cut.rfind("? "))
    if sentence >= int(limit * 0.5):
        return cut[: sentence + 1].strip()
    space = cut.rfind(" ")
    if space > 0:
        cut = cut[:space]
    return cut.rstrip(" ,;:-") + "…"


def sanitize(text: str, limit: int = 700) -> str:
    text = truncate(text, limit)
    text = html.escape(text, quote=False)
    text = re.sub(r"javascript\s*:", "javascript&#58;", text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text).strip()


def finish(text: str) -> str:
    text = text.strip()
    if not text or text.endswith((".", "!", "?", "…")):
        return text
    return text.rstrip(" ,;:-") + "…"


def group_key(candidate: dict[str, Any]) -> str:
    source = re.sub(
        r"\b(releases?|blog|changelog|updates?|security advisories|news|feed|atom)\b",
        " ",
        str(candidate.get("source", "")),
        flags=re.IGNORECASE,
    )
    source = re.sub(r"[^a-z0-9]+", " ", source.lower()).strip()
    return source or str(candidate.get("source", "")).lower()


def usable(candidate: dict[str, Any]) -> bool:
    url = str(candidate.get("url", ""))
    if not url.startswith("https://"):
        return False
    if urlsplit(url).hostname is None:
        return False
    text = f"{candidate.get('title', '')} {candidate.get('summary', '')}"
    if MUTED_RE.search(text) or PERSONAL_RE.search(text):
        return False
    return bool(candidate.get("id") and candidate.get("title"))


def take(
    pool: list[dict[str, Any]],
    limit: int,
    selected: list[dict[str, Any]],
    *,
    used_groups: set[str],
    used_urls: set[str],
    used_titles: list[str],
) -> None:
    if limit <= 0:
        return
    for candidate in sorted(pool, key=lambda item: float(item.get("score", 0)), reverse=True):
        if len(selected) >= 12:
            return
        if not usable(candidate):
            continue
        if candidate.get("background") and candidate.get("section_hint") != "watch":
            continue
        if candidate.get("source_type") in ("community", "forum"):
            continue
        url = str(candidate["url"])
        key = group_key(candidate)
        if url in used_urls or key in used_groups:
            continue
        title = re.sub(r"\s+", " ", str(candidate["title"])).strip()
        if any(_similar(title, old) for old in used_titles):
            continue
        item = dict(candidate)
        item["_section"] = "watch" if candidate.get("background") else str(
            candidate.get("section_hint") or "platform"
        )
        if item["_section"] not in ("act", "platform", "ecosystem", "watch"):
            item["_section"] = "platform"
        selected.append(item)
        used_urls.add(url)
        used_groups.add(key)
        used_titles.append(title)
        limit -= 1
        if limit <= 0:
            return


def tokens(text: str) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9.+#-]+", text.lower())
        if len(token) > 2 and token not in {"the", "and", "for", "with", "from", "this", "that"}
    }


def _similar(left: str, right: str) -> bool:
    a, b = tokens(left), tokens(right)
    if not a or not b:
        return False
    return len(a & b) / len(a | b) >= 0.88


def why_text(candidate: dict[str, Any]) -> str:
    tags = set(candidate.get("tags") or [])
    section = candidate.get("_section")
    if "security" in tags:
        return (
            "Security fixes in widely deployed infrastructure reduce exposure for "
            "internet-facing and internal services; affected and fixed versions should "
            "be confirmed before the update is scheduled."
        )
    if "breaking" in tags:
        return (
            "The change can alter upgrade behavior or remove a supported path, so it "
            "needs a migration check rather than an automatic rollout."
        )
    if section == "watch" or candidate.get("background"):
        return (
            "This is an early signal or background context. It is useful for planning "
            "but does not imply an immediate operational change."
        )
    if "release" in tags:
        return (
            "Staying current on patch releases closes known bugs and security fixes and "
            "avoids accumulating version drift across environments."
        )
    if section == "ecosystem":
        return (
            "The change can affect platform choices, support windows or operational "
            "assumptions across infrastructure teams."
        )
    return (
        "The change is relevant to infrastructure planning, upgrade cadence or "
        "day-to-day operations."
    )


def action_text(candidate: dict[str, Any]) -> str:
    tags = set(candidate.get("tags") or [])
    section = candidate.get("_section")
    if "security" in tags:
        return (
            "Review the linked advisory and release notes, confirm affected and fixed "
            "versions, schedule the update, and restrict exposure where a patch is not "
            "yet applied."
        )
    if "breaking" in tags:
        return (
            "Read the migration notes, test the change in a staging environment, and "
            "update automation before rolling it out."
        )
    if section == "watch" or candidate.get("background"):
        return (
            "Read the linked material and assess it against current architecture and "
            "tooling; no immediate change is implied."
        )
    if "release" in tags:
        return (
            "Review the release notes, test the update in staging, and roll it out on "
            "the normal maintenance schedule."
        )
    return (
        "Review the announcement and assess whether it changes platform choices or "
        "operational assumptions."
    )


def item_markdown(candidate: dict[str, Any], number: int) -> str:
    title = re.sub(r"\s+", " ", str(candidate["title"])).strip().rstrip(".")
    source = str(candidate.get("source", "source")).strip()
    url = str(candidate["url"]).strip()
    published = day_of(candidate.get("published"))
    summary = finish(sanitize(str(candidate.get("summary", "")), 650))
    if len(summary) < 40:
        summary = f"{source} published this update on {published}."
    lines = [
        f"### {number}. {title}",
        "",
        f"- **Source:** {source} · {published} · [link]({url})",
        f"- **What happened:** {summary}",
        f"- **Why it matters:** {why_text(candidate)}",
        f"- **Action:** {action_text(candidate)}",
        f"<!-- ref: {candidate['id']} -->",
        "",
    ]
    return "\n".join(lines)


def community_markdown(candidates: list[dict[str, Any]]) -> str:
    picked: list[dict[str, Any]] = []
    seen: set[str] = set()
    for candidate in candidates:
        if len(picked) >= 3:
            break
        if candidate.get("background") or candidate.get("source_type") not in ("community", "forum"):
            continue
        if not usable(candidate) or str(candidate["url"]) in seen:
            continue
        seen.add(str(candidate["url"]))
        picked.append(candidate)
    if not picked:
        return ""
    lines = ["## 💬 Community pulse", "", "_Community posts are discussion leads, not evidence._", ""]
    for candidate in picked:
        title = sanitize(str(candidate["title"]), 160).rstrip(".")
        lines.append(f"- [{title}]({candidate['url']}) — {candidate.get('source', 'community')}")
    lines.append("")
    return "\n".join(lines)


def build_edition(
    edition_date: date,
    candidates: list[dict[str, Any]],
    stats: dict[str, Any],
) -> str:
    history = recent_history(7, before=edition_date)
    history_urls = history.get("urls", set())
    history_titles = history.get("titles", [])
    candidates = [
        item
        for item in candidates
        if canonical_url(str(item.get("url", ""))) not in history_urls
        and not any(_similar(str(item.get("title", "")), old) for old in history_titles)
    ]
    recent = [
        item
        for item in candidates
        if not item.get("background") and item.get("source_type") not in ("community", "forum")
    ]
    background = [item for item in candidates if item.get("background")]
    selected: list[dict[str, Any]] = []
    used_groups: set[str] = set()
    used_urls: set[str] = set()
    used_titles: list[str] = []

    def pool(section: str) -> list[dict[str, Any]]:
        return [item for item in recent if item.get("section_hint") == section]

    take(pool("act"), 3, selected, used_groups=used_groups, used_urls=used_urls, used_titles=used_titles)
    take(pool("platform"), 5, selected, used_groups=used_groups, used_urls=used_urls, used_titles=used_titles)
    take(pool("ecosystem"), 2, selected, used_groups=used_groups, used_urls=used_urls, used_titles=used_titles)
    take(background + pool("watch"), 2, selected, used_groups=used_groups, used_urls=used_urls, used_titles=used_titles)

    if len(selected) < 5:
        remaining = [
            item
            for item in recent + background
            if item not in selected
            and item.get("source_type") not in ("community", "forum")
        ]
        remaining.sort(key=lambda item: float(item.get("score", 0)), reverse=True)
        take(
            remaining,
            5 - len(selected),
            selected,
            used_groups=used_groups,
            used_urls=used_urls,
            used_titles=used_titles,
        )
    if len(selected) < 5:
        raise RuntimeError(
            f"only {len(selected)} usable candidates; refusing to publish a thin fallback edition"
        )

    selected = selected[:12]
    sections: dict[str, list[dict[str, Any]]] = {
        "act": [item for item in selected if item["_section"] == "act"],
        "platform": [item for item in selected if item["_section"] == "platform"],
        "ecosystem": [item for item in selected if item["_section"] == "ecosystem"],
        "watch": [item for item in selected if item["_section"] == "watch"],
    }

    window_start = day_of(stats.get("window_start")) or (
        min(day_of(item.get("published")) for item in candidates) if candidates else edition_date.isoformat()
    )
    window_end = day_of(stats.get("window_end")) or edition_date.isoformat()
    sources_checked = int(stats.get("sources_checked") or stats.get("feeds_ok") or 0)
    item_count = len(selected)

    lines = [
        f"# DevOps Radar — {edition_date.isoformat()}",
        "",
        f"**Window:** {window_start} → {window_end} · **Items:** {item_count} · "
        f"**Sources checked:** {sources_checked}",
        "",
        "## TL;DR",
        "",
    ]
    for candidate in selected[:5]:
        summary = finish(sanitize(str(candidate.get("summary", "")), 120))
        if len(summary) < 20 or summary.lower().startswith(
            ("version:", "changelog", "see the full changelog")
        ):
            summary = "see the linked release notes for details."
        clean_title = re.sub(r"\s+", " ", str(candidate["title"])).strip()
        lines.append(f"- {clean_title} — {summary}")
    lines.append("")

    numbered = 0
    section_titles = {
        "act": "## ⚡ Act now",
        "platform": "## 🛠️ Platform, cloud & tooling",
        "ecosystem": "## 🌐 Ecosystem & industry",
        "watch": "## 🌱 Worth watching",
    }
    empty_notes = {
        "act": "_No critical advisories passed the collector filters in this window._",
        "platform": "_No qualifying platform releases passed the collector filters in this window._",
        "ecosystem": "_No qualifying ecosystem items passed the collector filters in this window._",
        "watch": "_No background items were selected for this edition._",
    }
    for key in ("act", "platform", "ecosystem", "watch"):
        items = sections[key]
        if key == "watch" and not items:
            continue
        lines.append(section_titles[key])
        lines.append("")
        if not items:
            lines.append(empty_notes[key])
            lines.append("")
            continue
        for candidate in items:
            numbered += 1
            lines.append(item_markdown(candidate, numbered))

    community = community_markdown(candidates)
    if community:
        lines.append(community)

    lines.extend(["## 🎯 This week's priorities", ""])
    priorities: list[str] = []
    if sections["act"]:
        titles = "; ".join(item["title"] for item in sections["act"][:2])
        priorities.append(
            f"Patch the security items first: {titles}. Confirm exposure and affected versions before rollout."
        )
    if sections["platform"]:
        titles = "; ".join(item["title"] for item in sections["platform"][:2])
        priorities.append(
            f"Schedule the platform updates: {titles}. Read release notes and test migrations in staging."
        )
    if sections["ecosystem"] or sections["watch"]:
        priorities.append(
            "Track the ecosystem and background signals above and reassess them at the next maintenance review."
        )
    while len(priorities) < 3:
        priorities.append(
            "Record the versions, advisories and deadlines above in the maintenance tracker and assign an owner."
        )
    for index, priority in enumerate(priorities[:5], start=1):
        lines.append(f"{index}. {priority}")
    lines.append("")

    lines.extend(["## Sources checked", ""])
    feeds_total = int(stats.get("feeds_total") or 0)
    feeds_ok = int(stats.get("feeds_ok") or 0)
    feeds_failed = len(stats.get("feeds_failed") or [])
    entries_seen = int(stats.get("entries_seen") or 0)
    if feeds_total:
        lines.append(f"- {feeds_ok}/{feeds_total} RSS/Atom feeds checked; {feeds_failed} failed.")
    else:
        lines.append("- RSS/Atom feed set from references/feeds.txt.")
    lines.append("- CISA Known Exploited Vulnerabilities catalog (KEV diff).")
    lines.append("- nginx CHANGES page watch.")
    lines.append("- MySQL Community security advisories page watch.")
    tavily = load_json(WORK_DIR / "tavily.json", {})
    if tavily.get("queries_used"):
        lines.append(f"- Tavily gap search: {tavily.get('queries_used')} queries.")
    else:
        lines.append("- Tavily gap search skipped or unavailable; RSS-first run.")
    if entries_seen:
        lines.append(f"- {entries_seen} feed entries scanned for this edition.")
    sources = sorted({str(item.get("source", "")) for item in candidates if item.get("source")})
    if sources:
        lines.append("- Candidate sources include: " + ", ".join(sources[:8]) + ".")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", default=date.today().isoformat())
    parser.add_argument("--candidates", default=str(WORK_DIR / "candidates.json"))
    parser.add_argument("--stats", default=str(WORK_DIR / "collect-stats.json"))
    parser.add_argument("--output", help="Output Markdown path (default: digests/YYYY-MM-DD.md)")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing edition")
    args = parser.parse_args()

    edition_date = date.fromisoformat(args.date)
    output = Path(args.output) if args.output else DIGESTS_DIR / f"{edition_date.isoformat()}.md"
    if output.exists() and not args.force:
        print(f"fallback edition already exists: {output}", file=sys.stderr)
        return 1
    candidates = load_json(Path(args.candidates), [])
    if not isinstance(candidates, list):
        candidates = []
    stats = load_json(Path(args.stats), {})
    if not isinstance(stats, dict):
        stats = {}
    try:
        text = build_edition(edition_date, candidates, stats)
    except RuntimeError as exc:
        print(f"fallback failed: {exc}", file=sys.stderr)
        return 1
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(output)
    print(f"Wrote fallback edition {output} ({text.count('### ')} items)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
