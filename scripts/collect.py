#!/usr/bin/env python3
"""Collect DevOps Radar candidates from RSS/Atom feeds, CISA KEV and page watches.

The collector is the backbone of the pipeline: it does the broad, cheap discovery
work and writes a bounded candidate pool for the editor model. It never invents
stories and never calls Tavily; that is a separate, paced gap-filler.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import feedparser

from common import (
    AI_ASSISTANT_NOISE_RE,
    CLOUD_NOISE_RE,
    CLOUD_SIGNAL_RE,
    COMMUNITY_EVENT_RE,
    COMMUNITY_SIGNAL_RE,
    CORE_RE,
    NON_INFRA_NOISE_RE,
    GENERIC_DATE_RE,
    LOW_SIGNAL_SECURITY_RE,
    POSTGRES_SIGNAL_RE,
    REFERENCES_DIR,
    RELEASE_NOISE_RE,
    SECURITY_RE,
    STATE_DIR,
    UBUNTU_PRIORITY_RE,
    WATCH_RE,
    WORK_DIR,
    canonical_url,
    classify,
    clean_summary,
    ensure_dirs,
    fmt_date,
    fmt_datetime,
    http_get,
    is_muted,
    jaccard,
    load_json,
    now_utc,
    parse_date,
    read_text,
    recent_history,
    save_json,
    strip_html,
    today_tunis,
    truncate_text,
    url_host,
    versions_in,
    write_text,
)

UTC = timezone.utc
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NGINX_CHANGES_URL = "https://nginx.org/en/CHANGES"
ORACLE_SECURITY_RSS = (
    "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml"
)
ORACLE_ADVISORY_RE = re.compile(
    r"(Critical (?:Security )?Patch Update) Advisory\s*[-–—]\s*(.+)$", re.I
)
MYSQL_RISK_RE = re.compile(
    r"contains\s+(\d+)\s+new security patches for Oracle MySQL\.\s*(.*?)"
    r"The English text form",
    re.I | re.S,
)

ENTERPRISE_RE = re.compile(
    r"\b(windows|microsoft|cisco|fortinet|vmware|citrix|ivanti|apache|oracle|"
    r"sap|chrome|firefox|wordpress|drupal|joomla|openssl|ssh\b|vpn\b|"
    r"exchange|sharepoint|active directory|linux|kubernetes|docker|nginx|"
    r"postgres|mysql|redis|gitlab|github|cloudflare|aws|azure|google cloud)\b",
    re.IGNORECASE,
)
QUESTION_RE = re.compile(r"^(how|why|what|when|where|which|can|could|should|is|are|do|does|help)\b", re.I)


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    type: str
    hint: str


@dataclass
class FeedResult:
    feed: Feed
    entries: list[dict[str, Any]]
    error: str | None = None


def load_feeds(path: Path) -> list[Feed]:
    feeds: list[Feed] = []
    for raw in read_text(path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 4:
            continue
        name, url, kind, hint = parts[:4]
        if not url.startswith(("http://", "https://")):
            continue
        feeds.append(Feed(name=name, url=url, type=kind, hint=hint))
    return feeds


def entry_summary(entry: Any) -> str:
    summary = entry.get("summary") or ""
    if not summary:
        contents = entry.get("content") or []
        if contents:
            summary = contents[0].get("value") or ""
    if not summary:
        summary = entry.get("description") or ""
    return clean_summary(summary, 900)


def entry_link(entry: Any) -> str:
    link = entry.get("link") or ""
    if not link:
        links = entry.get("links") or []
        for candidate in links:
            if candidate.get("rel") == "alternate" and candidate.get("href"):
                link = candidate["href"]
                break
        if not link and links:
            link = links[0].get("href") or ""
    return (link or "").strip()


def project_name(feed_name: str) -> str:
    return re.sub(r"\s+releases?$", "", feed_name, flags=re.I).strip()


def clean_title(feed: Feed, title: str) -> str:
    cleaned = re.sub(r"\s+", " ", strip_html(title)).strip()
    if not cleaned:
        return ""
    cleaned = cleaned.strip(" -–—|")
    if feed.type in ("cloud", "official"):
        cleaned = re.sub(r"^\[(launched|in preview|updated|retired)\]\s*", "", cleaned, flags=re.I)
        cleaned = re.sub(
            r"^(generally available|public preview|preview|now available|now in preview)\s*:\s*",
            "",
            cleaned,
            flags=re.I,
        )
    if feed.type == "release":
        project = project_name(feed.name)
        if project.lower() not in cleaned.lower() and re.match(r"^v?\d", cleaned):
            return f"{project} {cleaned}"
    return cleaned.strip()


def fetch_feed(feed: Feed, cutoff: datetime, scan_limit: int = 220) -> FeedResult:
    try:
        response = http_get(feed.url, timeout=25, retries=2)
        parsed = feedparser.parse(response.content)
        entries: list[dict[str, Any]] = []
        for entry in parsed.entries[:scan_limit]:
            published = parse_date(
                entry.get("published_parsed")
                or entry.get("updated_parsed")
                or entry.get("created_parsed")
                or entry.get("published")
                or entry.get("updated")
            )
            if not published or published < cutoff:
                continue
            title = clean_title(feed, entry.get("title") or "")
            link = entry_link(entry)
            if not title or not link:
                continue
            if feed.type == "release" and (RELEASE_NOISE_RE.search(title) or GENERIC_DATE_RE.match(title)):
                continue
            if feed.type == "cloud" and GENERIC_DATE_RE.match(title):
                continue
            entries.append(
                {
                    "title": title,
                    "url": link,
                    "summary": entry_summary(entry),
                    "published": published,
                    "author": strip_html(entry.get("author") or ""),
                }
            )
        if not entries and not parsed.entries:
            detail = str(parsed.get("bozo_exception") or "no entries")
            raise ValueError(f"unusable feed: {detail[:120]}")
        entries.sort(key=lambda item: item["published"], reverse=True)
        return FeedResult(feed=feed, entries=entries)
    except Exception as exc:  # noqa: BLE001 - a feed failure must not stop the run
        return FeedResult(feed=feed, entries=[], error=str(exc)[:180])


def keep_entry(feed: Feed, title: str, summary: str) -> bool:
    text = f"{title} {summary}"
    if is_muted(title, summary):
        return False
    if feed.name == "Ubuntu Security Notices" and not UBUNTU_PRIORITY_RE.search(text):
        return False
    if re.search(r"\b(openrazer|keyboard|mouse|rgb|peripheral)\b", title, re.I):
        return False
    if feed.name == "PostgreSQL News" and not POSTGRES_SIGNAL_RE.search(text):
        return False
    if feed.name == "GitHub Changelog" and AI_ASSISTANT_NOISE_RE.search(text) and not SECURITY_RE.search(text):
        return False
    if feed.type == "cloud":
        if not CLOUD_SIGNAL_RE.search(text):
            return False
        if CLOUD_NOISE_RE.search(title) and not SECURITY_RE.search(text):
            return False
    if feed.type in ("community", "forum"):
        if NON_INFRA_NOISE_RE.search(title):
            return False
        if not (COMMUNITY_SIGNAL_RE.search(text) or SECURITY_RE.search(text)):
            return False
        if not (SECURITY_RE.search(text) or COMMUNITY_EVENT_RE.search(text)):
            return False
        if feed.type == "forum" and QUESTION_RE.search(title):
            return False
        if feed.type == "forum" and not (
            SECURITY_RE.search(text) or re.search(r"\b(breaking|regression|upgrade|release|outage)\b", text, re.I)
        ):
            return False
    if feed.type == "security":
        if not SECURITY_RE.search(text):
            return False
        if LOW_SIGNAL_SECURITY_RE.search(text) and not CORE_RE.search(text):
            return False
        if not (CORE_RE.search(text) or WATCH_RE.search(text) or ENTERPRISE_RE.search(text)):
            return False
    if feed.type in ("analysis", "newsletter"):
        if not (CORE_RE.search(text) or WATCH_RE.search(text) or SECURITY_RE.search(text)):
            return False
    return True


def same_story(left: str, right: str) -> bool:
    if jaccard(left, right) < 0.82:
        return False
    left_versions, right_versions = versions_in(left), versions_in(right)
    if left_versions and right_versions and left_versions != right_versions:
        return False
    return True


class CandidatePool:
    def __init__(self, history: dict[str, Any], per_source_cap: int = 4):
        self.history = history
        self.per_source_cap = per_source_cap
        self.items: list[dict[str, Any]] = []
        self.by_url: dict[str, dict[str, Any]] = {}
        self.source_counts: Counter[str] = Counter()

    def _seen_in_history(self, title: str, url: str) -> bool:
        if canonical_url(url) in self.history.get("urls", set()):
            return True
        return any(same_story(title, old_title) for old_title in self.history.get("titles", []))

    def add(self, item: dict[str, Any], *, background: bool = False) -> None:
        title = item["title"]
        url = item["url"]
        key = canonical_url(url)
        if not key or self._seen_in_history(title, url):
            return

        existing = self.by_url.get(key)
        if existing:
            self._merge(existing, item)
            return

        for other in self.items:
            if same_story(title, other["title"]):
                self._merge(other, item)
                return

        if not background:
            if self.source_counts[item["source"]] >= self.per_source_cap:
                return
            self.source_counts[item["source"]] += 1

        item["background"] = background
        self.items.append(item)
        self.by_url[key] = item

    @staticmethod
    def _merge(target: dict[str, Any], incoming: dict[str, Any]) -> None:
        target_tags = set(target.get("tags", []))
        target_tags.update(incoming.get("tags", []))
        target["tags"] = sorted(target_tags)
        target.setdefault("also_reported_by", [])
        if incoming["source"] != target["source"] and incoming["source"] not in target["also_reported_by"]:
            target["also_reported_by"].append(incoming["source"])
        preference = {"official": 4, "release": 4, "security": 3, "cloud": 2, "analysis": 1, "newsletter": 1, "community": 0, "forum": 0}
        if preference.get(incoming["source_type"], 0) > preference.get(target["source_type"], 0):
            keep_also = target.get("also_reported_by", [])
            target.update(incoming)
            target["also_reported_by"] = keep_also
            target["tags"] = sorted(target_tags)
        elif incoming.get("score", 0) > target.get("score", 0) + 2:
            keep_also = target.get("also_reported_by", [])
            old_source = target["source"]
            target.update(incoming)
            target["also_reported_by"] = sorted(set(keep_also + [old_source]))
            target["tags"] = sorted(target_tags)

    def finalize(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        recent = [item for item in self.items if not item.get("background")]
        background = [item for item in self.items if item.get("background")]
        recent.sort(key=lambda item: (item["score"], item["published"]), reverse=True)
        background.sort(key=lambda item: (item["score"], item["published"]), reverse=True)
        for index, item in enumerate(recent, start=1):
            item["id"] = f"C{index:03d}"
        for index, item in enumerate(background, start=1):
            item["id"] = f"B{index:03d}"
        return recent, background


def build_candidate(feed: Feed, raw: dict[str, Any], *, background: bool) -> dict[str, Any] | None:
    title = raw["title"]
    summary = raw["summary"]
    if not keep_entry(feed, title, summary):
        return None
    classified = classify(title, summary, feed.type, raw["published"], feed.hint)
    if classified["score"] < 3:
        return None
    return {
        "title": title,
        "url": raw["url"],
        "source": feed.name,
        "source_type": feed.type,
        "published": raw["published"].isoformat(),
        "summary": summary,
        "tags": classified["tags"],
        "score": classified["score"],
        "section_hint": "watch" if background else classified["section_hint"],
        "core_hits": classified["core_hits"],
        "domain": url_host(raw["url"]),
        "via": "rss",
        "background": background,
    }


def collect_feeds(
    feeds: list[Feed],
    window_start: datetime,
    background_start: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[FeedResult], int]:
    """Fetch every feed once and split entries into recent and background pools."""
    recent: list[dict[str, Any]] = []
    background: list[dict[str, Any]] = []
    results: list[FeedResult] = []
    entries_seen = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(fetch_feed, feed, background_start): feed for feed in feeds}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            if result.error:
                continue
            entries_seen += len(result.entries)
            recent_limit = 6
            background_limit = 2
            if result.feed.type == "cloud":
                recent_limit = 3
                background_limit = 1
            elif result.feed.type in ("community", "forum"):
                recent_limit = 3
                background_limit = 0
            elif result.feed.type == "release":
                recent_limit = 3
                background_limit = 3

            recent_count = 0
            background_count = 0
            for raw in result.entries:
                if recent_count >= recent_limit and background_count >= background_limit:
                    break
                if raw["published"] >= window_start and recent_count < recent_limit:
                    item = build_candidate(result.feed, raw, background=False)
                    if item:
                        recent.append(item)
                        recent_count += 1
                elif raw["published"] < window_start and background_count < background_limit:
                    item = build_candidate(result.feed, raw, background=True)
                    if item:
                        background.append(item)
                        background_count += 1
    return recent, background, results, entries_seen


def fetch_kev(today: date) -> tuple[list[dict[str, Any]], dict[str, Any], str | None]:
    state = load_json(STATE_DIR / "kev.json", {"ids": [], "fetched_at": None})
    known = set(state.get("ids") or [])
    fallback_cutoff = today - timedelta(days=3) if not known else today - timedelta(days=10)
    try:
        response = http_get(KEV_URL, timeout=30)
        payload = json.loads(response.content)
    except Exception as exc:  # noqa: BLE001
        return [], state, f"KEV fetch failed: {exc}"[:180]

    vulnerabilities = payload.get("vulnerabilities") or []
    new_items: list[dict[str, Any]] = []
    for vuln in vulnerabilities:
        cve = (vuln.get("cveID") or "").strip()
        added = parse_date(vuln.get("dateAdded"))
        if not cve or not added:
            continue
        if known and cve in known:
            continue
        if not known and added.date() < fallback_cutoff:
            continue
        text = " ".join(
            str(vuln.get(key) or "")
            for key in ("vendorProject", "product", "vulnerabilityName", "shortDescription")
        )
        if not (CORE_RE.search(text) or WATCH_RE.search(text) or ENTERPRISE_RE.search(text)):
            continue
        ransomware = (vuln.get("knownRansomwareCampaignUse") or "Unknown").lower() == "known"
        score = 30 + (5 if ransomware else 0)
        summary = (
            f"{vuln.get('vendorProject', '')} {vuln.get('product', '')}: "
            f"{vuln.get('shortDescription', '')} Required action: {vuln.get('requiredAction', '')} "
            f"Due date: {vuln.get('dueDate', 'unknown')}. "
            f"Known ransomware use: {vuln.get('knownRansomwareCampaignUse', 'Unknown')}."
        )
        new_items.append(
            {
                "title": f"{vuln.get('vulnerabilityName') or cve} ({cve})",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "source": "CISA KEV",
                "source_type": "security",
                "published": added.isoformat(),
                "summary": clean_summary(summary, 900),
                "tags": ["security", "exploited", "kev"],
                "score": score,
                "section_hint": "act",
                "core_hits": [],
                "domain": "nvd.nist.gov",
                "via": "kev",
                "background": False,
            }
        )
    new_items.sort(key=lambda item: item["published"], reverse=True)
    state_next = {
        "fetched_at": now_utc().isoformat(),
        "catalog_version": payload.get("catalogVersion"),
        "count": len(vulnerabilities),
        "ids": sorted({str(vuln.get("cveID")) for vuln in vulnerabilities if vuln.get("cveID")}),
    }
    return new_items[:4], state_next, None


def fetch_nginx(today: date) -> tuple[list[dict[str, Any]], dict[str, Any], str | None]:
    state = load_json(STATE_DIR / "nginx.json", {"version": None, "date": None, "fetched_at": None})
    try:
        response = http_get(NGINX_CHANGES_URL, timeout=30)
        text = response.text
    except Exception as exc:  # noqa: BLE001
        return [], state, f"nginx page fetch failed: {exc}"[:180]

    match = re.search(
        r"Changes with nginx\s+(\S+)\s+(\d{1,2}\s+[A-Za-z]{3}\s+\d{4})",
        text,
    )
    if not match:
        return [], state, "nginx CHANGES: version header not found"
    version, date_text = match.group(1), match.group(2)
    published = parse_date(date_text)
    if not published:
        return [], state, "nginx CHANGES: unparseable date"
    next_state = {
        "version": version,
        "date": fmt_date(published),
        "fetched_at": now_utc().isoformat(),
    }
    if state.get("version") == version:
        return [], next_state, None
    if not state.get("version") and published.date() < today - timedelta(days=7):
        return [], next_state, None

    section_end = re.search(r"\n\s*Changes with nginx\s+\S+", text[match.end() :])
    section = text[match.end() : match.end() + section_end.start()] if section_end else text[match.end() : match.end() + 2500]
    summary = clean_summary(section, 1000)
    security = bool(SECURITY_RE.search(summary))
    item = {
        "title": f"nginx {version}",
        "url": NGINX_CHANGES_URL,
        "source": "nginx CHANGES",
        "source_type": "release",
        "published": published.isoformat(),
        "summary": summary,
        "tags": ["release", "core"] + (["security"] if security else []),
        "score": 18 if security else 12,
        "section_hint": "act" if security else "platform",
        "core_hits": ["nginx"],
        "domain": "nginx.org",
        "via": "page",
        "background": False,
    }
    return [item], next_state, None


def fetch_mysql(today: date) -> tuple[list[dict[str, Any]], dict[str, Any], str | None]:
    """Follow Oracle security advisories and keep the MySQL risk matrix.

    Oracle blocks direct MySQL advisory pages from some networks, but its
    security-alert RSS feed is reliable. The feed carries the advisory link;
    the linked page carries the MySQL patch counts and affected versions.
    """
    state = load_json(STATE_DIR / "mysql.json", {"date": None, "url": None, "fetched_at": None})
    try:
        response = http_get(ORACLE_SECURITY_RSS, timeout=30)
        parsed = feedparser.parse(response.content)
    except Exception as exc:  # noqa: BLE001
        return [], state, f"Oracle security feed fetch failed: {exc}"[:180]

    advisories: list[dict[str, Any]] = []
    for entry in parsed.entries:
        title = strip_html(entry.get("title") or "").strip()
        link = (entry.get("link") or "").strip()
        published = parse_date(
            entry.get("published_parsed")
            or entry.get("updated_parsed")
            or entry.get("published")
        )
        match = ORACLE_ADVISORY_RE.search(title)
        if not (title and link and published and match):
            continue
        advisories.append(
            {
                "title": title,
                "url": link,
                "published": published,
                "kind": match.group(1),
                "month": match.group(2).strip(),
            }
        )
    advisories.sort(key=lambda item: item["published"], reverse=True)
    if not advisories:
        return [], state, "Oracle security feed: no advisory entries found"

    newest = advisories[0]
    next_state = {
        "date": fmt_date(newest["published"]),
        "url": newest["url"],
        "fetched_at": now_utc().isoformat(),
    }
    previous = parse_date(state.get("date"))
    previous_day = previous.date() if previous else None
    if previous_day and newest["published"].date() <= previous_day:
        return [], next_state, None

    items: list[dict[str, Any]] = []
    checked = 0
    for advisory in advisories:
        if previous_day and advisory["published"].date() <= previous_day:
            break
        if checked >= 2:
            break
        if not previous and advisory["published"].date() < today - timedelta(days=10):
            break
        checked += 1
        try:
            detail = http_get(advisory["url"], timeout=30)
            page_text = strip_html(detail.text)
        except Exception as exc:  # noqa: BLE001
            return items, state, f"Oracle advisory fetch failed: {exc}"[:180]
        if not re.search(r"\bmysql\b", page_text, re.I):
            continue

        risk = MYSQL_RISK_RE.search(page_text)
        patch_count = risk.group(1) if risk else ""
        remote_text = risk.group(2) if risk else ""
        remote = re.search(
            r"\b(\d+|all|none)\b[^.]{0,80}?remotely exploitable without authentication",
            remote_text,
            re.I,
        )
        versions = re.search(
            r"MySQL Server, versions?\s+([0-9][0-9.,\-\s]*)MySQL", page_text, re.I
        )
        affected = re.sub(r"\s+", " ", versions.group(1)).strip(" ,") if versions else ""
        matrix_start = page_text.lower().find("oracle mysql risk matrix")
        matrix = page_text[matrix_start : matrix_start + 30_000] if matrix_start >= 0 else ""
        cves = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,}", matrix)))[:3]

        summary_parts = [f"Oracle published the {advisory['month']} {advisory['kind']} advisory."]
        if patch_count:
            summary_parts.append(f"It contains {patch_count} new security patches for MySQL.")
        if remote:
            count = remote.group(1)
            summary_parts.append(
                f"{count} of these vulnerabilities may be remotely exploitable without "
                "authentication."
            )
        if affected:
            summary_parts.append(f"Affected MySQL Server versions: {affected}.")
        if cves:
            summary_parts.append("CVEs in the MySQL risk matrix include " + ", ".join(cves) + ".")
        summary_parts.append(
            "Apply the latest MySQL release for the affected series and confirm fixed "
            "builds in the advisory and MySQL release notes."
        )

        label = "Critical Patch Update" if advisory["kind"].lower() == "critical patch update" else "security update"
        items.append(
            {
                "title": f"Oracle MySQL {label} — {advisory['month']}",
                "url": advisory["url"],
                "source": "Oracle Security Alerts",
                "source_type": "security",
                "published": advisory["published"].isoformat(),
                "summary": " ".join(summary_parts),
                "tags": ["security", "core", "database"],
                "score": 26,
                "section_hint": "act",
                "core_hits": ["mysql"],
                "domain": "oracle.com",
                "via": "page",
                "background": False,
            }
        )
    return items[:2], next_state, None


def assign_ids(candidates: list[dict[str, Any]], prefix: str) -> None:
    for index, item in enumerate(candidates, start=1):
        item["id"] = f"{prefix}{index:03d}"


def candidate_markdown(
    recent: list[dict[str, Any]],
    background: list[dict[str, Any]],
    *,
    edition_date: date,
    window_start: datetime,
    window_end: datetime,
    stats: dict[str, Any],
) -> str:
    lines = [
        f"# DevOps Radar candidate pool — {edition_date.isoformat()}",
        "",
        f"Window: {fmt_datetime(window_start)} → {fmt_datetime(window_end)}",
        f"Feeds checked: {stats['feeds_ok']}/{stats['feeds_total']} · "
        f"Sources checked: {stats['sources_checked']} · Candidates: {len(recent) + len(background)}",
        "",
        "Use only these candidates. Community and forum entries are leads, not evidence.",
        "When several release candidates from the same project on the same day describe one",
        "security or patch release, combine them into one item and cite all their refs.",
        "",
    ]

    def render_group(title: str, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        lines.append(f"## {title}")
        lines.append("")
        for item in items:
            lines.append(f"### {item['id']} · score {item['score']:g} · {item['source']} · {fmt_date(parse_date(item['published']))}")
            lines.append(f"- **Title:** {item['title']}")
            lines.append(f"- **URL:** {item['url']}")
            lines.append(f"- **Type:** {item['source_type']} · **Tags:** {', '.join(item['tags']) or 'none'}")
            if item.get("also_reported_by"):
                lines.append(f"- **Also reported by:** {', '.join(item['also_reported_by'])}")
            lines.append(f"- **Summary:** {truncate_text(item['summary'], 420)}")
            lines.append("")

    recent_sections = [
        ("Act now", [item for item in recent if item["section_hint"] == "act"]),
        ("Platform, cloud & tooling", [item for item in recent if item["section_hint"] == "platform"]),
        ("Ecosystem & industry", [item for item in recent if item["section_hint"] == "ecosystem"]),
        ("Worth watching", [item for item in recent if item["section_hint"] == "watch"]),
        ("Community pulse (leads only)", [item for item in recent if item["section_hint"] == "community"]),
    ]
    for title, items in recent_sections:
        render_group(title, items)
    render_group("Background (older than the window, use only in Worth watching)", background)

    if not recent and not background:
        lines.append("No candidates passed the filters. Publish a short quiet-day edition or skip the day.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", default=today_tunis().isoformat(), help="Edition date in Africa/Tunis (YYYY-MM-DD)")
    parser.add_argument("--window-hours", type=int, default=36)
    parser.add_argument("--background-days", type=int, default=7)
    parser.add_argument("--max-recent", type=int, default=120)
    parser.add_argument("--max-background", type=int, default=24)
    parser.add_argument("--per-source-cap", type=int, default=4)
    args = parser.parse_args()

    ensure_dirs()
    edition_date = date.fromisoformat(args.date)
    today = today_tunis()
    if edition_date == today:
        window_end = now_utc()
    else:
        window_end = datetime.combine(edition_date + timedelta(days=1), datetime.min.time(), tzinfo=UTC) - timedelta(seconds=1)
    window_start = window_end - timedelta(hours=args.window_hours)
    background_start = window_start - timedelta(days=args.background_days)

    feeds = load_feeds(REFERENCES_DIR / "feeds.txt")
    print(f"Collecting {len(feeds)} feeds for {edition_date} ({args.window_hours}h window)", flush=True)

    recent_raw, background_raw, results, entries_seen = collect_feeds(
        feeds, window_start, background_start
    )

    kev_items, kev_state, kev_error = fetch_kev(edition_date)
    nginx_items, nginx_state, nginx_error = fetch_nginx(edition_date)
    mysql_items, mysql_state, mysql_error = fetch_mysql(edition_date)

    history = recent_history(args.background_days, before=edition_date)
    pool = CandidatePool(history, per_source_cap=args.per_source_cap)
    for item in recent_raw + kev_items + nginx_items + mysql_items:
        pool.add(item, background=False)
    for item in background_raw:
        if item["score"] >= 8:
            pool.add(item, background=True)

    recent, background = pool.finalize()
    recent = recent[: args.max_recent]
    background = background[: args.max_background]
    assign_ids(recent, "C")
    assign_ids(background, "B")

    feed_errors = [result for result in results if result.error]
    failed_names = {result.feed.name for result in feed_errors}
    feeds_ok = len({feed.name for feed in feeds} - failed_names)
    sources_checked = (
        feeds_ok
        + (1 if kev_state.get("ids") else 0)
        + (1 if nginx_state.get("version") else 0)
        + (1 if mysql_state.get("date") else 0)
    )
    if kev_error:
        sources_checked = max(0, sources_checked - 1)
    if nginx_error:
        sources_checked = max(0, sources_checked - 1)
    if mysql_error:
        sources_checked = max(0, sources_checked - 1)

    stats = {
        "date": edition_date.isoformat(),
        "generated_at": now_utc().isoformat(),
        "window_hours": args.window_hours,
        "window_start": window_start.isoformat(),
        "window_end": window_end.isoformat(),
        "feeds_total": len(feeds),
        "feeds_ok": feeds_ok,
        "feeds_failed": [
            {"name": result.feed.name, "url": result.feed.url, "error": result.error}
            for result in feed_errors
        ],
        "entries_seen": entries_seen,
        "sources_checked": sources_checked,
        "candidates_recent": len(recent),
        "candidates_background": len(background),
        "kev_new": len(kev_items),
        "kev_error": kev_error,
        "nginx_new": bool(nginx_items),
        "nginx_error": nginx_error,
        "mysql_new": bool(mysql_items),
        "mysql_error": mysql_error,
        "sections": dict(Counter(item["section_hint"] for item in recent)),
    }

    save_json(WORK_DIR / "candidates.json", recent + background)
    write_text(
        WORK_DIR / "candidates.md",
        candidate_markdown(
            recent,
            background,
            edition_date=edition_date,
            window_start=window_start,
            window_end=window_end,
            stats=stats,
        ),
    )
    save_json(WORK_DIR / "collect-stats.json", stats)
    save_json(STATE_DIR / "kev.json", kev_state)
    save_json(STATE_DIR / "nginx.json", nginx_state)
    save_json(STATE_DIR / "mysql.json", mysql_state)

    print(
        f"Collected {len(recent)} recent + {len(background)} background candidates "
        f"from {feeds_ok}/{len(feeds)} feeds; KEV new={len(kev_items)}; "
        f"nginx new={bool(nginx_items)}; mysql new={bool(mysql_items)}",
        flush=True,
    )
    if stats["feeds_failed"]:
        print("Feed failures:", flush=True)
        for failure in stats["feeds_failed"]:
            print(f"  - {failure['name']}: {failure['error']}", flush=True)
    for label, error in (("KEV", kev_error), ("nginx", nginx_error), ("MySQL", mysql_error)):
        if error:
            print(f"{label}: {error}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
