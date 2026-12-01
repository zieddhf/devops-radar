#!/usr/bin/env python3
"""Shared helpers for the DevOps Radar pipeline.

Keep this module dependency-light: the collector, validator, renderer and
generator all import it, including in CI where only requirements.txt is
installed.
"""

from __future__ import annotations

import calendar
import html
import json
import math
import os
import re
import time
import unicodedata
from datetime import date, datetime, time as dt_time, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

import requests

ROOT = Path(__file__).resolve().parent.parent
DIGESTS_DIR = ROOT / "digests"
REFERENCES_DIR = ROOT / "references"
STATE_DIR = ROOT / "state"
WORK_DIR = ROOT / "work"
SITE_DIR = ROOT / "templates"  # overridden by render.py; kept for compatibility
TEMPLATES_DIR = ROOT / "templates"

TUNIS = ZoneInfo("Africa/Tunis")
UTC = timezone.utc

USER_AGENT = (
    "DevOpsRadar/1.0 (+https://github.com/zieddhf/devops-radar; "
    "RSS-first infrastructure news digest)"
)
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_name",
    "utm_reader",
    "utm_brand",
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "ref_src",
    "ref_url",
    "__hssc",
    "__hstc",
    "__hsfp",
    "hsctatracking",
}

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "has",
    "have",
    "how",
    "in",
    "into",
    "is",
    "it",
    "its",
    "new",
    "now",
    "of",
    "on",
    "or",
    "that",
    "the",
    "their",
    "this",
    "to",
    "was",
    "were",
    "what",
    "when",
    "where",
    "which",
    "who",
    "will",
    "with",
    "you",
    "your",
}

SOURCE_WEIGHTS = {
    "official": 5,
    "release": 5,
    "security": 5,
    "cloud": 3,
    "analysis": 2,
    "newsletter": 2,
    "community": 1,
    "forum": 1,
}

SECURITY_RE = re.compile(
    r"\b(cve-\d{4}-\d{4,}|security advisory|security release|vulnerab|exploit|"
    r"remote code|rce\b|xss\b|ssrf\b|csrf\b|privilege escalation|zero[- ]day|"
    r"backdoor|malware|ransomware|breach|supply[- ]chain attack|"
    r"authentication bypass|path traversal|denial of service|dos\b)\b",
    re.IGNORECASE,
)
BREAKING_RE = re.compile(
    r"\b(breaking change|breaking|deprecat|end[- ]of[- ]life|eol\b|"
    r"no longer supported|removal|removed|sunset|migration required|"
    r"must upgrade|action required|deadline)\b",
    re.IGNORECASE,
)
RELEASE_RE = re.compile(
    r"\b(releas(e|ed|ing)|v?\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?|"
    r"generally available|ga\b|preview|beta|rc\b|changelog|patch)\b",
    re.IGNORECASE,
)
WATCH_RE = re.compile(
    r"\b(platform engineering|internal developer platform|idp\b|backstage|"
    r"ebpf|webassembly|wasm|finops|greenops|gateway api|cilium|argo cd|"
    r"crossplane|karpenter|slsa|sigstore|sbom|supply[- ]chain security|"
    r"ai infrastructure|gpu scheduling|llm inference|vllm|mcp\b|nis2|"
    r"cyber resilience act|cra\b)\b",
    re.IGNORECASE,
)
CORE_RE = re.compile(
    r"\b(kubernetes|k8s|docker|containerd|podman|terraform|opentofu|ansible|"
    r"github actions|github|gitlab|gitlab ci|caddy|traefik|nginx|apache|"
    r"prometheus|grafana|loki|opentelemetry|otel|cloudflare|aws|amazon web services|"
    r"azure|google cloud|gcp|digitalocean|ovhcloud|postgres|postgresql|mysql|"
    r"redis|supabase|linux|kernel|ubuntu|debian|sre|devops|devsecops|"
    r"platform engineering|cncf|helm|argo|cilium|crossplane|vault|consul|"
    r"nomad|harbor|trivy|falco|kyverno|renovate|dependabot|kafka|rabbitmq|"
    r"dns|tls|http/3|quic|ebpf|gateway api|service mesh|ingress)\b",
    re.IGNORECASE,
)
CLOUD_RE = re.compile(
    r"\b(kubernetes|container|vm\b|virtual machine|networking|vpc|load balancer|"
    r"database|postgres|mysql|redis|observability|monitoring|logging|"
    r"security|iam|iam\b|outage|incident|deprecat|end of support|"
    r"infrastructure as code|terraform|github|gitlab|linux|storage|"
    r"serverless|region|availability zone|sre|devops)\b",
    re.IGNORECASE,
)
CLOUD_NOISE_RE = re.compile(
    r"\b(pricing|free tier|marketplace|partner network|generative ai|bedrock|"
    r"sagemaker|quicksight|connect|chime|game|gaming|media services|"
    r"advertising|retail|healthcare|life sciences|automotive|"
    r"now available in|available in .* region|general availability in)\b",
    re.IGNORECASE,
)
CLOUD_SIGNAL_RE = re.compile(
    r"\b(security|kubernetes|container|linux|networking|vpc|load balancer|"
    r"outage|incident|deprecat|end of support|end of life|eol\b|terraform|"
    r"github|gitlab|observability|monitoring|sre|devops|postgres|postgresql|"
    r"mysql|redis|database migration|major version|upgrade path)\b",
    re.IGNORECASE,
)
COMMUNITY_SIGNAL_RE = re.compile(
    r"\b(kubernetes|k8s|docker|containerd|podman|terraform|opentofu|ansible|"
    r"github actions|gitlab ci|gitops|argo cd|caddy|traefik|nginx|apache|"
    r"prometheus|grafana|loki|opentelemetry|otel|cloudflare|aws|"
    r"amazon web services|azure|google cloud|gcp|digitalocean|ovhcloud|"
    r"postgres|postgresql|mysql|redis|supabase|sre|devops|devsecops|"
    r"platform engineering|cncf|helm|cilium|crossplane|ebpf|linux kernel|"
    r"supply[- ]chain|sbom|slsa|sigstore|finops|incident response|postmortem|"
    r"outage|observability|infrastructure as code|container runtime|"
    r"container image|dns|tls|http/3|quic|gateway api|service mesh)\b",
    re.IGNORECASE,
)
COMMUNITY_EVENT_RE = re.compile(
    r"\b(release[sd]?|patch(ed|es)?|security|vulnerab|exploit|cve-\d{4}-\d{4,}|"
    r"outage|incident|postmortem|regression|bug|fix(es|ed)?|breaking|deprecat|"
    r"upgrade|migration|eol|end[- ]of[- ]life|throttling|leak|breach|"
    r"performance|latency|scal(e|ing)|crash)\b",
    re.IGNORECASE,
)
AI_ASSISTANT_NOISE_RE = re.compile(
    r"\b(copilot|chatgpt|claude|gemini|openai|codex|llm (model|assistant)|"
    r"ai coding assistant)\b",
    re.IGNORECASE,
)
NON_INFRA_NOISE_RE = re.compile(
    r"\b(daw|music|audio|game|gaming|movie|tv|phone|keyboard|mouse|fashion|"
    r"smartwatch|headphones?)\b",
    re.IGNORECASE,
)
RELEASE_NOISE_RE = re.compile(
    r"(@|^cmd/|^gitops-engine/|^stable:|^chore:|nightly|snapshot|"
    r"^helm-[\w.-]+:|\b(alpha|beta|rc)[.\-]?\d|pre[- ]?release)",
    re.IGNORECASE,
)
GENERIC_DATE_RE = re.compile(
    r"^(january|february|march|april|may|june|july|august|september|october|november|december)"
    r"\s+\d{1,2},\s+\d{4}$",
    re.IGNORECASE,
)
LOW_SIGNAL_SECURITY_RE = re.compile(
    r"\b(spyware|stalkerware|espionage|political prisoner|nation[- ]state|"
    r"government|military|election|disinformation|surveillance|"
    r"android app|ios app|phone|sms|whatsapp|telegram)\b",
    re.IGNORECASE,
)
UBUNTU_PRIORITY_RE = re.compile(
    r"\b(linux kernel|kernel|glibc|gnu c library|openssl|openssh|sudo|polkit|"
    r"systemd|nginx|postgresql|mysql|docker|containerd|kubernetes|curl|"
    r"libxml|python|node\.?js|java|apache|php|exim|postfix|dovecot)\b",
    re.IGNORECASE,
)
POSTGRES_SIGNAL_RE = re.compile(
    r"\b(postgresql\s+\d|postgres\s+\d|security|minor release|major release|"
    r"cve-\d{4}-\d{4,}|end.of.life|eol)\b",
    re.IGNORECASE,
)


MUTED_PATTERNS = [
    re.compile(r"\bjob\s+(post|posting|opening|market|board|offer|interview|search)\b", re.I),
    re.compile(r"\b(salary|salaries|compensation|pay\s+range|pay\s+transparency)\b", re.I),
    re.compile(r"\b(hiring|hire|recruit|recruiting|recruitment|layoff|layoffs|downsizing)\b", re.I),
    re.compile(r"\b(career|careers|career\s+advice|promotion)\b", re.I),
    re.compile(r"\b(visa|relocation|work\s+permit|immigration)\b", re.I),
    re.compile(r"\b(crypto|bitcoin|ethereum|web3|nft|blockchain)\b", re.I),
    re.compile(r"\b(gaming|gamer|playstation|xbox|nintendo|fortnite)\b", re.I),
    re.compile(r"\b(iphone|ipad|smartphone|smartwatch|android phone)\b", re.I),
    re.compile(r"\b(celebrity|movie|netflix|box\s+office|reality tv)\b", re.I),
]

URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+")
MD_LINK_RE = re.compile(r"\[[^\]]*\]\((https?://[^)\s]+)\)")
H3_RE = re.compile(r"^###\s+(.+?)\s*$", re.MULTILINE)
VERSION_RE = re.compile(r"\b(?:v)?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9._-]+)?\b")


# ---------------------------------------------------------------------------
# Time and paths
# ---------------------------------------------------------------------------


def now_utc() -> datetime:
    return datetime.now(tz=UTC)


def today_tunis() -> date:
    return datetime.now(tz=TUNIS).date()


def parse_date(value: Any) -> datetime | None:
    """Parse a feed date, ISO string, or common human date into aware UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime.combine(value, dt_time.min, tzinfo=UTC)
    if isinstance(value, (tuple, list)) and len(value) >= 6:
        try:
            return datetime.fromtimestamp(calendar.timegm(tuple(value)[:9]), tz=UTC)
        except (OverflowError, ValueError, TypeError):
            return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    iso = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso)
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(text)
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except (TypeError, ValueError, OverflowError):
        pass
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d %b %Y", "%d %B %Y", "%B %d, %Y", "%b %d, %Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def fmt_date(value: datetime | date | None) -> str:
    if value is None:
        return ""
    return value.strftime("%Y-%m-%d")


def fmt_datetime(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def month_key(value: date | datetime | None = None) -> str:
    value = value or today_tunis()
    return value.strftime("%Y-%m")


def days_in_month(value: date) -> int:
    if value.month == 12:
        return 31
    return (value.replace(month=value.month + 1, day=1) - timedelta(days=1)).day


def parse_iso_date(text: str) -> date | None:
    parsed = parse_date(text)
    return parsed.date() if parsed else None


def ensure_dirs() -> None:
    for directory in (DIGESTS_DIR, STATE_DIR, WORK_DIR):
        directory.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# IO
# ---------------------------------------------------------------------------


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def load_json(path: Path, default: Any) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def save_json(path: Path, value: Any) -> None:
    write_text(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# Text normalization
# ---------------------------------------------------------------------------


def strip_html(value: str) -> str:
    if not value:
        return ""
    text = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", value, flags=re.DOTALL)
    text = re.sub(r"<script\b.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p\s*>", "\n\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = text.replace("\u00a0", " ").replace("\u200b", "")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def clean_summary(value: str, limit: int = 700) -> str:
    text = strip_html(value)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    # Drop common boilerplate tails.
    text = re.sub(
        r"\s*(The post .* appeared first on .*|Read more.*|Continue reading.*)$",
        "",
        text,
        flags=re.IGNORECASE,
    )
    return truncate_text(text, limit)


def truncate_text(text: str, limit: int = 240) -> str:
    text = (text or "").strip()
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


def strip_markdown(value: str) -> str:
    text = re.sub(r"\[([^\]]*)\]\([^)]+\)", r"\1", value)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    text = re.sub(r"__([^_]+)__", r"\1", text)
    text = re.sub(r"(?<!\w)[*_](\S.*?\S)[*_](?!\w)", r"\1", text)
    text = re.sub(r"^\s*#+\s*", "", text, flags=re.MULTILINE)
    text = re.sub(r"^\s*>\s?", "", text, flags=re.MULTILINE)
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    return re.sub(r"\s+", " ", text).strip()


def normalize_title(value: str) -> str:
    text = unicodedata.normalize("NFKC", strip_markdown(value or ""))
    text = text.lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9.+#\- ]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def title_tokens(value: str) -> set[str]:
    tokens = set()
    for token in normalize_title(value).split():
        token = token.strip(".-")
        if len(token) < 2 or token in STOPWORDS:
            continue
        tokens.add(token)
    return tokens


def jaccard(left: str, right: str) -> float:
    a, b = title_tokens(left), title_tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def versions_in(value: str) -> set[str]:
    return {match.group(0).lower().lstrip("v") for match in VERSION_RE.finditer(value or "")}


def is_muted(*parts: str) -> bool:
    text = " ".join(part for part in parts if part)
    return any(pattern.search(text) for pattern in MUTED_PATTERNS)


def normalize_url(url: str) -> str:
    """Strip tracking parameters and fragments, keep the original scheme."""
    url = html.unescape((url or "").strip())
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return url
    netloc = parts.netloc.lower()
    host = parts.hostname or ""
    if host.startswith("www."):
        netloc = netloc[4:]
    if ":" in netloc and netloc.endswith((":80", ":443")):
        netloc = netloc.rsplit(":", 1)[0]
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if path != "/":
        path = path.rstrip("/")
    query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in TRACKING_PARAMS
    ]
    query.sort()
    return urlunsplit((parts.scheme.lower(), netloc, path, urlencode(query), ""))


def canonical_url(url: str) -> str:
    normalized = normalize_url(url)
    if not normalized:
        return ""
    parts = urlsplit(normalized)
    if parts.scheme not in ("http", "https"):
        return normalized
    return urlunsplit(("https", parts.netloc, parts.path or "/", parts.query, ""))


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_links(markdown_text: str) -> list[str]:
    links = MD_LINK_RE.findall(markdown_text)
    links.extend(URL_RE.findall(markdown_text))
    seen: set[str] = set()
    result: list[str] = []
    for link in links:
        cleaned = link.rstrip(".,;:!?")
        key = canonical_url(cleaned)
        if key and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def extract_h3_titles(markdown_text: str) -> list[str]:
    return [match.group(1).strip() for match in H3_RE.finditer(markdown_text)]


# ---------------------------------------------------------------------------
# Digest history
# ---------------------------------------------------------------------------


def digest_paths() -> list[Path]:
    paths = [
        path
        for path in DIGESTS_DIR.glob("*.md")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", path.stem)
    ]
    return sorted(paths, key=lambda path: path.stem, reverse=True)


def recent_digests(days: int = 7, before: date | None = None) -> list[Path]:
    before = before or today_tunis()
    cutoff = before - timedelta(days=days)
    result = []
    for path in digest_paths():
        try:
            stem_date = datetime.strptime(path.stem, "%Y-%m-%d").date()
        except ValueError:
            continue
        if cutoff <= stem_date < before:
            result.append(path)
    return result


def recent_history(days: int = 7, before: date | None = None) -> dict[str, Any]:
    urls: set[str] = set()
    titles: list[str] = []
    for path in recent_digests(days, before):
        text = read_text(path)
        urls.update(canonical_url(link) for link in extract_links(text))
        titles.extend(extract_h3_titles(text))
    return {"urls": urls, "titles": titles, "paths": [str(p) for p in recent_digests(days, before)]}


# ---------------------------------------------------------------------------
# Scoring and classification
# ---------------------------------------------------------------------------


def classify(
    title: str,
    summary: str,
    source_type: str,
    published: datetime | None,
    hint: str = "ecosystem",
) -> dict[str, Any]:
    text = f"{title} {summary}"
    lower = text.lower()
    tags: list[str] = []
    score = float(SOURCE_WEIGHTS.get(source_type, 2))

    security = bool(SECURITY_RE.search(text))
    breaking = bool(BREAKING_RE.search(text))
    release = bool(RELEASE_RE.search(title)) or source_type == "release"
    watch = bool(WATCH_RE.search(text))
    core_hits = {match.group(0).lower() for match in CORE_RE.finditer(lower)}
    cloud = source_type == "cloud"

    if security:
        tags.append("security")
        score += 6
    if breaking:
        tags.append("breaking")
        score += 4
    if release:
        tags.append("release")
        score += 2
    if core_hits:
        tags.append("core")
        score += min(5, 2 * len(core_hits))
    if watch:
        tags.append("watch")
        score += 2
    if cloud and CLOUD_RE.search(text):
        tags.append("cloud")
        score += 1
    if cloud and CLOUD_NOISE_RE.search(title):
        score -= 7
    if source_type in ("community", "forum"):
        score -= 2
    if source_type == "analysis":
        score -= 1
    if published:
        age_hours = max(0.0, (now_utc() - published).total_seconds() / 3600)
        if age_hours < 12:
            score += 2
        elif age_hours < 24:
            score += 1
    if versions_in(title):
        score += 1
    if len(summary) < 60:
        score -= 1
    if is_muted(title, summary):
        score = -100

    if security or breaking:
        section = "act"
    elif source_type in ("community", "forum"):
        section = "community"
    elif release or core_hits:
        section = "platform"
    elif watch:
        section = "watch"
    else:
        section = hint

    return {
        "score": round(score, 2),
        "tags": sorted(set(tags)),
        "section_hint": section,
        "core_hits": sorted(core_hits),
    }


def tag_count(candidates: Sequence[dict[str, Any]], tag: str) -> int:
    return sum(1 for item in candidates if tag in item.get("tags", []))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


def http_get(
    url: str,
    *,
    timeout: float = 25,
    retries: int = 2,
    session: requests.Session | None = None,
    max_bytes: int = 6_000_000,
    user_agent: str | None = None,
) -> requests.Response:
    headers = {
        "User-Agent": user_agent or USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, application/json, text/html;q=0.9, */*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    last_error: Exception | None = None
    client = session or requests
    for attempt in range(retries + 1):
        try:
            response = client.get(url, headers=headers, timeout=timeout, stream=True)
            if response.status_code == 200:
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_content(64_000):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        break
                    chunks.append(chunk)
                response._content = b"".join(chunks)  # type: ignore[attr-defined]
                response.close()
                return response
            if 400 <= response.status_code < 500:
                response.close()
                raise requests.HTTPError(f"HTTP {response.status_code}", response=response)
            last_error = requests.HTTPError(f"HTTP {response.status_code}", response=response)
            response.close()
        except (requests.RequestException, OSError) as exc:
            last_error = exc
        if attempt < retries:
            time.sleep(0.8 * (attempt + 1))
    raise last_error or requests.RequestException("request failed")


def get_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def chunks(items: Sequence[Any], size: int) -> Iterable[Sequence[Any]]:
    for index in range(0, len(items), size):
        yield items[index : index + size]
