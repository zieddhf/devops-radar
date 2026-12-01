#!/usr/bin/env python3
"""Fill coverage gaps with Tavily, paced so the monthly budget lasts.

Tavily is deliberately a gap-filler, not the backbone: the RSS collector does
most of the discovery work. This script only runs a small number of basic
searches, records every credit in state/tavily.json, and refuses to spend the
monthly reserve.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from datetime import date, datetime, timedelta, timezone
from typing import Any

import requests

from common import (
    BROWSER_USER_AGENT,
    CORE_RE,
    SECURITY_RE,
    STATE_DIR,
    WORK_DIR,
    WATCH_RE,
    canonical_url,
    classify,
    clean_summary,
    days_in_month,
    ensure_dirs,
    fmt_datetime,
    is_muted,
    load_json,
    month_key,
    now_utc,
    parse_date,
    recent_history,
    save_json,
    today_tunis,
    url_host,
)

UTC = timezone.utc
TAVILY_URL = "https://api.tavily.com/search"
DEFAULT_LIMIT = 1000
DEFAULT_RESERVE = 60
DEFAULT_MAX_DAILY = 32
DEFAULT_MAX_QUERIES = 10


def load_state(today: date) -> dict[str, Any]:
    state = load_json(
        STATE_DIR / "tavily.json",
        {
            "month": month_key(today),
            "limit": DEFAULT_LIMIT,
            "reserve": DEFAULT_RESERVE,
            "max_daily": DEFAULT_MAX_DAILY,
            "used": 0,
            "updated_at": None,
            "history": [],
        },
    )
    if state.get("month") != month_key(today):
        state = {
            "month": month_key(today),
            "limit": state.get("limit", DEFAULT_LIMIT),
            "reserve": state.get("reserve", DEFAULT_RESERVE),
            "max_daily": state.get("max_daily", DEFAULT_MAX_DAILY),
            "used": 0,
            "updated_at": None,
            "history": [],
        }
    state.setdefault("limit", DEFAULT_LIMIT)
    state.setdefault("reserve", DEFAULT_RESERVE)
    state.setdefault("max_daily", DEFAULT_MAX_DAILY)
    state.setdefault("used", 0)
    state.setdefault("history", [])
    return state


def allowance_for(state: dict[str, Any], today: date) -> int:
    limit = int(state["limit"])
    reserve = int(state["reserve"])
    used = int(state["used"])
    planned_remaining = max(0, limit - reserve - used)
    days_left = max(1, days_in_month(today) - today.day + 1)
    paced = math.ceil(planned_remaining / days_left) if planned_remaining else 0
    return max(0, min(int(state["max_daily"]), paced, planned_remaining))


def count_candidates(candidates: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(candidates),
        "security": sum(1 for item in candidates if "security" in item.get("tags", [])),
        "release": sum(1 for item in candidates if "release" in item.get("tags", [])),
        "cloud": sum(1 for item in candidates if "cloud" in item.get("tags", []) or item.get("source_type") == "cloud"),
        "watch": sum(1 for item in candidates if "watch" in item.get("tags", [])),
        "community": sum(1 for item in candidates if item.get("section_hint") == "community"),
        "ecosystem": sum(1 for item in candidates if item.get("section_hint") == "ecosystem"),
    }


def query_plan(counts: dict[str, int], today: date) -> list[dict[str, str]]:
    plan: list[dict[str, str]] = []
    if counts["security"] < 3:
        plan.append(
            {
                "query": "new CVE security advisory patch release Kubernetes Docker GitLab Linux nginx PostgreSQL MySQL",
                "gap": "security",
            }
        )
    if counts["release"] < 4:
        plan.append(
            {
                "query": "new release notes Kubernetes Docker Terraform OpenTofu Ansible Grafana Prometheus Traefik",
                "gap": "releases",
            }
        )
    if counts["cloud"] < 2:
        plan.append(
            {
                "query": "AWS Azure Google Cloud outage deprecation end of support infrastructure announcement",
                "gap": "cloud",
            }
        )
    if counts["ecosystem"] < 3:
        plan.append(
            {
                "query": "CNCF open source infrastructure platform engineering SRE news this week",
                "gap": "ecosystem",
            }
        )
    if counts["watch"] < 2:
        plan.append(
            {
                "query": "platform engineering eBPF WebAssembly FinOps supply chain security Gateway API Cilium Crossplane",
                "gap": "watch",
            }
        )

    weekday = today.weekday()
    weekday_queries = {
        0: ("Kubernetes release notes this week", "monday-releases"),
        1: ("security patch release advisory this week infrastructure", "tuesday-security"),
        2: ("cloud provider outage postmortem this week", "wednesday-outage"),
        3: ("open source infrastructure release this week", "thursday-releases"),
        4: ("SRE incident postmortem this week", "friday-sre"),
    }
    if weekday in weekday_queries:
        query, gap = weekday_queries[weekday]
        if not any(item["query"] == query for item in plan):
            plan.append({"query": query, "gap": gap})

    seen: set[str] = set()
    unique = []
    for item in plan:
        key = item["query"].lower()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def coverage_cap(counts: dict[str, int]) -> int:
    if counts["total"] >= 25 and counts["security"] >= 3 and counts["release"] >= 4:
        return 2
    if counts["total"] >= 15:
        return 4
    if counts["total"] >= 8:
        return 6
    return DEFAULT_MAX_QUERIES


def tavily_search(api_key: str, query: str) -> list[dict[str, Any]]:
    payload = {
        "query": query,
        "search_depth": "basic",
        "topic": "news",
        "days": 3,
        "max_results": 6,
        "include_answer": False,
        "include_raw_content": False,
        "include_images": False,
    }
    response = requests.post(
        TAVILY_URL,
        json=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": BROWSER_USER_AGENT,
        },
        timeout=35,
    )
    if response.status_code in (401, 403):
        raise RuntimeError("Tavily authentication failed; check TAVILY_API_KEY")
    if response.status_code == 432:
        raise RuntimeError("Tavily monthly credit limit reached")
    if response.status_code == 429:
        raise RuntimeError("Tavily rate limit reached")
    response.raise_for_status()
    data = response.json()
    return data.get("results") or []


def result_to_candidate(result: dict[str, Any], query: str) -> dict[str, Any] | None:
    url = (result.get("url") or "").strip()
    title = clean_summary(result.get("title") or "", 240)
    summary = clean_summary(result.get("content") or "", 900)
    if not url.startswith(("http://", "https://")) or not title:
        return None
    if is_muted(title, summary):
        return None
    published = parse_date(result.get("published_date")) or now_utc()
    classified = classify(title, summary, "analysis", published, "ecosystem")
    text = f"{title} {summary}"
    if not (CORE_RE.search(text) or WATCH_RE.search(text) or SECURITY_RE.search(text)):
        return None
    if classified["score"] < 4:
        return None
    return {
        "title": title,
        "url": url,
        "source": url_host(url) or "Tavily search",
        "source_type": "analysis",
        "published": published.isoformat(),
        "summary": summary,
        "tags": classified["tags"] + ["tavily"],
        "score": classified["score"] - 1,
        "section_hint": classified["section_hint"],
        "core_hits": classified["core_hits"],
        "domain": url_host(url),
        "via": "tavily",
        "search_query": query,
        "background": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", default=today_tunis().isoformat())
    parser.add_argument("--max-queries", type=int, default=DEFAULT_MAX_QUERIES)
    args = parser.parse_args()

    ensure_dirs()
    today = today_tunis()
    edition_date = date.fromisoformat(args.date)
    api_key = os.environ.get("TAVILY_API_KEY", "").strip()
    candidates_path = WORK_DIR / "candidates.json"
    candidates = load_json(candidates_path, [])
    if not isinstance(candidates, list):
        candidates = []
    stats = load_json(WORK_DIR / "collect-stats.json", {})
    counts = count_candidates(candidates)
    state = load_state(today)
    allowance = allowance_for(state, today)
    cap = min(max(0, args.max_queries), coverage_cap(counts), allowance)
    plan = query_plan(counts, today)
    report: dict[str, Any] = {
        "date": edition_date.isoformat(),
        "generated_at": now_utc().isoformat(),
        "month": state["month"],
        "used_before": state["used"],
        "limit": state["limit"],
        "reserve": state["reserve"],
        "allowance_today": allowance,
        "queries_allowed": cap,
        "coverage": counts,
        "queries": [],
        "results": [],
        "skipped": False,
        "error": None,
    }

    if not api_key:
        report["skipped"] = True
        report["error"] = "TAVILY_API_KEY not set; RSS-only run"
        save_json(WORK_DIR / "tavily.json", report)
        print("Tavily skipped: TAVILY_API_KEY not set (RSS-only run)", flush=True)
        return 0

    if cap <= 0:
        report["skipped"] = True
        report["error"] = "No paced Tavily budget available today"
        save_json(WORK_DIR / "tavily.json", report)
        print("Tavily skipped: no budget available today", flush=True)
        return 0

    history = recent_history(7, before=edition_date)
    known = {canonical_url(item.get("url", "")) for item in candidates} | history.get("urls", set())
    used = 0
    added = 0

    for item in plan[:cap]:
        query = item["query"]
        record = {"query": query, "gap": item["gap"], "results": 0, "error": None}
        try:
            results = tavily_search(api_key, query)
            record["results"] = len(results)
            for result in results:
                candidate = result_to_candidate(result, query)
                if not candidate:
                    continue
                key = canonical_url(candidate["url"])
                if key in known or any(
                    candidate["title"].lower() == existing["title"].lower() for existing in candidates
                ):
                    continue
                known.add(key)
                candidate["id"] = f"T{added + 1:03d}"
                candidates.append(candidate)
                added += 1
            used += 1
            state["used"] = int(state["used"]) + 1
            state["updated_at"] = now_utc().isoformat()
            save_json(STATE_DIR / "tavily.json", state)
        except Exception as exc:  # noqa: BLE001
            record["error"] = str(exc)[:200]
            report["queries"].append(record)
            report["error"] = str(exc)[:200]
            break
        report["queries"].append(record)

    report["queries_used"] = used
    report["credits_used"] = used
    report["candidates_added"] = added
    report["used_after"] = state["used"]
    report["remaining_planned"] = max(0, int(state["limit"]) - int(state["reserve"]) - int(state["used"]))
    report["results"] = [
        {"title": item["title"], "url": item["url"], "source": item["source"]}
        for item in candidates
        if item.get("via") == "tavily"
    ]
    state["history"].append(
        {
            "date": today.isoformat(),
            "queries": used,
            "credits": used,
            "queries_list": [record["query"] for record in report["queries"] if not record.get("error")],
            "added": added,
        }
    )
    state["history"] = state["history"][-62:]
    save_json(STATE_DIR / "tavily.json", state)
    save_json(candidates_path, candidates)
    save_json(WORK_DIR / "tavily.json", report)

    print(
        f"Tavily: {used} queries, {added} new candidates; "
        f"month used={state['used']}/{state['limit']} (reserve {state['reserve']}, "
        f"allowance today {allowance})",
        flush=True,
    )
    if report["error"]:
        print(f"Tavily stopped: {report['error']}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
