#!/usr/bin/env python3
"""Generate, validate, render and check one DevOps Radar edition.

Pipeline:
1. collect RSS/Atom, KEV, nginx and MySQL candidates;
2. optionally fill coverage gaps with paced Tavily searches;
3. ask a free OpenCode model to write the edition, with model fallback;
4. compile a deterministic fallback edition if every model fails;
5. validate the Markdown, render the HTML site and run the site checker.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
DIGESTS = ROOT / "digests"
WORK = ROOT / "work"
REFERENCES = ROOT / "references"
TUNIS = ZoneInfo("Africa/Tunis")

sys.path.insert(0, str(SCRIPTS))
try:
    from pick_model import ordered_candidates
except ImportError:  # pragma: no cover - direct execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from pick_model import ordered_candidates  # type: ignore


def today_tunis() -> date:
    return datetime.now(tz=TUNIS).date()


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def save_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def load_json(path: Path, default: object) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def log(message: str) -> None:
    print(message, flush=True)


def tail(text: str, lines: int = 60) -> str:
    rows = (text or "").strip().splitlines()
    return "\n".join(rows[-lines:])


def run_step(
    name: str,
    command: list[str],
    *,
    timeout: int,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    log(f"→ {name}")
    started = time.time()
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=merged_env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = f"{exc.stdout or ''}\n{exc.stderr or ''}".strip()
        log(f"  timed out after {timeout}s")
        if output:
            log(tail(output, 40))
        raise RuntimeError(f"{name} timed out after {timeout}s") from exc
    duration = time.time() - started
    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    if output:
        log(tail(output, 80))
    log(f"  exit {result.returncode} in {duration:.1f}s")
    if check and result.returncode != 0:
        raise RuntimeError(f"{name} failed with exit code {result.returncode}")
    return result


def recent_titles(edition_date: date, days: int = 7) -> list[str]:
    cutoff = edition_date - timedelta(days=days)
    titles: list[str] = []
    seen: set[str] = set()
    for path in sorted(DIGESTS.glob("*.md"), reverse=True):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", path.stem):
            continue
        try:
            stem_date = date.fromisoformat(path.stem)
        except ValueError:
            continue
        if not (cutoff <= stem_date < edition_date):
            continue
        for title in re.findall(r"^###\s+\d+\.\s+(.+?)\s*$", read_text(path), re.MULTILINE):
            key = title.lower()
            if key not in seen:
                seen.add(key)
                titles.append(title)
    return titles[:100]


def build_prompt(edition_date: date) -> str:
    contract = read_text(REFERENCES / "editor.md")
    candidates = read_text(WORK / "candidates.md")
    stats = load_json(WORK / "collect-stats.json", {})
    titles = recent_titles(edition_date)
    title_block = "\n".join(f"- {title}" for title in titles) if titles else "- none"
    stats_text = json.dumps(stats, indent=2, ensure_ascii=False)
    return f"""Write the DevOps Radar edition for {edition_date.isoformat()} (Africa/Tunis).

Follow the editorial contract exactly. Use only the candidate pool below. The
collector already applied deduplication against recent editions. Do not browse,
do not run commands, and do not modify any file other than
`digests/{edition_date.isoformat()}.md`.

When the file is written, stop. Do not paste the digest into chat.

## Editorial contract

{contract}

## Collector stats

```json
{stats_text}
```

## Recently covered titles (do not repeat unless there is a material follow-up)

{title_block}

## Candidate pool

{candidates}
"""


def validate_digest(
    path: Path, *, with_provenance: bool = True, launch: bool = False
) -> tuple[bool, dict]:
    command = [
        sys.executable,
        str(SCRIPTS / "validate.py"),
        str(path),
        "--strict-dates",
        "--json",
    ]
    if with_provenance:
        command += [
            "--candidates",
            str(WORK / "candidates.json"),
            "--stats",
            str(WORK / "collect-stats.json"),
        ]
    if launch:
        command.append("--launch")
    result = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    payload: dict = {}
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        payload = {
            "ok": False,
            "errors": [f"validator did not return JSON: {tail(result.stdout + result.stderr, 20)}"],
            "warnings": [],
        }
    return result.returncode == 0 and bool(payload.get("ok")), payload


def archive_failed(path: Path, label: str) -> None:
    if not path.exists():
        return
    target = WORK / "failed" / f"{path.stem}-{label}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), str(target))
    log(f"  archived failed draft to {target.relative_to(ROOT)}")


def opencode_binary() -> str | None:
    return shutil.which("opencode") or os.environ.get("OPENCODE_BIN")


def model_slug(model: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")


def attempt_model(
    model: str,
    edition_date: date,
    prompt: str,
    *,
    timeout: int,
) -> tuple[bool, dict]:
    binary = opencode_binary()
    if not binary:
        return False, {"model": model, "error": "opencode binary not found"}
    output_path = DIGESTS / f"{edition_date.isoformat()}.md"
    if output_path.exists():
        archive_failed(output_path, f"pre-{model_slug(model)}")
    log_file = WORK / "logs" / f"model-{edition_date.isoformat()}-{model_slug(model)}.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    command = [
        binary,
        "run",
        "--standalone",
        "--archived",
        "--auto",
        "--agent",
        "devops-radar",
        "--model",
        model,
        "--title",
        f"DevOps Radar {edition_date.isoformat()}",
        prompt,
    ]
    started = time.time()
    log(f"→ model {model}")
    try:
        with log_file.open("w", encoding="utf-8") as handle:
            result = subprocess.run(
                command,
                cwd=ROOT,
                text=True,
                stdout=handle,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        log(f"  exit {result.returncode} in {time.time() - started:.1f}s; log {log_file.relative_to(ROOT)}")
        if log_file.stat().st_size:
            log(tail(read_text(log_file), 30))
    except subprocess.TimeoutExpired:
        log(f"  timed out after {timeout}s; log {log_file.relative_to(ROOT)}")
        return False, {"model": model, "error": f"timeout after {timeout}s"}

    if result.returncode != 0:
        return False, {"model": model, "error": f"opencode exit {result.returncode}"}
    if not output_path.exists() or output_path.stat().st_size < 500:
        return False, {"model": model, "error": "model did not write the edition file"}
    ok, report = validate_digest(output_path)
    if not ok:
        errors = report.get("errors") or ["validation failed"]
        log("  validation failed:")
        for error in errors[:12]:
            log(f"    - {error}")
        archive_failed(output_path, model_slug(model))
        return False, {
            "model": model,
            "error": "validation failed",
            "validation_errors": errors[:30],
        }
    log("  validation passed")
    return True, {
        "model": model,
        "items": report.get("stats", {}).get("items"),
        "warnings": (report.get("warnings") or [])[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", default=today_tunis().isoformat())
    parser.add_argument("--model", action="append", help="Model to try; repeat for fallbacks")
    parser.add_argument("--timeout", type=int, default=900, help="Timeout per model attempt")
    parser.add_argument("--force", action="store_true", help="Regenerate even if a valid edition exists")
    parser.add_argument("--skip-collect", action="store_true")
    parser.add_argument("--skip-tavily", action="store_true")
    parser.add_argument("--skip-render", action="store_true")
    parser.add_argument("--fallback-only", action="store_true", help="Skip model attempts")
    args = parser.parse_args()

    edition_date = date.fromisoformat(args.date)
    WORK.mkdir(parents=True, exist_ok=True)
    DIGESTS.mkdir(parents=True, exist_ok=True)
    report: dict = {
        "date": edition_date.isoformat(),
        "started_at": datetime.now(tz=TUNIS).isoformat(),
        "mode": None,
        "model": None,
        "attempts": [],
        "fallback": None,
        "render": None,
        "site_check": None,
    }
    digest_path = DIGESTS / f"{edition_date.isoformat()}.md"

    try:
        # Check for an existing valid edition before collecting or spending
        # Tavily credits. Reruns for a date that is already published should be
        # free and side-effect free.
        if digest_path.exists() and not args.force:
            # Validate the existing edition on its own terms: the candidate pool
            # is rebuilt every run, so provenance IDs from an earlier run are not
            # comparable. Launch editions are larger and use a 7-day window.
            ok, existing = validate_digest(digest_path, with_provenance=False)
            if not ok:
                ok, existing = validate_digest(
                    digest_path, with_provenance=False, launch=True
                )
                if ok:
                    log("  existing edition matches launch rules")
            if ok:
                log(f"Existing edition is valid; keeping {digest_path.relative_to(ROOT)}")
                report["mode"] = "existing"
                report["model"] = "existing"
            else:
                log("Existing edition is invalid; regenerating")

        if report["mode"] is None:
            if not args.skip_collect:
                run_step(
                    "collect candidates",
                    [sys.executable, str(SCRIPTS / "collect.py"), "--date", edition_date.isoformat()],
                    timeout=600,
                )
            else:
                log("→ collect skipped")

            if not args.skip_tavily:
                try:
                    run_step(
                        "Tavily gap fill",
                        [sys.executable, str(SCRIPTS / "tavily_gap.py"), "--date", edition_date.isoformat()],
                        timeout=300,
                        check=False,
                    )
                except RuntimeError as exc:
                    log(f"Tavily step skipped: {exc}")
            else:
                log("→ Tavily skipped")

            if digest_path.exists():
                archive_failed(
                    digest_path,
                    "forced-replace" if args.force else "invalid-existing",
                )

        if report["mode"] is None:
            prompt = build_prompt(edition_date)
            models = args.model or ordered_candidates()
            if args.fallback_only:
                models = []
            for model in models:
                ok, attempt = attempt_model(
                    model, edition_date, prompt, timeout=args.timeout
                )
                report["attempts"].append(attempt)
                if ok:
                    report["mode"] = "model"
                    report["model"] = model
                    break

            if report["mode"] is None:
                log("→ all model attempts failed; compiling deterministic fallback")
                try:
                    run_step(
                        "fallback edition",
                        [
                            sys.executable,
                            str(SCRIPTS / "fallback.py"),
                            "--date",
                            edition_date.isoformat(),
                            "--force",
                        ],
                        timeout=120,
                    )
                except RuntimeError as exc:
                    log(f"fallback generation failed: {exc}")
                if digest_path.exists():
                    ok, fallback_report = validate_digest(digest_path)
                    report["fallback"] = {
                        "ok": ok,
                        "errors": (fallback_report.get("errors") or [])[:30],
                        "warnings": (fallback_report.get("warnings") or [])[:20],
                    }
                    if ok:
                        report["mode"] = "fallback"
                        report["model"] = "deterministic-fallback"
                if report["mode"] is None:
                    raise RuntimeError("no valid edition could be generated")

        if not args.skip_render:
            run_step(
                "render site",
                [sys.executable, str(SCRIPTS / "render.py"), "--all"],
                timeout=120,
            )
            run_step(
                "check site",
                [sys.executable, str(SCRIPTS / "check_site.py")],
                timeout=120,
            )
            report["render"] = "ok"
            report["site_check"] = "ok"

        report["finished_at"] = datetime.now(tz=TUNIS).isoformat()
        report["ok"] = True
        save_json(WORK / "generation.json", report)
        log(
            f"Done: edition {edition_date.isoformat()} via {report['mode']}"
            + (f" ({report['model']})" if report["model"] else "")
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - the CLI must report a clean failure
        report["finished_at"] = datetime.now(tz=TUNIS).isoformat()
        report["ok"] = False
        report["error"] = str(exc)[:500]
        save_json(WORK / "generation.json", report)
        log(f"FAILED: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
