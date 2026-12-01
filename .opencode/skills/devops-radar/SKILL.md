---
name: DevOps Radar
description: Use when asked to generate, refresh, validate, render, or troubleshoot the DevOps Radar daily digest — "run DevOps Radar", "build today's edition", "refresh the digest", "fix the site build", "check the feeds", "why did generation fail". Covers the RSS collector, optional paced Tavily gap search, free-model generation, deterministic fallback, Markdown validation, HTML rendering, and GitHub Pages output.
---

# DevOps Radar

DevOps Radar is a daily, RSS-first DevOps / DevSecOps / SRE / cloud digest.
Markdown in `digests/` is the source of truth. HTML in `_site/` is generated and
deployed to GitHub Pages; source Markdown is never deployed.

Run every command from the repository root, which is three levels above this
skill directory. Do not edit generated HTML by hand.

## Read first

1. `references/scope.md` — audience, coverage, exclusions and ranking.
2. `references/sources.md` — trusted primary sources and source rules.
3. `references/watchlist.md` — core infrastructure, watch topics and mute list.
4. `references/editor.md` — the exact edition format and editorial contract.

## Standard daily run

```sh
python3 scripts/generate.py --date "$(TZ=Africa/Tunis date +%F)"
```

This runs the full pipeline:

1. `scripts/collect.py` fetches 68 RSS/Atom feeds plus CISA KEV, nginx CHANGES
   and the Oracle MySQL advisory watch, and writes `work/candidates.json` and
   `work/candidates.md`.
2. `scripts/tavily_gap.py` makes a small number of gap searches only when
   `TAVILY_API_KEY` is set and the monthly budget allows it. Tavily is not the
   backbone; RSS is.
3. `scripts/generate.py` asks a free OpenCode model to write the edition, then
   validates it. If the model fails or writes an invalid edition, it tries the
   next free model, then compiles a deterministic fallback from the candidate
   pool with `scripts/fallback.py`.
4. `scripts/render.py` writes sanitized HTML to `_site/`.
5. `scripts/check_site.py` verifies that only HTML and `.nojekyll` are present,
   local links resolve, and the security baseline is intact.

Useful switches:

```sh
python3 scripts/generate.py --fallback-only          # skip models
python3 scripts/generate.py --skip-tavily            # RSS-only
python3 scripts/generate.py --skip-collect            # reuse candidates
python3 scripts/generate.py --force                  # regenerate an existing edition
python3 scripts/generate.py --model opencode/hy4-flash-free
```

## Manual editorial path

Use this when you want to write or repair an edition by hand.

1. Collect candidates:

   ```sh
   python3 scripts/collect.py --date YYYY-MM-DD
   ```

2. Optionally add paced gap coverage:

   ```sh
   TAVILY_API_KEY=... python3 scripts/tavily_gap.py --date YYYY-MM-DD
   ```

3. Read `work/candidates.md` and `references/editor.md`. Write
   `digests/YYYY-MM-DD.md` using only the candidate IDs in the pool. Every item
   must cite at least one `<!-- ref: Cxxx -->` comment and use a dated HTTPS
   source link.

4. Validate, render and check:

   ```sh
   python3 scripts/validate.py digests/YYYY-MM-DD.md \
     --candidates work/candidates.json \
     --stats work/collect-stats.json \
     --strict-dates
   python3 scripts/render.py --all
   python3 scripts/check_site.py
   ```

5. Read `_site/index.html` or `_site/YYYY-MM-DD.html` to verify the result.

## Format

The required sections, in order:

1. `## TL;DR` — 3 to 5 bullets.
2. `## ⚡ Act now` — security, EOL, breaking changes, deadlines, outages.
3. `## 🛠️ Platform, cloud & tooling` — releases, patches, deprecations.
4. `## 🌐 Ecosystem & industry` — CNCF, open source, cloud strategy.
5. `## 🌱 Worth watching` — optional, background candidates only.
6. `## 💬 Community pulse` — optional, 0 to 3 linked discussion leads.
7. `## 🎯 This week's priorities` — 3 to 5 numbered actions.
8. `## Sources checked` — 5 to 10 bullets.

The target is 5 to 12 numbered items, usually 8 to 10. Each item needs:

```markdown
### 1. Title with product and version

- **Source:** Publisher · YYYY-MM-DD · [link](https://primary-source.example/page)
- **What happened:** Two to four factual sentences.
- **Why it matters:** One or two neutral sentences about operational impact.
- **Action:** Concrete next step, including versions and deadlines.
<!-- ref: C001 -->
```

Background candidates (`Bxxx`) may only be used in Worth watching. Community
and forum candidates may only be used in Community pulse.

## Editorial rules

- Technology only. No job postings, salaries, hiring, layoffs, career advice,
  visas, crypto, gaming or consumer gadgets.
- No personal framing. Never use "Why it matters for you", a named reader, a
  CV, an employer, a location or second-person career advice.
- Never invent a story, version, date, CVE, deadline or source. If the
  candidate evidence is thin, say less or omit the item.
- Prefer official release notes, changelogs, advisories and status pages.
- Distinguish announced, preview, GA, patch and security release.
- Combine multiple versions of the same project from the same day into one
  item and cite all candidate refs.
- Deduplicate against the last seven days of `digests/*.md`.
- A community post is a lead, not evidence. Keep it in Community pulse.
- Quiet days are honest: publish a shorter edition rather than padding it.

## Output and deployment

- `digests/YYYY-MM-DD.md` — source of truth, committed.
- `_site/YYYY-MM-DD.html` — rendered edition, deployed.
- `_site/index.html` — archive, newest first.
- `_site/404.html` — Pages not-found page.
- `_site/.nojekyll` — disables Jekyll processing.
- `state/*.json` — KEV, nginx, MySQL and Tavily pacing state, committed so the
  monthly budget and watch diffs survive between runs.
- `work/` — candidate pool, logs and failed drafts; not deployed.

The GitHub Actions workflow runs at 05:30 UTC, commits the new Markdown and
state, uploads `_site/` as a Pages artifact, and deploys when Pages is enabled.
Set the repository variable `PAGES_ENABLED=false` while testing a private
repository if Pages is unavailable on the current plan.

## Troubleshooting

- **A feed fails:** it is reported in `work/collect-stats.json` under
  `feeds_failed`; the run continues. Remove or replace a permanently dead feed
  in `references/feeds.txt`.
- **No candidates:** check the date and window. A 36-hour window is normal for
  daily editions; the launch edition uses a 7-day window.
- **Model fails:** inspect `work/logs/model-*.log`. The pipeline automatically
  tries the next free model and then the deterministic fallback.
- **Validation fails:** read the exact errors from `validate.py`. Common causes
  are a missing `ref`, wrong section name, an out-of-window source date, a
  background item outside Worth watching, or job/personal language.
- **Site check fails:** `check_site.py` reports the exact file and link. The
  site must contain only `.html` and `.nojekyll`; local links must resolve.
- **Pages deploy skipped:** set `PAGES_ENABLED=false` for private testing, or
  enable GitHub Pages with GitHub Actions as the source.

## Maintenance

- Update `references/feeds.txt` after testing a feed; do not add broken feeds.
- Update `references/watchlist.md` when the core infrastructure set changes.
- Update `references/scope.md` when coverage or exclusions change.
- Update `references/editor.md` when the edition format changes, then update
  `scripts/validate.py` to enforce the same rules.
- Keep the monthly Tavily ledger in `state/tavily.json`; never delete it mid-month.
