# DevOps Radar editor contract

Write exactly one Markdown edition for the date given in the task. The file is
the source of truth; HTML is generated from it later. Use only the candidate
pool provided in the task. Never browse, never run shell commands, and never
invent a source, version, date or deadline.

## Output file

Write to `digests/YYYY-MM-DD.md`, using the edition date from the task.

Start with:

```markdown
# DevOps Radar — YYYY-MM-DD

**Window:** YYYY-MM-DD → YYYY-MM-DD · **Items:** N · **Sources checked:** N
```

The H1 date must match the filename. `Window` comes from the collector stats.
`Items` is the number of numbered items actually written.

## Required sections, in this order

1. `## TL;DR` — 3 to 5 bullets.
2. `## ⚡ Act now` — 0 to 3 items. Security, exploited vulnerabilities, EOL,
   breaking changes, deadlines and outages.
3. `## 🛠️ Platform, cloud & tooling` — 2 to 5 items. Releases, patches,
   deprecations and cloud changes.
4. `## 🌐 Ecosystem & industry` — 0 to 3 items. CNCF, open source, cloud
   strategy and security industry news with engineering impact.
5. `## 🌱 Worth watching` — 0 to 2 items, background candidates only.
6. `## 💬 Community pulse` — optional; 0 to 3 bullets, each with a link.
   Community and forum posts are leads, not evidence. Omit the section entirely
   when there is nothing useful.
7. `## 🎯 This week's priorities` — 3 to 5 numbered actions.
8. `## Sources checked` — 5 to 10 bullets describing what was actually checked.

Target 8 to 10 numbered items, minimum 5, maximum 12. Allocate act first,
then platform, then ecosystem, then watch.

## Item format

```markdown
### 1. Clear title with product and version

- **Source:** Publisher · YYYY-MM-DD · [link](https://primary-source.example/page)
- **What happened:** Two to four factual sentences. State versions, affected
  ranges, fixed versions, exploitation status and deadlines only when the
  candidate evidence supports them.
- **Why it matters:** One or two neutral sentences about operational impact.
  Never use "you", "your", "for you", or assumptions about a specific
  employer, CV or career.
- **Action:** Concrete next step: patch, upgrade, test, restrict exposure,
  read, monitor or explicitly no action. Include versions and deadlines.
<!-- ref: C001 -->
```

Rules for items:

- Number items sequentially across the whole edition, starting at 1.
- Every item needs exactly one `Source` line with an HTTPS link and a
  `YYYY-MM-DD` date copied from the candidate.
- Cite every candidate used by the item in one `<!-- ref: Cxxx -->` comment,
  comma-separated. Never cite a candidate that is not in the pool.
- Background candidates (`Bxxx`) may only be used in Worth watching.
- Community and forum candidates may only be used in Community pulse; they
  cannot be the evidence for a numbered item.
- Combine multiple versions of the same project released on the same day into
  one item and cite all their refs.
- Do not repeat a story already present in a recent digest.
- Prefer the primary source over a secondary report. The source link should be
  the candidate URL you actually relied on.
- Do not use raw HTML anywhere except the `ref` comments.
- Do not include job postings, salaries, hiring, layoffs, career advice, visas,
  crypto, gaming or consumer gadget news.
- Be explicit about uncertainty. Do not turn a preview into a GA release, a
  report into a confirmed exploit, or a vendor claim into a fact.
- Keep the edition readable: short paragraphs, no giant walls of text, no
  marketing language.

## TL;DR

Use 3 to 5 bullets. Each bullet should name the change and its operational
consequence. Do not repeat the section headings. Do not use second-person
framing.

## Priorities

Use 3 to 5 numbered actions, ordered by urgency. They should follow from the
items above: patch security first, verify migrations, then watch signals.
Never add a priority that is not supported by an item in the edition.

## Sources checked

List the feeds, advisories and page watches actually represented in the
collector stats. Five to ten bullets is enough; do not pretend to have checked
sources that were not part of the run.

## Final checks before writing

- H1 date matches the filename.
- Meta line counts match the real item count and collector source count.
- Every numbered item has Source, What happened, Why it matters and Action.
- Every item cites at least one candidate ref.
- No duplicate titles, URLs or versions.
- No personal framing and no job-market content.
- Only the output file is written; no other file is touched.
