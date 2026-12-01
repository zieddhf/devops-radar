# Templates

These are source templates (`*.tpl`) and the shared stylesheet. They are not
standalone pages and must not be opened directly in a browser.

- `digest.tpl` — one edition, with CSP, canonical URL, Open Graph and Twitter
  metadata.
- `index.tpl` — the archive page.
- `404.tpl` — the Pages not-found page.
- `base.css` — inlined into every generated page; no external assets are used.

`scripts/render.py` replaces the `{{PLACEHOLDER}}` tokens and writes only HTML
to `_site/`. If a placeholder is missing, rendering fails instead of shipping a
broken page.
