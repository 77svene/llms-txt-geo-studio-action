# Automating `llms.txt` and RFC-9309 AI-Crawler Audits in CI/CD Without Headless Browsers

> **Audience:** Developer documentation maintainers, technical writers, and DevOps teams publishing static docs (MkDocs, Sphinx, Docusaurus, Astro, VitePress).

## Why Teams Automate `/llms.txt` in CI

Documentation sites change on every pull request. Hand-maintaining `/llms.txt` and `/llms-full.txt` quickly drifts out of sync with actual pages, while browser-heavy crawlers add minutes of CI runtime and brittle Chromium dependencies.

A deterministic, HTTP-first or local-HTML build step avoids both failure modes:

1. **Zero browser overhead:** Parse built static HTML (`--html-dir ./site`) directly on the runner with standard-library Python.
2. **Audit AI-crawler `robots.txt` policies explicitly:** Check explicit rules for `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, and `Applebot-Extended` against RFC 9309 semantics.
3. **Inspect deterministic outputs on every PR:** Emit `llms.txt`, `llms-full.txt`, and `AI_READINESS_REPORT.md` right into the GitHub Step Summary.

## Minimal Production Workflow

```yaml
name: Build & Verify llms.txt
on:
  push:
    branches: [main]

jobs:
  docs-llms:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build your static docs here (example)
        run: echo "Replace with mkdocs build / docusaurus build"
      - name: Generate llms.txt & AI-Readiness Report
        uses: 77svene/llms-txt-geo-studio-action@v1
        with:
          html-dir: ./site
          site-name: 'Project Documentation'
          site-summary: 'Concise reference index for developers and AI assistants.'
          out-dir: ./site
```

## Honest Limitations

- Client-side single-page applications (SPAs) that render an empty `<div id="root"></div>` without server-side rendering or pre-built HTML need a static export step first.
- The `0–100` readiness score is a transparent internal heuristic—never a guarantee of search placement or AI citations.
