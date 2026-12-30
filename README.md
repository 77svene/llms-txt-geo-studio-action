# `llms.txt` & AI-Readiness GEO Studio — GitHub Action & Zero-Dependency CLI

Generate [`llmstxt.org`](https://llmstxt.org)-compliant **`llms.txt`**, **`llms-full.txt`**, clean RAG Markdown chunks, and **RFC-9309 AI-crawler `robots.txt` audits** (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`) directly in GitHub Actions or locally—with **zero external runtime dependencies** and **zero headless browsers**.

## Quickstart (GitHub Actions)

### 1. Generate `llms.txt` from your built docs (`site/`, `docs/_build/html`, `dist/`)
```yaml
name: Build llms.txt
on: [push]

jobs:
  llms-txt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Generate llms.txt & AI-Readiness Audit
        uses: 77svene/llms-txt-geo-studio-action@v1
        with:
          html-dir: ./site
          site-name: 'My Documentation'
          site-summary: 'Official API & developer documentation.'
          out-dir: ./site
```

### 2. Audit any live public documentation site
```yaml
      - uses: 77svene/llms-txt-geo-studio-action@v1
        with:
          url: 'https://docs.example.com'
          max-pages: '25'
          out-dir: ./llms-out
```

## Empirical Benchmark (`EXP-04` — 10 Real Developer Documentation Sites)

Measured locally on Python 3.12 with zero external dependencies and zero headless browsers:
- **Pages extracted cleanly:** `34 / 34` canonical pages (`15.45s` total across 10 docs sites)
- **Observed `/llms.txt` gap:** `8 / 10` audited documentation sites lacked `/llms.txt` at time of benchmark
- **Self-dogfooded sample output:** See [examples/self_audit/llms.txt](examples/self_audit/llms.txt) and [examples/self_audit/AI_READINESS_REPORT.md](examples/self_audit/AI_READINESS_REPORT.md) generated directly by this tool from `docs/guides/`.

## Security & Engineering Guarantees

- **Zero external runtime dependencies**: pure Python 3.10+ standard library.
- **Hardened HTTP crawler**: public HTTP/HTTPS only, connection-layer DNS rebinding IP pinning, SSRF/private-network blocking, same-origin enforcement, and strict `robots.txt` compliance.
- **Honest scoring disclosure**: The `0–100` AI-Readiness score is a documented internal deterministic heuristic—not an official search ranking standard or guarantee of AI visibility.

## Local CLI Installation

```bash
pip install git+https://github.com/77svene/llms-txt-geo-studio-action.git
llms-txt-geo-studio --html-dir ./site --site-name "My Docs" --out-dir ./llms-out
```

## Technical Guides & Architecture Notes

- [Automating `llms.txt` and RFC-9309 AI-Crawler Audits in CI/CD](docs/guides/llms-txt-ci-automation.md)
- [Persistent Browser Sessions for Coding Agents: Architecture Trade-Offs](docs/guides/coding-agent-browser-persistence.md)
- [Integrating Affiliate APIs Into Autonomous Agents Safely](docs/guides/autonomous-agent-affiliate-api-architecture.md)

## License

MIT License — see [LICENSE](LICENSE).
