# `llms.txt`, `security.txt` & AI-Readiness GEO Studio — GitHub Action & Zero-Dependency CLI

Generate [`llmstxt.org`](https://llmstxt.org)-compliant **`llms.txt`**, **`llms-full.txt`**, clean RAG Markdown chunks, **RFC-9309 AI-crawler `robots.txt` audits** (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`), AND **SARIF 2.1.0 CI conformance checks for both `llms.txt` and RFC 9116 `/.well-known/security.txt`**—with **zero external runtime dependencies** and **zero headless browsers**.

## New in `v1.1.0`: `llms.txt` + RFC 9116 `security.txt` SARIF CI Validator

Recent industry benchmarks show that while over half of startups now ship `/llms.txt`, **86% still miss or expire `/.well-known/security.txt`**, and broken or non-conformant `llms.txt` files silently degrade AI agent ingestion. `v1.1.0` adds a standalone zero-dependency validator (`llms-txt-geo-validate`) and built-in GitHub Action SARIF 2.1.0 output:

- **Validates `llms.txt`:** top-level H1, summary blockquote, H2 structure, duplicate URLs, unsafe URI schemes (`javascript:`, `data:`, `file:`), path traversal, and missing local relative targets.
- **Validates RFC 9116 `security.txt`:** mandatory `Contact:` URI schemes (`mailto:`, `https://`, `tel:`), single non-expired RFC 3339 `Expires:` timestamp, HTTPS `Canonical:`, and PGP clearsigned envelopes.
- **Exports SARIF 2.1.0:** upload `ai_trust_conformance.sarif` directly to GitHub Code Scanning.

## Quickstart (GitHub Actions)

### 1. Generate `llms.txt` & Validate RFC 9116 `security.txt` in CI
```yaml
name: Build llms.txt & Validate AI-Trust Hygiene
on: [push]

jobs:
  llms-txt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Generate llms.txt & Validate security.txt
        uses: 77svene/llms-txt-geo-studio-action@v1
        with:
          html-dir: ./site
          site-name: 'My Documentation'
          site-summary: 'Official API & developer documentation.'
          out-dir: ./site
          security-txt-path: ./.well-known/security.txt
          require-security-txt: 'true'
```

### 2. Local CLI Validation (`llms-txt-geo-validate`)
```bash
llms-txt-geo-validate \
  --llms-txt ./site/llms.txt \
  --security-txt ./.well-known/security.txt \
  --require-security-txt \
  --sarif-out ./ai_trust_conformance.sarif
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

## MCP Server & Programmatic x402 API Access

Use **LLMS.txt & GEO Studio** directly inside Claude Desktop, Cursor, Windsurf, or autonomous AI agents via the official MCP server:

- **MCP Server Repository:** https://github.com/77svene/sentinel-mcp-server (`server.json`, `smithery.yaml`, `glama.json` included)
- **Live Verified Benchmark (`https://llmstxt.org`):** `3/3` pages crawled (`113,463 B`), `robots.txt` respected, same-origin enforced, `llms.txt` + audit JSON generated in `2.63 s`.
- **Payment Protocol:** Standard x402 v2 USDC micropayments with client-side pre-sign spend limits (`SENTINEL_MCP_MAX_CALL_USD`, `SENTINEL_MCP_MAX_SESSION_USD`) and authenticated order recovery.
