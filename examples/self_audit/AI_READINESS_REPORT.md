# AI-Readiness & `llms.txt` Audit Report — llms.txt & AI-Readiness GEO Studio Guides

- **Base URL:** `offline-bundle`
- **AI-Readiness Heuristic Score:** **45 / 100** *(internal heuristic — see methodology note)*
- **Existing `/llms.txt` Present:** `False` | **Spec Valid (`llmstxt.org`):** `False`
- **Pages Extracted:** `3` | **Failed URLs:** `0` | **Skipped URLs:** `0` | **Measured Execution Time:** `1.36 ms`
- **Crawler Policy:** `same_origin_only=True` | `respect_robots_txt=True` | `max_pages=15`

> **Methodology Note:** Documented internal heuristic only (weighted across robots.txt AI-crawler directives, llmstxt.org syntax checks, XML sitemap presence, Schema.org JSON-LD presence, and server-rendered text extractability). Not an official search or AI ranking standard and not a guarantee of AI model indexing, visibility, or citation.

## Score Rubric Breakdown (Internal Heuristic)

| Dimension | Points |
| --- | ---: |
| AI Crawler `robots.txt` Access (max 25) | 25 |
| `llms.txt` Spec Compliance (max 25) | 0 |
| XML Sitemap Coverage (max 15) | 0 |
| Schema.org JSON-LD Coverage (max 15) | 0 |
| Clean Markdown Extractability (max 20) | 20 |

## AI Crawler `robots.txt` Access Matrix

| AI Crawler | Effective Access Status |
| --- | --- |
| `GPTBot` | `ALLOWED` |
| `OAI-SearchBot` | `ALLOWED` |
| `ClaudeBot` | `ALLOWED` |
| `PerplexityBot` | `ALLOWED` |
| `Google-Extended` | `ALLOWED` |
| `CCBot` | `ALLOWED` |
| `Applebot-Extended` | `ALLOWED` |

## Extracted Pages Summary

| URL | Title | Words | RAG Chunks | Schema.org Types |
| --- | --- | ---: | ---: | --- |
| autonomous-agent-affiliate-api-architecture.html | Integrating Affiliate APIs Into Autonomous Agents Safel | 319 | 4 | — |
| coding-agent-browser-persistence.html | Persistent Browser Sessions for Coding Agents: Architec | 304 | 4 | — |
| llms-txt-ci-automation.html | Automating `llms.txt` and RFC-9309 AI-Crawler Audits in | 296 | 3 | — |

## Prioritized Actionable Fixes
- Deploy the generated /llms.txt and /llms-full.txt at site root to expose structured Markdown to AI agents.
- Publish an XML sitemap at /sitemap.xml and declare 'Sitemap:' in robots.txt.
- Add Schema.org JSON-LD markup to 3 of 3 audited page(s).
