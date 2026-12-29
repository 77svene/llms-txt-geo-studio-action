"""Component 4: Hardened Standalone Zero-Dependency CLI & Core Audit Pipeline for llms_txt_geo_studio.

Preserves 100% zero-dependency execution (`pip install --no-deps`) while enforcing:
- Public HTTP/HTTPS-only validation & private-network / SSRF / unsafe-redirect blocking
- Same-origin crawl boundaries by default (`allow_cross_origin=False`)
- Strict RFC-9309 `robots.txt` path compliance (`respect_robots_txt=True`)
- Bounded crawling (max pages, max bytes, per-request timeout, wall-clock deadline, max redirects)
- Explicit `failed_urls` and `skipped_urls` reporting
- Clear disclosure that the 0-100 AI-Readiness score is a documented internal heuristic

Apify Cloud SDK storage and Pay-Per-Event charging live in the separate `apify_runtime.py` layer.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from llms_txt_geo_studio.crawler_guard import (
    DEFAULT_USER_AGENT,
    UnsafeUrlError,
    is_url_allowed_by_robots,
    normalize_origin,
    safe_fetch_public_url,
    validate_public_http_url,
)
from llms_txt_geo_studio.html_markdown import extract_page_markdown
from llms_txt_geo_studio.llms_generator import (
    SCORE_METHODOLOGY_DISCLAIMER,
    generate_llms_txt,
    validate_and_score_ai_readiness,
)
from llms_txt_geo_studio.robots_sitemap import audit_robots_txt, parse_sitemap_xml


def _render_report_markdown(
    *,
    site_name: str,
    base_url: str,
    measured_ms: float,
    robots_audit: dict[str, Any],
    readiness: dict[str, Any],
    pages: list[dict[str, Any]],
    crawl_stats: dict[str, Any],
    failed_urls: list[dict[str, Any]],
    skipped_urls: list[dict[str, Any]],
) -> str:
    rubric = readiness.get("rubric_breakdown") or {}
    disclaimer = str(readiness.get("score_disclaimer") or SCORE_METHODOLOGY_DISCLAIMER)
    lines = [
        f"# AI-Readiness & `llms.txt` Audit Report — {site_name}",
        "",
        f"- **Base URL:** `{base_url or 'offline-bundle'}`",
        f"- **AI-Readiness Heuristic Score:** **{readiness.get('ai_readiness_score', 0)} / 100** *(internal heuristic — see methodology note)*",
        f"- **Existing `/llms.txt` Present:** `{readiness.get('llms_txt_present', False)}` | **Spec Valid (`llmstxt.org`):** `{readiness.get('llms_txt_spec_valid', False)}`",
        f"- **Pages Extracted:** `{len(pages)}` | **Failed URLs:** `{len(failed_urls)}` | **Skipped URLs:** `{len(skipped_urls)}` | **Measured Execution Time:** `{measured_ms:.2f} ms`",
        f"- **Crawler Policy:** `same_origin_only={not crawl_stats.get('allow_cross_origin', False)}` | `respect_robots_txt={crawl_stats.get('respect_robots_txt', True)}` | `max_pages={crawl_stats.get('max_pages', 0)}`",
        "",
        f"> **Methodology Note:** {disclaimer}",
        "",
        "## Score Rubric Breakdown (Internal Heuristic)",
        "",
        "| Dimension | Points |",
        "| --- | ---: |",
        f"| AI Crawler `robots.txt` Access (max 25) | {rubric.get('robots_ai_access', 0)} |",
        f"| `llms.txt` Spec Compliance (max 25) | {rubric.get('llms_txt_spec', 0)} |",
        f"| XML Sitemap Coverage (max 15) | {rubric.get('sitemap_coverage', 0)} |",
        f"| Schema.org JSON-LD Coverage (max 15) | {rubric.get('schema_org_structured_data', 0)} |",
        f"| Clean Markdown Extractability (max 20) | {rubric.get('markdown_extractability', 0)} |",
        "",
        "## AI Crawler `robots.txt` Access Matrix",
        "",
        "| AI Crawler | Effective Access Status |",
        "| --- | --- |",
    ]
    for bot, status in (robots_audit.get("bot_access") or {}).items():
        lines.append(f"| `{bot}` | `{status}` |")

    lines.extend([
        "",
        "## Extracted Pages Summary",
        "",
        "| URL | Title | Words | RAG Chunks | Schema.org Types |",
        "| --- | --- | ---: | ---: | --- |",
    ])
    for p in pages[:25]:
        stypes = ", ".join(p.get("schema_org_types") or []) or "—"
        lines.append(
            f"| {p.get('url', '')} | {str(p.get('title', ''))[:55]} | {p.get('word_count', 0)} "
            f"| {len(p.get('rag_chunks') or [])} | {stypes} |"
        )

    if failed_urls:
        lines.extend([
            "",
            "## Failed URLs (Explicit Failure Report — Never Billed)",
            "",
            "| URL | Error Code | Detail |",
            "| --- | --- | --- |",
        ])
        for f in failed_urls[:25]:
            lines.append(f"| {f.get('url', '')} | `{f.get('error_code', '')}` | {str(f.get('error_detail', ''))[:90]} |")

    if skipped_urls:
        lines.extend([
            "",
            "## Skipped URLs (Policy / robots.txt / Budget Guards — Never Billed)",
            "",
            "| URL | Reason Code | Detail |",
            "| --- | --- | --- |",
        ])
        for s in skipped_urls[:25]:
            lines.append(f"| {s.get('url', '')} | `{s.get('reason_code', '')}` | {str(s.get('detail', ''))[:90]} |")

    lines.extend(["", "## Prioritized Actionable Fixes"])
    fixes = readiness.get("actionable_fixes") or []
    if fixes:
        for fx in fixes:
            lines.append(f"- {fx}")
    else:
        lines.append("- No critical AI-readiness gaps detected.")
    lines.append("")
    return "\n".join(lines)


def run_audit_and_generate(
    input_config: dict[str, Any],
    *,
    output_dir: str | None = None,
    before_page_fetch: Callable[[str], bool] | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> dict[str, Any]:
    """Execute hardened end-to-end AI-Readiness audit + spec-compliant llms.txt / llms-full.txt generation."""
    t0 = time.perf_counter()

    base_url = str(input_config.get("base_url") or "").strip()
    start_urls = [str(u).strip() for u in (input_config.get("start_urls") or []) if str(u).strip()]
    if not base_url and start_urls:
        pu = urlparse(start_urls[0])
        base_url = f"{pu.scheme}://{pu.netloc}" if pu.scheme and pu.netloc else start_urls[0]

    site_name = str(input_config.get("site_name") or urlparse(base_url).netloc or "Audited Site").strip()
    site_summary = str(input_config.get("site_summary") or f"Structured Markdown index for {site_name}.").strip()
    max_pages = max(1, min(int(input_config.get("max_pages", 25)), 200))
    chunk_size = int(input_config.get("chunk_size_chars", 800))
    chunk_overlap = int(input_config.get("chunk_overlap_chars", 100))

    allow_cross_origin = bool(input_config.get("allow_cross_origin", False))
    respect_robots_txt = bool(input_config.get("respect_robots_txt", True))
    request_timeout = max(1.0, min(float(input_config.get("request_timeout_seconds", 10.0)), 30.0))
    max_wall_seconds = max(5.0, min(float(input_config.get("max_wall_seconds", 90.0)), 600.0))
    max_bytes_per_page = max(10_000, min(int(input_config.get("max_bytes_per_page", 2_000_000)), 5_000_000))
    max_redirects = max(0, min(int(input_config.get("max_redirects", 5)), 5))
    user_agent = str(input_config.get("user_agent") or DEFAULT_USER_AGENT)

    raw_pages_html: list[dict[str, str]] = list(input_config.get("pages_html") or [])
    html_dir_str = input_config.get("html_dir")
    if not raw_pages_html and html_dir_str:
        hdir = Path(str(html_dir_str))
        for fp in sorted(hdir.glob("*.html"))[:max_pages]:
            rel_url = urljoin(base_url.rstrip("/") + "/", fp.name) if base_url else fp.name
            raw_pages_html.append({"url": rel_url, "html": fp.read_text(encoding="utf-8", errors="replace")})

    robots_txt = input_config.get("robots_txt")
    sitemap_xml = input_config.get("sitemap_xml")
    existing_llms_txt = input_config.get("existing_llms_txt")
    live_fetch_mode = not raw_pages_html and bool(start_urls or base_url)

    failed_urls: list[dict[str, Any]] = []
    skipped_urls: list[dict[str, Any]] = []
    total_bytes_read = 0
    pages_attempted = 0
    deadline_exceeded = False
    budget_halted = False

    allowed_origin: tuple[str, str, int] | None = None
    base_url_valid = False
    if live_fetch_mode and base_url:
        try:
            val = validate_public_http_url(base_url, allow_cross_origin=True, resolver=resolver)
            allowed_origin = val["origin"]
            base_url_valid = True
        except UnsafeUrlError as exc:
            failed_urls.append({
                "url": base_url,
                "stage": "BASE_URL_VALIDATION",
                "error_code": exc.reason_code,
                "error_detail": exc.detail,
            })

    if live_fetch_mode and base_url_valid and allowed_origin is not None:
        if robots_txt is None:
            r_url = urljoin(base_url.rstrip("/") + "/", "robots.txt")
            r_res = safe_fetch_public_url(
                r_url,
                allowed_origin=allowed_origin,
                allow_cross_origin=allow_cross_origin,
                timeout=request_timeout,
                max_bytes=512_000,
                max_redirects=max_redirects,
                user_agent=user_agent,
                resolver=resolver,
            )
            total_bytes_read += int(r_res.get("bytes_read", 0))
            robots_txt = r_res["text"] if r_res["ok"] else ""
        if existing_llms_txt is None:
            l_url = urljoin(base_url.rstrip("/") + "/", "llms.txt")
            l_res = safe_fetch_public_url(
                l_url,
                allowed_origin=allowed_origin,
                allow_cross_origin=allow_cross_origin,
                timeout=request_timeout,
                max_bytes=512_000,
                max_redirects=max_redirects,
                user_agent=user_agent,
                resolver=resolver,
            )
            total_bytes_read += int(l_res.get("bytes_read", 0))
            existing_llms_txt = l_res["text"] if (l_res["ok"] and l_res["text"].strip()) else None

    robots_audit = audit_robots_txt(str(robots_txt or ""))

    sitemap_entries: list[dict[str, Any]] = []
    if sitemap_xml:
        sitemap_entries = parse_sitemap_xml(str(sitemap_xml), max_urls=max_pages * 3)
    elif live_fetch_mode and base_url_valid and allowed_origin is not None:
        candidate_sitemaps = list(robots_audit.get("sitemaps") or []) or [urljoin(base_url.rstrip("/") + "/", "sitemap.xml")]
        for sm_url in candidate_sitemaps[:2]:
            sm_res = safe_fetch_public_url(
                sm_url,
                allowed_origin=allowed_origin,
                allow_cross_origin=allow_cross_origin,
                timeout=request_timeout,
                max_bytes=max_bytes_per_page,
                max_redirects=max_redirects,
                user_agent=user_agent,
                resolver=resolver,
            )
            total_bytes_read += int(sm_res.get("bytes_read", 0))
            if sm_res["ok"] and sm_res["text"].strip():
                parsed_sm = parse_sitemap_xml(sm_res["text"], max_urls=max_pages * 3)
                # Follow up to 2 child sitemaps if sitemapindex
                child_sitemaps = [e["url"] for e in parsed_sm if e.get("kind") == "sitemap"][:2]
                sitemap_entries.extend([e for e in parsed_sm if e.get("kind") == "page"])
                for child_url in child_sitemaps:
                    if len(sitemap_entries) >= max_pages * 3:
                        break
                    ch_res = safe_fetch_public_url(
                        child_url,
                        allowed_origin=allowed_origin,
                        allow_cross_origin=allow_cross_origin,
                        timeout=request_timeout,
                        max_bytes=max_bytes_per_page,
                        max_redirects=max_redirects,
                        user_agent=user_agent,
                        resolver=resolver,
                    )
                    total_bytes_read += int(ch_res.get("bytes_read", 0))
                    if ch_res["ok"] and ch_res["text"].strip():
                        sitemap_entries.extend(
                            [e for e in parse_sitemap_xml(ch_res["text"], max_urls=max_pages * 2) if e.get("kind") == "page"]
                        )
                if sitemap_entries:
                    break

    sitemap_urls = [e["url"] for e in sitemap_entries if e.get("kind") == "page"]
    if not sitemap_urls and robots_audit.get("sitemaps"):
        sitemap_urls = list(robots_audit["sitemaps"])

    if live_fetch_mode:
        # Build deduplicated candidate queue from start_urls + sitemap URLs (or base_url)
        raw_candidates: list[str] = []
        for u in start_urls + [e["url"] for e in sitemap_entries if e.get("kind") == "page"]:
            if u and u not in raw_candidates:
                raw_candidates.append(u)
        if not raw_candidates and base_url:
            raw_candidates.append(base_url)

        for cand_url in raw_candidates:
            if len(raw_pages_html) >= max_pages:
                break
            if (time.perf_counter() - t0) >= max_wall_seconds:
                deadline_exceeded = True
                skipped_urls.append({
                    "url": cand_url,
                    "reason_code": "WALL_CLOCK_DEADLINE_EXCEEDED",
                    "detail": f"Exceeded max_wall_seconds={max_wall_seconds}s.",
                })
                break

            # 1) Fail-closed public HTTP/HTTPS + SSRF + same-origin check BEFORE robots/network
            eff_origin = allowed_origin
            if eff_origin is None and cand_url.startswith(("http://", "https://")):
                eff_origin = normalize_origin(cand_url)
            try:
                validate_public_http_url(
                    cand_url,
                    allowed_origin=eff_origin,
                    allow_cross_origin=allow_cross_origin,
                    resolver=resolver,
                )
            except UnsafeUrlError as exc:
                failed_urls.append({
                    "url": cand_url,
                    "stage": "URL_SECURITY_VALIDATION",
                    "error_code": exc.reason_code,
                    "error_detail": exc.detail,
                })
                continue

            # 2) Strict RFC-9309 robots.txt path check
            if respect_robots_txt and robots_txt:
                allowed_by_robots, rob_reason = is_url_allowed_by_robots(
                    str(robots_txt),
                    cand_url,
                    user_agent=user_agent,
                )
                if not allowed_by_robots:
                    skipped_urls.append({
                        "url": cand_url,
                        "reason_code": "DISALLOWED_BY_ROBOTS_TXT",
                        "detail": rob_reason,
                    })
                    continue

            # 3) Optional spending-limit / budget pre-check hook (used by Apify PPE runtime)
            if before_page_fetch is not None and not before_page_fetch(cand_url):
                budget_halted = True
                skipped_urls.append({
                    "url": cand_url,
                    "reason_code": "SPENDING_LIMIT_REACHED",
                    "detail": "Halted before fetch because customer spending ceiling was reached.",
                })
                break

            pages_attempted += 1
            fetch_res = safe_fetch_public_url(
                cand_url,
                allowed_origin=eff_origin,
                allow_cross_origin=allow_cross_origin,
                timeout=request_timeout,
                max_bytes=max_bytes_per_page,
                max_redirects=max_redirects,
                user_agent=user_agent,
                resolver=resolver,
            )
            total_bytes_read += int(fetch_res.get("bytes_read", 0))
            if fetch_res["ok"]:
                raw_pages_html.append({"url": fetch_res["final_url"], "html": fetch_res["text"]})
            else:
                failed_urls.append({
                    "url": cand_url,
                    "stage": "PAGE_FETCH",
                    "error_code": fetch_res["error_code"],
                    "error_detail": fetch_res["error_detail"],
                    "status_code": fetch_res["status_code"],
                })

    extracted_pages = [
        extract_page_markdown(
            str(item.get("html") or ""),
            url=str(item.get("url") or ""),
            chunk_size_chars=chunk_size,
            chunk_overlap_chars=chunk_overlap,
        )
        for item in raw_pages_html[:max_pages]
    ]

    generated = generate_llms_txt(site_name, site_summary, extracted_pages, base_url=base_url)
    readiness = validate_and_score_ai_readiness(
        robots_audit=robots_audit,
        pages=extracted_pages,
        existing_llms_txt=existing_llms_txt,
        sitemap_urls=sitemap_urls,
    )
    measured_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    crawl_stats = {
        "live_fetch_mode": live_fetch_mode,
        "max_pages": max_pages,
        "allow_cross_origin": allow_cross_origin,
        "respect_robots_txt": respect_robots_txt,
        "request_timeout_seconds": request_timeout,
        "max_wall_seconds": max_wall_seconds,
        "max_bytes_per_page": max_bytes_per_page,
        "max_redirects": max_redirects,
        "pages_attempted": pages_attempted if live_fetch_mode else len(extracted_pages),
        "pages_succeeded": len(extracted_pages),
        "pages_failed": len(failed_urls),
        "pages_skipped": len(skipped_urls),
        "total_bytes_read": total_bytes_read,
        "deadline_exceeded": deadline_exceeded,
        "budget_halted": budget_halted,
    }

    dataset_items = [
        {
            "url": p["url"],
            "title": p["title"],
            "meta_description": p["meta_description"],
            "canonical_url": p["canonical_url"],
            "schema_org_types": p["schema_org_types"],
            "word_count": p["word_count"],
            "rag_chunk_count": len(p["rag_chunks"]),
            "rag_chunks": p["rag_chunks"],
            "markdown": p["markdown"],
            "site_ai_readiness_score": readiness["ai_readiness_score"],
            "score_classification": readiness["score_classification"],
        }
        for p in extracted_pages
    ]

    md_report = _render_report_markdown(
        site_name=site_name,
        base_url=base_url,
        measured_ms=measured_ms,
        robots_audit=robots_audit,
        readiness=readiness,
        pages=extracted_pages,
        crawl_stats=crawl_stats,
        failed_urls=failed_urls,
        skipped_urls=skipped_urls,
    )

    result = {
        "site_name": site_name,
        "base_url": base_url,
        "measured_execution_ms": measured_ms,
        "crawl_stats": crawl_stats,
        "failed_urls": failed_urls,
        "skipped_urls": skipped_urls,
        "robots_audit": robots_audit,
        "sitemap_urls": sitemap_urls,
        "readiness": readiness,
        "generated": generated,
        "dataset_items": dataset_items,
        "markdown_report": md_report,
    }

    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "llms.txt").write_text(generated["llms_txt"], encoding="utf-8")
        (out / "llms-full.txt").write_text(generated["llms_full_txt"], encoding="utf-8")
        (out / "dataset_items.json").write_text(json.dumps(dataset_items, indent=2, ensure_ascii=False), encoding="utf-8")
        (out / "ai_readiness_audit.json").write_text(
            json.dumps(
                {k: v for k, v in result.items() if k != "markdown_report"},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        (out / "AI_READINESS_REPORT.md").write_text(md_report, encoding="utf-8")

    return result


def main(argv: list[str] | None = None) -> int:
    """Standalone zero-dependency CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="HTTP-first llms.txt / llms-full.txt generator, clean RAG Markdown extractor & AI-crawler GEO auditor",
    )
    parser.add_argument("--input-json", help="Path to Apify-compatible JSON input config")
    parser.add_argument("--html-dir", help="Local directory of .html files for offline audit")
    parser.add_argument("--url", action="append", default=[], help="Public HTTP/HTTPS URL(s) to audit & generate llms.txt for")
    parser.add_argument("--site-name", help="Override site name in generated llms.txt")
    parser.add_argument("--site-summary", help="Override summary blockquote in generated llms.txt")
    parser.add_argument("--max-pages", type=int, default=15, help="Maximum pages to fetch/process")
    parser.add_argument("--allow-cross-origin", action="store_true", help="Allow cross-origin URLs/redirects (disabled by default)")
    parser.add_argument("--ignore-robots-txt", action="store_true", help="Disable per-URL robots.txt Disallow enforcement")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request HTTP timeout in seconds (1-30)")
    parser.add_argument("--out-dir", help="Directory to write llms.txt, llms-full.txt, dataset_items.json, audit JSON & MD report")

    args = parser.parse_args(argv)
    cfg: dict[str, Any] = {}

    if args.input_json:
        cfg = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    else:
        apify_input = Path(os.environ.get("APIFY_LOCAL_STORAGE_DIR", "storage")) / "key_value_stores" / "default" / "INPUT.json"
        if apify_input.exists() and not args.url and not args.html_dir:
            cfg = json.loads(apify_input.read_text(encoding="utf-8"))

    if args.url:
        cfg["start_urls"] = list(args.url)
    if args.html_dir:
        cfg["html_dir"] = args.html_dir
    if args.site_name:
        cfg["site_name"] = args.site_name
    if args.site_summary:
        cfg["site_summary"] = args.site_summary
    if args.max_pages:
        cfg.setdefault("max_pages", args.max_pages)
    if args.allow_cross_origin:
        cfg["allow_cross_origin"] = True
    if args.ignore_robots_txt:
        cfg["respect_robots_txt"] = False
    if args.timeout:
        cfg.setdefault("request_timeout_seconds", args.timeout)

    out_dir = args.out_dir
    if not out_dir and os.environ.get("APIFY_LOCAL_STORAGE_DIR"):
        out_dir = str(Path(os.environ["APIFY_LOCAL_STORAGE_DIR"]) / "key_value_stores" / "default")

    try:
        res = run_audit_and_generate(cfg, output_dir=out_dir)
        if not out_dir:
            print(json.dumps({
                "site_name": res["site_name"],
                "ai_readiness_score": res["readiness"]["ai_readiness_score"],
                "score_classification": res["readiness"]["score_classification"],
                "page_count": res["generated"]["page_count"],
                "failed_urls_count": len(res["failed_urls"]),
                "skipped_urls_count": len(res["skipped_urls"]),
                "measured_execution_ms": res["measured_execution_ms"],
            }, indent=2))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
