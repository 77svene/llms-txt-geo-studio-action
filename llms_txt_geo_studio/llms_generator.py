"""Component 3: Spec-Compliant llms.txt / llms-full.txt Generator & 0-100 AI-Readiness Scorer.

Completed with human-assisted section-grouping fix over SENTINEL's draft (`attempt-0001`).
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any
from urllib.parse import urlparse

_LINK_RE = re.compile(r"^\s*-\s*\[[^\]]+\]\([^)]+\)", re.MULTILINE)

SCORE_METHODOLOGY_DISCLAIMER = (
    "Documented internal heuristic only (weighted across robots.txt AI-crawler directives, "
    "llmstxt.org syntax checks, XML sitemap presence, Schema.org JSON-LD presence, and "
    "server-rendered text extractability). Not an official search or AI ranking standard and "
    "not a guarantee of AI model indexing, visibility, or citation."
)


def _derive_section(url: str) -> str:
    path = urlparse(url or "").path.strip("/")
    if not path:
        return "General"
    first = path.split("/", 1)[0].replace("-", " ").replace("_", " ").strip()
    return first.title() if first else "General"


def generate_llms_txt(
    site_name: str,
    site_summary: str,
    pages: list[dict[str, Any]],
    *,
    base_url: str = "",
) -> dict[str, Any]:
    """Generate llmstxt.org-compliant `llms.txt` and `llms-full.txt` from extracted page dicts."""
    clean_name = (site_name or "Site").strip()
    clean_summary = (site_summary or f"Public documentation and structured pages for {clean_name}.").strip()

    grouped: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for p in pages:
        sec = _derive_section(str(p.get("url") or base_url))
        grouped.setdefault(sec, []).append(p)

    llms_lines = [f"# {clean_name}", "", f"> {clean_summary}", ""]
    for sec, sec_pages in grouped.items():
        llms_lines.append(f"## {sec}")
        for p in sec_pages:
            title = str(p.get("title") or p.get("url") or "Untitled").strip()
            purl = str(p.get("url") or base_url).strip()
            desc = str(p.get("meta_description") or "").strip()
            if desc:
                llms_lines.append(f"- [{title}]({purl}): {desc}")
            else:
                llms_lines.append(f"- [{title}]({purl})")
        llms_lines.append("")

    full_lines = [f"# {clean_name}", "", f"> {clean_summary}", ""]
    for idx, p in enumerate(pages):
        if idx > 0:
            full_lines.extend(["---", ""])
        title = str(p.get("title") or p.get("url") or "Untitled").strip()
        purl = str(p.get("url") or base_url).strip()
        body = str(p.get("markdown") or "").strip()
        full_lines.extend([f"## {title}", f"Source: {purl}", "", body, ""])

    return {
        "llms_txt": "\n".join(llms_lines).strip() + "\n",
        "llms_full_txt": "\n".join(full_lines).strip() + "\n",
        "page_count": len(pages),
        "section_count": len(grouped),
    }


def validate_and_score_ai_readiness(
    *,
    robots_audit: dict[str, Any],
    pages: list[dict[str, Any]],
    existing_llms_txt: str | None = None,
    sitemap_urls: list[str] | None = None,
) -> dict[str, Any]:
    """Validate llmstxt.org compliance and compute a deterministic 0-100 AI-Readiness / GEO score."""
    fixes: list[str] = []

    bot_access = dict(robots_audit.get("bot_access") or {})
    total_bots = max(1, len(bot_access))
    allowed = sum(1 for st in bot_access.values() if st == "ALLOWED")
    partial = sum(1 for st in bot_access.values() if st == "PARTIALLY_RESTRICTED")
    blocked = [b for b, st in bot_access.items() if st == "DISALLOWED_ROOT"]
    robots_pts = round(25.0 * ((allowed + 0.5 * partial) / total_bots))
    if blocked:
        fixes.append(f"Unblock root access in robots.txt for AI crawlers if AI citation is desired: {', '.join(blocked)}.")

    raw_llms = (existing_llms_txt or "").strip()
    llms_present = bool(raw_llms)
    has_h1 = bool(re.search(r"^#\s+\S+", raw_llms, re.MULTILINE))
    has_quote = bool(re.search(r"^>\s+\S+", raw_llms, re.MULTILINE))
    has_link = bool(_LINK_RE.search(raw_llms))
    llms_valid = llms_present and has_h1 and has_quote and has_link
    if llms_valid:
        llms_pts = 25
    elif llms_present:
        llms_pts = 10
        fixes.append("Update existing /llms.txt to include '# Title', '> Summary', and '- [Link](url)' entries per llmstxt.org.")
    else:
        llms_pts = 0
        fixes.append("Deploy the generated /llms.txt and /llms-full.txt at site root to expose structured Markdown to AI agents.")

    sitemap_pts = 15 if (sitemap_urls and len(sitemap_urls) > 0) else 0
    if sitemap_pts == 0:
        fixes.append("Publish an XML sitemap at /sitemap.xml and declare 'Sitemap:' in robots.txt.")

    n_pages = max(1, len(pages))
    pages_with_schema = sum(1 for p in pages if p.get("schema_org_types"))
    schema_pts = round(15.0 * (pages_with_schema / n_pages)) if pages else 0
    if pages and pages_with_schema < len(pages):
        fixes.append(f"Add Schema.org JSON-LD markup to {len(pages) - pages_with_schema} of {len(pages)} audited page(s).")

    pages_extractable = sum(1 for p in pages if int(p.get("word_count", 0)) >= 20)
    md_pts = round(20.0 * (pages_extractable / n_pages)) if pages else 0
    if pages and pages_extractable < len(pages):
        fixes.append(f"Improve server-rendered HTML text on {len(pages) - pages_extractable} low-content page(s) (<20 extracted words).")

    total_score = max(0, min(100, int(robots_pts + llms_pts + sitemap_pts + schema_pts + md_pts)))
    return {
        "ai_readiness_score": total_score,
        "score_classification": "DOCUMENTED_INTERNAL_HEURISTIC_NOT_RANKING_STANDARD",
        "score_disclaimer": SCORE_METHODOLOGY_DISCLAIMER,
        "llms_txt_present": llms_present,
        "llms_txt_spec_valid": llms_valid,
        "rubric_breakdown": {
            "robots_ai_access": int(robots_pts),
            "llms_txt_spec": int(llms_pts),
            "sitemap_coverage": int(sitemap_pts),
            "schema_org_structured_data": int(schema_pts),
            "markdown_extractability": int(md_pts),
        },
        "actionable_fixes": fixes,
    }
