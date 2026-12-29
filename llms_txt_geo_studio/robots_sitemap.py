"""Component 1: RFC-9309 robots.txt AI-Crawler Auditor & XML Sitemap Parser.

Core structure authored autonomously by SENTINEL (`5242b25`), with release-QA hardening for
wildcard `*` inheritance, empty `robots.txt` handling, and namespace-agnostic `<sitemapindex>`/`<urlset>` XML.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

AI_CRAWLERS: tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
)


def _evaluate_rules(allows: list[str], disallows: list[str]) -> str:
    non_empty_disallows = [d for d in disallows if d]
    if "/" in non_empty_disallows and "/" not in allows:
        return "DISALLOWED_ROOT"
    if non_empty_disallows:
        return "PARTIALLY_RESTRICTED"
    return "ALLOWED"


def audit_robots_txt(robots_text: str) -> dict[str, Any]:
    """Parse RFC-9309 robots.txt text and audit access for major AI crawlers."""
    has_robots = bool((robots_text or "").strip())
    if not has_robots:
        return {
            "sitemaps": [],
            "bot_access": {bot: "ALLOWED" for bot in AI_CRAWLERS},
            "allowed_bots_count": len(AI_CRAWLERS),
            "blocked_bots_count": 0,
            "has_robots_txt": False,
        }

    sitemaps: list[str] = []
    seen_sitemaps: set[str] = set()
    rules_by_agent: dict[str, dict[str, list[str]]] = {}
    current_agents: list[str] = []
    saw_rule_since_agent = False

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        directive = key.strip().lower()
        value = val.strip()

        if directive == "sitemap":
            if value and value not in seen_sitemaps:
                seen_sitemaps.add(value)
                sitemaps.append(value)
        elif directive == "user-agent":
            agent_key = value.lower()
            if saw_rule_since_agent:
                current_agents = [agent_key]
                saw_rule_since_agent = False
            else:
                current_agents.append(agent_key)
            rules_by_agent.setdefault(agent_key, {"allow": [], "disallow": []})
        elif directive in ("allow", "disallow") and current_agents:
            saw_rule_since_agent = True
            for ag in current_agents:
                rules_by_agent.setdefault(ag, {"allow": [], "disallow": []})[directive].append(value)

    wildcard_rules = rules_by_agent.get("*")
    bot_access: dict[str, str] = {}
    for bot in AI_CRAWLERS:
        specific = rules_by_agent.get(bot.lower())
        effective = specific if specific is not None else wildcard_rules
        if effective is None:
            bot_access[bot] = "ALLOWED"
        else:
            bot_access[bot] = _evaluate_rules(effective["allow"], effective["disallow"])

    return {
        "sitemaps": sitemaps,
        "bot_access": bot_access,
        "allowed_bots_count": sum(1 for st in bot_access.values() if st == "ALLOWED"),
        "blocked_bots_count": sum(1 for st in bot_access.values() if st == "DISALLOWED_ROOT"),
        "has_robots_txt": True,
    }


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def parse_sitemap_xml(xml_text: str, *, max_urls: int = 500) -> list[dict[str, Any]]:
    """Parse XML <urlset> or <sitemapindex> (namespace-agnostic) up to `max_urls` deduplicated entries."""
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        return []

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for elem in root.iter():
        ltag = _local_tag(elem.tag)
        if ltag not in ("url", "sitemap"):
            continue
        loc_text: str | None = None
        lastmod_text: str | None = None
        for child in elem:
            ctag = _local_tag(child.tag)
            if ctag == "loc" and child.text and child.text.strip():
                loc_text = child.text.strip()
            elif ctag == "lastmod" and child.text and child.text.strip():
                lastmod_text = child.text.strip()
        if loc_text and loc_text not in seen:
            seen.add(loc_text)
            entries.append({
                "url": loc_text,
                "lastmod": lastmod_text,
                "kind": "sitemap" if ltag == "sitemap" else "page",
            })
            if len(entries) >= max_urls:
                break
    return entries
