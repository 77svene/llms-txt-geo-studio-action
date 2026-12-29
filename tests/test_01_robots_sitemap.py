from llms_txt_geo_studio.robots_sitemap import audit_robots_txt, parse_sitemap_xml


def test_audit_robots_txt_and_parse_sitemap_xml() -> None:
    robots = """
    # Comment
    User-agent: *
    Allow: /
    Disallow: /admin/

    User-agent: GPTBot
    Disallow: /

    User-agent: ClaudeBot
    Allow: /

    Sitemap: https://example.com/sitemap.xml
    """
    res = audit_robots_txt(robots)
    assert res["has_robots_txt"] is True
    assert res["sitemaps"] == ["https://example.com/sitemap.xml"]
    assert res["bot_access"]["GPTBot"] == "DISALLOWED_ROOT"
    assert res["bot_access"]["ClaudeBot"] == "ALLOWED"
    assert res["bot_access"]["PerplexityBot"] == "PARTIALLY_RESTRICTED"
    assert res["blocked_bots_count"] == 1
    assert res["allowed_bots_count"] >= 1

    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://example.com/</loc><lastmod>2026-12-01</lastmod></url>
      <url><loc>https://example.com/docs</loc></url>
      <url><loc>https://example.com/docs</loc></url>
    </urlset>"""
    entries = parse_sitemap_xml(xml)
    assert len(entries) == 2
    assert entries[0] == {"url": "https://example.com/", "lastmod": "2026-12-01", "kind": "page"}
    assert entries[1]["url"] == "https://example.com/docs"
    assert parse_sitemap_xml("not xml") == []
