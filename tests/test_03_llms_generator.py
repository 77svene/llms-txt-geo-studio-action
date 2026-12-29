from llms_txt_geo_studio.llms_generator import generate_llms_txt, validate_and_score_ai_readiness


def test_generate_llms_txt_and_ai_readiness_scoring() -> None:
    pages = [
        {
            "url": "https://acme.test/docs/api",
            "title": "API Guide",
            "meta_description": "REST API reference.",
            "schema_org_types": ["TechArticle"],
            "markdown": "# API Guide\n\n" + "word " * 30,
            "word_count": 32,
        },
        {
            "url": "https://acme.test/pricing",
            "title": "Pricing",
            "meta_description": "Transparent monthly tiers.",
            "schema_org_types": [],
            "markdown": "# Pricing\n\n" + "tier " * 25,
            "word_count": 26,
        },
    ]
    gen = generate_llms_txt("Acme Cloud", "Developer API platform.", pages, base_url="https://acme.test")
    assert gen["llms_txt"].startswith("# Acme Cloud\n\n> Developer API platform.")
    assert "- [API Guide](https://acme.test/docs/api): REST API reference." in gen["llms_txt"]
    assert "## Docs" in gen["llms_txt"]
    assert "Source: https://acme.test/docs/api" in gen["llms_full_txt"]
    assert gen["page_count"] == 2

    robots_audit = {
        "bot_access": {"GPTBot": "ALLOWED", "ClaudeBot": "ALLOWED", "PerplexityBot": "DISALLOWED_ROOT"},
        "allowed_bots_count": 2,
        "blocked_bots_count": 1,
        "has_robots_txt": True,
    }
    scored_missing = validate_and_score_ai_readiness(
        robots_audit=robots_audit,
        pages=pages,
        existing_llms_txt=None,
        sitemap_urls=["https://acme.test/sitemap.xml"],
    )
    assert 0 <= scored_missing["ai_readiness_score"] <= 100
    assert scored_missing["llms_txt_present"] is False
    assert scored_missing["llms_txt_spec_valid"] is False
    assert len(scored_missing["actionable_fixes"]) >= 2

    scored_valid = validate_and_score_ai_readiness(
        robots_audit=robots_audit,
        pages=pages,
        existing_llms_txt=gen["llms_txt"],
        sitemap_urls=["https://acme.test/sitemap.xml"],
    )
    assert scored_valid["llms_txt_spec_valid"] is True
    assert scored_valid["ai_readiness_score"] == scored_missing["ai_readiness_score"] + 25
