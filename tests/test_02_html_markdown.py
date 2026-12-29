from llms_txt_geo_studio.html_markdown import extract_page_markdown


def test_extract_page_markdown_metadata_schema_and_rag_chunks() -> None:
    html = """<!doctype html>
    <html><head>
      <title>Acme Docs - API Guide</title>
      <meta name="description" content="REST API reference for Acme.">
      <link rel="canonical" href="https://acme.test/docs/api">
      <script type="application/ld+json">
        {"@context":"https://schema.org","@graph":[{"@type":"WebSite"},{"@type":"TechArticle"}]}
      </script>
      <style>body { color: red; }</style>
    </head><body>
      <nav>Home Pricing Login</nav>
      <main>
        <h1>API Guide</h1>
        <p>Authenticate with bearer tokens to query endpoints reliably.</p>
        <h2>Rate Limits</h2>
        <ul><li>100 requests per minute</li><li>HTTP 429 retry-after supported</li></ul>
      </main>
      <footer>Copyright 2026 Acme</footer>
    </body></html>"""
    res = extract_page_markdown(html, url="https://acme.test/docs/api", chunk_size_chars=80, chunk_overlap_chars=15)
    assert res["title"] == "Acme Docs - API Guide"
    assert res["meta_description"] == "REST API reference for Acme."
    assert res["canonical_url"] == "https://acme.test/docs/api"
    assert res["schema_org_types"] == ["TechArticle", "WebSite"]
    assert "# API Guide" in res["markdown"]
    assert "## Rate Limits" in res["markdown"]
    assert "Home Pricing Login" not in res["markdown"]
    assert "Copyright 2026" not in res["markdown"]
    assert "color: red" not in res["markdown"]
    assert res["word_count"] >= 12
    assert len(res["rag_chunks"]) >= 2
    assert res["rag_chunks"][0]["chunk_index"] == 0
    assert res["rag_chunks"][0]["approx_tokens"] >= 1
