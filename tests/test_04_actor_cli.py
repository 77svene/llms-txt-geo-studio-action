import inspect
import json
from pathlib import Path

from llms_txt_geo_studio.actor_cli import main, run_audit_and_generate


def test_actor_cli_offline_bundle_and_apify_outputs(tmp_path: Path) -> None:
    sig = inspect.signature(main)
    assert sig.parameters["argv"].default is None

    inp_json = tmp_path / "input.json"
    out_dir = tmp_path / "out"
    sample_html = (
        "<html><head><title>Quickstart</title>"
        "<meta name=\"description\" content=\"Start fast.\">"
        "<script type=\"application/ld+json\">{\"@type\":\"TechArticle\"}</script>"
        "</head><body><h1>Quickstart</h1><p>" + ("install run verify " * 12) + "</p></body></html>"
    )
    cfg = {
        "site_name": "Acme Cloud",
        "site_summary": "Developer API platform for cloud workflows.",
        "base_url": "https://acme.test",
        "robots_txt": "User-agent: *\nAllow: /\nSitemap: https://acme.test/sitemap.xml\n",
        "sitemap_xml": "<urlset><url><loc>https://acme.test/docs/start</loc></url></urlset>",
        "existing_llms_txt": None,
        "pages_html": [{"url": "https://acme.test/docs/start", "html": sample_html}],
    }
    inp_json.write_text(json.dumps(cfg), encoding="utf-8")

    rc = main(["--input-json", str(inp_json), "--out-dir", str(out_dir)])
    assert rc == 0
    assert (out_dir / "llms.txt").exists()
    assert (out_dir / "llms-full.txt").exists()
    assert (out_dir / "ai_readiness_audit.json").exists()
    assert (out_dir / "dataset_items.json").exists()
    assert (out_dir / "AI_READINESS_REPORT.md").exists()

    llms_txt = (out_dir / "llms.txt").read_text(encoding="utf-8")
    assert llms_txt.startswith("# Acme Cloud\n\n> Developer API platform")
    assert "- [Quickstart](https://acme.test/docs/start): Start fast." in llms_txt

    md = (out_dir / "AI_READINESS_REPORT.md").read_text(encoding="utf-8")
    assert "| " in md and "---" in md
    assert "{'bot_access':" not in md

    audit = json.loads((out_dir / "ai_readiness_audit.json").read_text(encoding="utf-8"))
    assert 0 <= audit["readiness"]["ai_readiness_score"] <= 100
    assert audit["measured_execution_ms"] >= 0.0

    direct = run_audit_and_generate(cfg)
    assert len(direct["dataset_items"]) == 1
