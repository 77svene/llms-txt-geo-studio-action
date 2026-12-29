"""Security, RFC-9309 robots compliance, heuristic disclosure, and Apify PPE billing tests."""

from __future__ import annotations

import asyncio
import urllib.request
from typing import Any

import pytest
from llms_txt_geo_studio.actor_cli import run_audit_and_generate
from llms_txt_geo_studio.apify_runtime import (
    BILLING_STATE_KEY,
    EVENT_PAGE_EXTRACTED,
    EVENT_SITE_AUDIT,
    DryRunActorBackend,
    PPEBillingLedger,
    run_with_actor_backend,
    sanitize_cloud_actor_input,
)
from llms_txt_geo_studio.crawler_guard import (
    UnsafeUrlError,
    _connect_pinned_socket,
    _make_pinned_http_connection_cls,
    _SafeRedirectHandler,
    is_url_allowed_by_robots,
    normalize_origin,
    safe_fetch_public_url,
    validate_public_http_url,
)


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _private_resolver(_host: str, _port: int) -> list[str]:
    return ["10.0.0.5"]


def _metadata_resolver(_host: str, _port: int) -> list[str]:
    return ["169.254.169.254"]


def _ipv6_mapped_loopback_resolver(_host: str, _port: int) -> list[str]:
    return ["::ffff:127.0.0.1"]


@pytest.mark.parametrize(
    ("bad_url", "expected_code"),
    [
        ("file:///etc/passwd", "UNSAFE_SCHEME"),
        ("ftp://example.com/file.txt", "UNSAFE_SCHEME"),
        ("javascript:alert(1)", "UNSAFE_SCHEME"),
        ("gopher://127.0.0.1:70/", "UNSAFE_SCHEME"),
        ("http://user:pass@example.com/secret", "URL_CREDENTIALS_DISALLOWED"),
        ("http://localhost:8080/admin", "PRIVATE_OR_RESTRICTED_HOST"),
        ("http://metadata.google.internal/computeMetadata/v1/", "PRIVATE_OR_RESTRICTED_HOST"),
        ("http://127.0.0.1/status", "PRIVATE_OR_RESTRICTED_IP"),
        ("http://169.254.169.254/latest/meta-data/", "PRIVATE_OR_RESTRICTED_IP"),
        ("http://10.1.2.3/internal", "PRIVATE_OR_RESTRICTED_IP"),
        ("http://192.168.1.1/router", "PRIVATE_OR_RESTRICTED_IP"),
        ("http://[::1]/loopback", "PRIVATE_OR_RESTRICTED_IP"),
    ],
)
def test_validate_public_http_url_blocks_unsafe_schemes_hosts_and_ips(bad_url: str, expected_code: str) -> None:
    with pytest.raises(UnsafeUrlError) as exc_info:
        validate_public_http_url(bad_url, resolver=_public_resolver)
    assert exc_info.value.reason_code == expected_code


def test_validate_public_http_url_blocks_dns_rebinding_private_and_metadata_ips() -> None:
    for res_fn in (_private_resolver, _metadata_resolver, _ipv6_mapped_loopback_resolver):
        with pytest.raises(UnsafeUrlError) as exc_info:
            validate_public_http_url("https://rebind.example.org/page", resolver=res_fn)
        assert exc_info.value.reason_code == "PRIVATE_OR_RESTRICTED_IP"


def test_same_origin_enforced_by_default_and_unsafe_redirects_blocked() -> None:
    origin = normalize_origin("https://docs.example.org/start")
    ok = validate_public_http_url("https://docs.example.org/guide", allowed_origin=origin, resolver=_public_resolver)
    assert ok["origin"] == origin

    with pytest.raises(UnsafeUrlError) as exc_info:
        validate_public_http_url("https://other.example.org/guide", allowed_origin=origin, resolver=_public_resolver)
    assert exc_info.value.reason_code == "CROSS_ORIGIN_BLOCKED"

    handler = _SafeRedirectHandler(
        allowed_origin=origin,
        allow_cross_origin=False,
        max_redirects=3,
        resolver=_public_resolver,
    )
    req = urllib.request.Request("https://docs.example.org/start")

    # Redirect to cloud metadata IP must be blocked
    with pytest.raises(UnsafeUrlError) as exc_meta:
        handler.redirect_request(req, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/")
    assert exc_meta.value.reason_code == "UNSAFE_REDIRECT"

    # Redirect to cross-origin host must be blocked by default
    handler2 = _SafeRedirectHandler(
        allowed_origin=origin,
        allow_cross_origin=False,
        max_redirects=3,
        resolver=_public_resolver,
    )
    with pytest.raises(UnsafeUrlError) as exc_xorig:
        handler2.redirect_request(req, None, 302, "Found", {}, "https://evil.example.net/steal")
    assert exc_xorig.value.reason_code == "UNSAFE_REDIRECT"


def test_robots_txt_path_compliance_enforced() -> None:
    robots = (
        "User-agent: *\n"
        "Disallow: /private/\n"
        "Allow: /private/public-doc\n"
        "Disallow: /admin\n"
    )
    assert is_url_allowed_by_robots(robots, "https://site.test/docs/intro")[0] is True
    assert is_url_allowed_by_robots(robots, "https://site.test/private/secret")[0] is False
    assert is_url_allowed_by_robots(robots, "https://site.test/private/public-doc")[0] is True
    assert is_url_allowed_by_robots(robots, "https://site.test/admin/panel")[0] is False


def test_live_crawl_records_robots_skips_and_security_failures_explicitly(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_fetch(url: str, **_kwargs: Any) -> dict[str, Any]:
        if url.endswith("/robots.txt"):
            return {
                "ok": True,
                "url": url,
                "final_url": url,
                "status_code": 200,
                "text": "User-agent: *\nDisallow: /secret/\n",
                "content_type": "text/plain",
                "bytes_read": 34,
                "truncated": False,
                "error_code": None,
                "error_detail": None,
            }
        if url.endswith("/llms.txt"):
            return {
                "ok": False,
                "url": url,
                "final_url": url,
                "status_code": 404,
                "text": "",
                "content_type": "",
                "bytes_read": 0,
                "truncated": False,
                "error_code": "HTTP_404",
                "error_detail": "Not Found",
            }
        if url.endswith("/sitemap.xml"):
            return {
                "ok": False,
                "url": url,
                "final_url": url,
                "status_code": 404,
                "text": "",
                "content_type": "",
                "bytes_read": 0,
                "truncated": False,
                "error_code": "HTTP_404",
                "error_detail": "Not Found",
            }
        if url == "https://site.test/ok":
            return {
                "ok": True,
                "url": url,
                "final_url": url,
                "status_code": 200,
                "text": "<html><head><title>OK</title></head><body><h1>OK</h1><p>" + ("good content " * 25) + "</p></body></html>",
                "content_type": "text/html",
                "bytes_read": 350,
                "truncated": False,
                "error_code": None,
                "error_detail": None,
            }
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 500,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": "HTTP_500",
            "error_detail": "Internal Server Error",
        }

    monkeypatch.setattr("llms_txt_geo_studio.actor_cli.safe_fetch_public_url", fake_fetch)

    res = run_audit_and_generate(
        {
            "base_url": "https://site.test",
            "start_urls": [
                "https://site.test/ok",
                "https://site.test/secret/page",
                "https://site.test/broken",
                "https://other.test/cross-origin",
                "http://169.254.169.254/latest/meta-data/",
            ],
            "max_pages": 10,
        },
        resolver=_public_resolver,
    )
    assert res["crawl_stats"]["pages_succeeded"] == 1
    assert any(s["reason_code"] == "DISALLOWED_BY_ROBOTS_TXT" and "/secret/page" in s["url"] for s in res["skipped_urls"])
    failed_codes = {f["error_code"] for f in res["failed_urls"]}
    assert {"HTTP_500", "CROSS_ORIGIN_BLOCKED", "PRIVATE_OR_RESTRICTED_IP"}.issubset(failed_codes)
    assert res["readiness"]["score_classification"] == "DOCUMENTED_INTERNAL_HEURISTIC_NOT_RANKING_STANDARD"
    assert "internal heuristic" in res["markdown_report"].lower()


def test_apify_ppe_storage_spending_limit_dedup_and_partial_failure() -> None:
    good_html_1 = "<html><head><title>Doc 1</title></head><body><h1>Doc 1</h1><p>" + ("rag markdown text " * 20) + "</p></body></html>"
    good_html_2 = "<html><head><title>Doc 2</title></head><body><h1>Doc 2</h1><p>" + ("clean extraction " * 20) + "</p></body></html>"
    good_html_3 = "<html><head><title>Doc 3</title></head><body><h1>Doc 3</h1><p>" + ("third page text " * 20) + "</p></body></html>"
    empty_html = "<html><head><title>Empty</title></head><body>   </body></html>"

    # Spending limit = $0.007 => allows 1 site-audit ($0.005) + 2 extracted pages ($0.002), must halt BEFORE 3rd page!
    # Also includes a duplicate URL (must be deduplicated) and an empty page (must NOT be billed!).
    backend = DryRunActorBackend(
        actor_input={
            "site_name": "PPE Test Site",
            "base_url": "https://ppe.test",
            "robots_txt": "User-agent: *\nAllow: /\n",
            "pages_html": [
                {"url": "https://ppe.test/doc1", "html": good_html_1},
                {"url": "https://ppe.test/doc1", "html": good_html_1},  # duplicate URL
                {"url": "https://ppe.test/empty", "html": empty_html},  # unbillable empty page
                {"url": "https://ppe.test/doc2", "html": good_html_2},
                {"url": "https://ppe.test/doc3", "html": good_html_3},  # exceeds $0.007 spending cap
            ],
        },
        max_total_charge_usd=0.007,
    )

    out = asyncio.run(
        run_with_actor_backend(
            backend,
            max_total_charge_usd=0.007,
            run_id="test-run-001",
            allow_offline_test_inputs=True,
        )
    )
    billing = out["billing_summary"]

    # Exact charging verification
    assert billing["charged_counts"][EVENT_SITE_AUDIT] == 1
    assert billing["charged_counts"][EVENT_PAGE_EXTRACTED] == 2
    assert billing["total_estimated_charge_usd"] == pytest.approx(0.007, abs=1e-6)
    assert billing["duplicate_prevented_count"] == 1
    assert billing["skipped_unbillable_count"] >= 1
    assert billing["spending_limit_reached"] is True

    # Dataset only receives the 2 cleanly billed pages (never duplicate, never empty, never over-budget)
    assert len(backend.dataset_items) == 2
    assert [it["url"] for it in backend.dataset_items] == ["https://ppe.test/doc1", "https://ppe.test/doc2"]

    # Key-Value Store has all 5 required deliverables
    assert set(["llms.txt", "llms-full.txt", "AI_READINESS_AUDIT", "AI_READINESS_REPORT.md", "BILLING_SUMMARY"]).issubset(
        set(backend.kv_store.keys())
    )
    assert backend.kv_store["llms.txt"].startswith("# PPE Test Site")


def test_apify_ppe_never_charges_when_seed_url_fails_ssrf() -> None:
    backend = DryRunActorBackend(
        actor_input={
            "start_urls": ["http://169.254.169.254/latest/meta-data/"],
            "max_pages": 5,
        },
        max_total_charge_usd=0.05,
    )
    out = asyncio.run(run_with_actor_backend(backend, max_total_charge_usd=0.05, run_id="test-ssrf-002"))
    billing = out["billing_summary"]
    assert billing["total_estimated_charge_usd"] == 0.0
    assert billing["charged_counts"] == {}
    assert len(backend.charge_calls) == 0
    assert len(backend.dataset_items) == 0
    assert out["audit"]["failed_urls"][0]["error_code"] == "PRIVATE_OR_RESTRICTED_IP"


def test_ppe_billing_ledger_idempotency_direct() -> None:
    ledger = PPEBillingLedger(run_id="idem-run", max_total_charge_usd=0.02)
    backend = DryRunActorBackend({}, max_total_charge_usd=0.02)

    r1 = asyncio.run(ledger.charge_event(EVENT_SITE_AUDIT, resource_id="https://a.test", charge_fn=backend.charge))
    r2 = asyncio.run(ledger.charge_event(EVENT_SITE_AUDIT, resource_id="https://a.test", charge_fn=backend.charge))
    assert r1["status"] == "CHARGED"
    assert r2["status"] == "DUPLICATE_PREVENTED"
    assert len(backend.charge_calls) == 1


def test_connection_layer_dns_rebinding_protection_pins_socket_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove the TCP socket connects strictly to the pre-validated public IP with zero second DNS lookup."""
    connect_targets: list[tuple[str, int]] = []

    class _DummySock:
        def settimeout(self, _t: Any) -> None:
            pass

        def bind(self, _addr: Any) -> None:
            pass

        def connect(self, addr: tuple[str, int]) -> None:
            connect_targets.append(addr)
            raise ConnectionRefusedError("stubbed after verifying pinned IP")

        def close(self) -> None:
            pass

    # If urllib/http.client ever tries to call socket.getaddrinfo again (DNS rebinding vector), fail loudly!
    def _forbid_second_dns(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Connection layer performed an unauthorized second DNS lookup (DNS rebinding risk)!")

    monkeypatch.setattr("llms_txt_geo_studio.crawler_guard.socket.socket", lambda *_a, **_k: _DummySock())
    monkeypatch.setattr("socket.getaddrinfo", _forbid_second_dns)

    # First validation resolves via injected resolver -> public IP 93.184.216.34;
    # socket layer MUST connect directly to 93.184.216.34 without calling socket.getaddrinfo!
    res = safe_fetch_public_url(
        "http://rebind-victim.example.org/docs",
        resolver=lambda _h, _p: ["93.184.216.34"],
        timeout=2.0,
    )
    assert res["ok"] is False
    assert connect_targets == [("93.184.216.34", 80)]

    # Direct socket helper MUST also fail-closed if given a private/metadata IP
    with pytest.raises(UnsafeUrlError) as exc_priv:
        _connect_pinned_socket("169.254.169.254", 80, 2.0)
    assert exc_priv.value.reason_code == "DNS_REBINDING_BLOCKED"

    # Connection class MUST fail-closed if host is not in the pinned map
    conn_cls = _make_pinned_http_connection_cls({("allowed.example.org", 80): "93.184.216.34"})
    conn = conn_cls("unpinned.example.org", 80)
    with pytest.raises(UnsafeUrlError) as exc_unpinned:
        conn.connect()
    assert exc_unpinned.value.reason_code == "DNS_REBINDING_BLOCKED"


def test_strict_cloud_input_allowlist_strips_filesystem_and_unsafe_overrides() -> None:
    malicious_input = {
        "start_urls": ["https://llmstxt.org"],
        "max_pages": 9999,
        "html_dir": "/etc",
        "output_dir": "/tmp/pwn",
        "pages_html": [{"url": "https://fake", "html": "<p>injected</p>"}],
        "allow_cross_origin": True,
        "respect_robots_txt": False,
        "user_agent": "EvilSpoofBot/9.9",
        "max_redirects": 99,
        "max_bytes_per_page": 999_999_999,
    }
    clean, rejected = sanitize_cloud_actor_input(malicious_input, allow_offline_test_inputs=False)

    assert clean["max_pages"] == 200
    assert clean["allow_cross_origin"] is False
    assert clean["respect_robots_txt"] is True
    assert clean["max_redirects"] == 5
    assert clean["max_bytes_per_page"] == 2_000_000
    assert "html_dir" not in clean
    assert "output_dir" not in clean
    assert "pages_html" not in clean
    assert "user_agent" not in clean
    assert set(["html_dir", "output_dir", "pages_html", "allow_cross_origin", "respect_robots_txt", "user_agent", "max_redirects", "max_bytes_per_page"]).issubset(
        set(rejected)
    )


def test_persistent_billing_idempotency_recovers_across_interrupted_runs() -> None:
    """Simulate a container migration / interrupted run and verify zero double-charging on resume."""
    good_html_1 = "<html><head><title>Doc 1</title></head><body><h1>Doc 1</h1><p>" + ("alpha content " * 20) + "</p></body></html>"
    good_html_2 = "<html><head><title>Doc 2</title></head><body><h1>Doc 2</h1><p>" + ("beta content " * 20) + "</p></body></html>"

    # Phase 1: Initial run processes & bills site-audit ($0.005) + doc1 ($0.001) = $0.006, persists PPE_BILLING_STATE
    backend_phase1 = DryRunActorBackend(
        actor_input={
            "site_name": "Resume Test",
            "base_url": "https://resume.test",
            "robots_txt": "User-agent: *\nAllow: /\n",
            "pages_html": [{"url": "https://resume.test/doc1", "html": good_html_1}],
        },
        max_total_charge_usd=0.02,
    )
    out1 = asyncio.run(
        run_with_actor_backend(
            backend_phase1,
            max_total_charge_usd=0.02,
            run_id="persist-run-42",
            allow_offline_test_inputs=True,
        )
    )
    assert out1["billing_summary"]["charged_counts"][EVENT_SITE_AUDIT] == 1
    assert out1["billing_summary"]["charged_counts"][EVENT_PAGE_EXTRACTED] == 1
    assert BILLING_STATE_KEY in backend_phase1.kv_store

    # Phase 2: Container restarts/migrates with the SAME KVS (PPE_BILLING_STATE preserved) and full 2-page input
    backend_phase2 = DryRunActorBackend(
        actor_input={
            "site_name": "Resume Test",
            "base_url": "https://resume.test",
            "robots_txt": "User-agent: *\nAllow: /\n",
            "pages_html": [
                {"url": "https://resume.test/doc1", "html": good_html_1},
                {"url": "https://resume.test/doc2", "html": good_html_2},
            ],
        },
        max_total_charge_usd=0.02,
        initial_kv_store={BILLING_STATE_KEY: backend_phase1.kv_store[BILLING_STATE_KEY]},
    )
    out2 = asyncio.run(
        run_with_actor_backend(
            backend_phase2,
            max_total_charge_usd=0.02,
            run_id="different-ephemeral-id-ignored",
            allow_offline_test_inputs=True,
        )
    )
    b2 = out2["billing_summary"]

    # Must resume original run_id, NOT double-charge site-audit or doc1, and ONLY charge & push doc2!
    assert b2["resumed_from_persisted_state"] is True
    assert b2["run_id"] == "persist-run-42"
    assert b2["duplicate_prevented_count"] == 2  # site-audit + doc1 skipped via persisted state
    assert len(backend_phase2.charge_calls) == 1
    assert backend_phase2.charge_calls[0]["event_name"] == EVENT_PAGE_EXTRACTED
    assert len(backend_phase2.dataset_items) == 1
    assert backend_phase2.dataset_items[0]["url"] == "https://resume.test/doc2"
    assert b2["charged_counts"][EVENT_SITE_AUDIT] == 1
    assert b2["charged_counts"][EVENT_PAGE_EXTRACTED] == 2
    assert b2["total_estimated_charge_usd"] == pytest.approx(0.007, abs=1e-6)

