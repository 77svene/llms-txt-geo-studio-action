"""Tests for llms.txt (llmstxt.org) & RFC 9116 security.txt conformance validator + SARIF 2.1.0 export."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from llms_txt_geo_studio.conformance_validator import (
    audit_ai_trust_bundle,
    build_sarif_report,
    main,
    validate_llms_txt,
    validate_security_txt,
)


def test_valid_llms_txt_passes_with_zero_errors(tmp_path: Path) -> None:
    (tmp_path / "guide.md").write_text("# Guide\n", encoding="utf-8")
    content = (
        "# Acme Docs\n\n"
        "> Concise machine-readable documentation index.\n\n"
        "## Guides\n"
        "- [Getting Started](guide.md): Quickstart guide\n"
        "- [API Reference](https://docs.example.com/api): REST endpoints\n"
    )
    res = validate_llms_txt(content, base_dir=tmp_path)
    assert res["passed"] is True
    assert res["error_count"] == 0
    assert res["warning_count"] == 0
    assert res["metrics"]["link_count"] == 2
    assert res["metrics"]["broken_local_links"] == 0


def test_llms_txt_catches_missing_h1_unsafe_scheme_and_path_traversal(tmp_path: Path) -> None:
    content = (
        "Not an H1 heading\n\n"
        "- [Evil](javascript:alert(1))\n"
        "- [Escape](../../etc/passwd)\n"
        "- [Missing](does-not-exist.md)\n"
    )
    res = validate_llms_txt(content, base_dir=tmp_path)
    assert res["passed"] is False
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert {"LLMS002", "LLMS009", "LLMS011", "LLMS012"} <= rule_ids


def test_rfc9116_security_txt_valid_and_pgp_clearsigned() -> None:
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    valid = (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n\n"
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-06-30T23:59:59Z\n"
        "Canonical: https://example.com/.well-known/security.txt\n"
        "-----BEGIN PGP SIGNATURE-----\n"
        "iQIzBAEBCgAdFiEE...\n"
        "-----END PGP SIGNATURE-----\n"
    )
    res = validate_security_txt(valid, now_utc=now, require_present=True)
    assert res["passed"] is True
    assert res["error_count"] == 0
    assert res["warning_count"] == 0


def test_rfc9116_security_txt_rejects_expired_and_invalid_contact_and_http_canonical() -> None:
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    bad = (
        "Contact: security@example.com\n"
        "Expires: 2025-01-01T00:00:00Z\n"
        "Canonical: http://example.com/.well-known/security.txt\n"
    )
    res = validate_security_txt(bad, now_utc=now, require_present=True)
    assert res["passed"] is False
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert {"SEC004", "SEC007", "SEC010"} <= rule_ids


def test_missing_security_txt_optional_vs_required() -> None:
    opt = validate_security_txt(None, require_present=False)
    assert opt["passed"] is True
    assert opt["warning_count"] == 1

    req = validate_security_txt(None, require_present=True)
    assert req["passed"] is False
    assert req["error_count"] == 1


def test_audit_bundle_writes_sarif_2_1_0_and_cli_exit_codes(tmp_path: Path) -> None:
    llms = tmp_path / "llms.txt"
    llms.write_text("# Good Site\n\n> Summary\n\n## Docs\n- [Home](https://example.com)\n", encoding="utf-8")
    sec = tmp_path / "security.txt"
    sec.write_text("Contact: https://example.com/security\nExpires: 2027-06-01T00:00:00Z\n", encoding="utf-8")
    out_json = tmp_path / "conformance.json"
    out_sarif = tmp_path / "conformance.sarif"

    rc = main(
        [
            "--llms-txt",
            str(llms),
            "--security-txt",
            str(sec),
            "--require-security-txt",
            "--json-out",
            str(out_json),
            "--sarif-out",
            str(out_sarif),
        ]
    )
    assert rc == 0
    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []

    # Verify failing exit code when security.txt is expired
    sec.write_text("Contact: mailto:sec@example.com\nExpires: 2020-01-01T00:00:00Z\n", encoding="utf-8")
    rc_fail = main(["--llms-txt", str(llms), "--security-txt", str(sec), "--require-security-txt"])
    assert rc_fail == 1

    # Also verify SARIF builder directly
    res = audit_ai_trust_bundle(llms_txt_path=llms, security_txt_path=sec, require_security_txt=True)
    sarif_fail = build_sarif_report(llms_result=res["llms_txt"], security_result=res["security_txt"])
    assert sarif_fail["runs"][0]["results"][0]["ruleId"] == "SEC007"
