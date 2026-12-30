"""Zero-dependency `llms.txt` (llmstxt.org) & `security.txt` (RFC 9116) Conformance Validator.

Validates:
- `llms.txt` structure (single top-level H1, summary blockquote, H2 sections, non-empty labels,
  duplicate targets, unsafe URI schemes, malformed URLs, path traversal, broken local links).
- RFC 9116 `security.txt` (mandatory `Contact:` URI schemes, mandatory single RFC 3339 `Expires:`
  with freshness check, `https://` `Canonical:`, PGP clearsigned envelopes).
- Exports deterministic JSON and SARIF 2.1.0 for GitHub Code Scanning CI workflows.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

H1_RE = re.compile(r"^#\s+(.+)$", re.MULTILINE)
BLOCKQUOTE_RE = re.compile(r"^>\s+(.+)$", re.MULTILINE)
H2_RE = re.compile(r"^##\s+(.+)$", re.MULTILINE)
MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
RFC9116_FIELD_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\s*:\s*(.*)$")
VALID_CONTACT_SCHEMES = ("mailto:", "https://", "tel:")


def validate_llms_txt(
    content: str,
    *,
    source_label: str = "llms.txt",
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate an llms.txt document against the llmstxt.org specification."""
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()
    stripped = content.strip()

    if not stripped:
        findings.append(
            {
                "rule_id": "LLMS001",
                "level": "error",
                "message": "llms.txt file is empty.",
                "line": 1,
                "file": source_label,
            }
        )
        return {
            "artifact": source_label,
            "passed": False,
            "error_count": 1,
            "warning_count": 0,
            "metrics": {"h1_count": 0, "h2_count": 0, "link_count": 0, "word_count": 0},
            "findings": findings,
        }

    first_non_empty_idx = next((i for i, ln in enumerate(lines, 1) if ln.strip()), 1)
    first_line = lines[first_non_empty_idx - 1].strip()
    h1_matches = list(H1_RE.finditer(content))
    if not first_line.startswith("# "):
        findings.append(
            {
                "rule_id": "LLMS002",
                "level": "error",
                "message": "First non-empty line must be an H1 Markdown heading (`# Site Name`) per llmstxt.org.",
                "line": first_non_empty_idx,
                "file": source_label,
            }
        )
    if len(h1_matches) > 1:
        findings.append(
            {
                "rule_id": "LLMS003",
                "level": "warning",
                "message": f"Multiple H1 headings found ({len(h1_matches)}); llmstxt.org specifies a single top-level H1.",
                "line": content[: h1_matches[1].start()].count("\n") + 1,
                "file": source_label,
            }
        )

    if not BLOCKQUOTE_RE.search(content):
        findings.append(
            {
                "rule_id": "LLMS004",
                "level": "warning",
                "message": "Missing summary blockquote (`> concise site description`) recommended by llmstxt.org.",
                "line": min(len(lines), first_non_empty_idx + 1),
                "file": source_label,
            }
        )

    h2_matches = list(H2_RE.finditer(content))
    if not h2_matches:
        findings.append(
            {
                "rule_id": "LLMS005",
                "level": "warning",
                "message": "No H2 section headings (`## Section`) found to organize linked resources.",
                "line": 1,
                "file": source_label,
            }
        )

    links = list(MD_LINK_RE.finditer(content))
    if not links:
        findings.append(
            {
                "rule_id": "LLMS006",
                "level": "error",
                "message": "No Markdown links found; llms.txt must link to machine-readable documentation or pages.",
                "line": 1,
                "file": source_label,
            }
        )

    seen_urls: set[str] = set()
    broken_local = 0
    for m in links:
        line_no = content[: m.start()].count("\n") + 1
        label = m.group(1).strip()
        target = m.group(2).strip()
        if not label:
            findings.append(
                {
                    "rule_id": "LLMS007",
                    "level": "warning",
                    "message": f"Empty link label for target `{target}`.",
                    "line": line_no,
                    "file": source_label,
                }
            )
        if target in seen_urls:
            findings.append(
                {
                    "rule_id": "LLMS008",
                    "level": "warning",
                    "message": f"Duplicate link target `{target}` increases token overhead.",
                    "line": line_no,
                    "file": source_label,
                }
            )
        seen_urls.add(target)

        parsed = urlparse(target)
        if parsed.scheme in ("javascript", "data", "file"):
            findings.append(
                {
                    "rule_id": "LLMS009",
                    "level": "error",
                    "message": f"Unsafe URI scheme `{parsed.scheme}:` in link `{target}`.",
                    "line": line_no,
                    "file": source_label,
                }
            )
        elif parsed.scheme in ("http", "https"):
            if not parsed.netloc:
                findings.append(
                    {
                        "rule_id": "LLMS010",
                        "level": "error",
                        "message": f"Malformed absolute URL `{target}` missing host.",
                        "line": line_no,
                        "file": source_label,
                    }
                )
        elif base_dir is not None and not target.startswith("#"):
            rel_clean = target.split("#", 1)[0].split("?", 1)[0]
            candidate = (base_dir / rel_clean).resolve()
            try:
                candidate.relative_to(base_dir.resolve())
            except ValueError:
                findings.append(
                    {
                        "rule_id": "LLMS011",
                        "level": "error",
                        "message": f"Relative link `{target}` escapes output directory.",
                        "line": line_no,
                        "file": source_label,
                    }
                )
                continue
            if not candidate.exists():
                broken_local += 1
                findings.append(
                    {
                        "rule_id": "LLMS012",
                        "level": "warning",
                        "message": f"Relative link target `{target}` not found under `{base_dir.name}`.",
                        "line": line_no,
                        "file": source_label,
                    }
                )

    errors = sum(1 for f in findings if f["level"] == "error")
    warnings = sum(1 for f in findings if f["level"] == "warning")
    return {
        "artifact": source_label,
        "passed": errors == 0,
        "error_count": errors,
        "warning_count": warnings,
        "metrics": {
            "h1_count": len(h1_matches),
            "h2_count": len(h2_matches),
            "link_count": len(links),
            "unique_link_count": len(seen_urls),
            "broken_local_links": broken_local,
            "word_count": len(content.split()),
        },
        "findings": findings,
    }


def validate_security_txt(
    content: str | None,
    *,
    source_label: str = ".well-known/security.txt",
    now_utc: datetime | None = None,
    require_present: bool = False,
) -> dict[str, Any]:
    """Validate an RFC 9116 security.txt file (Contact, Expires freshness, Canonical HTTPS, syntax)."""
    now = now_utc or datetime.now(UTC)
    findings: list[dict[str, Any]] = []

    if content is None:
        findings.append(
            {
                "rule_id": "SEC001",
                "level": "error" if require_present else "warning",
                "message": "No RFC 9116 security.txt found (recommended at /.well-known/security.txt).",
                "line": 1,
                "file": source_label,
            }
        )
        return {
            "artifact": source_label,
            "present": False,
            "passed": not require_present,
            "error_count": 1 if require_present else 0,
            "warning_count": 0 if require_present else 1,
            "fields": {},
            "findings": findings,
        }

    fields: dict[str, list[tuple[int, str]]] = {}
    in_pgp_sig = False
    for idx, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if line.startswith("-----BEGIN PGP SIGNED MESSAGE"):
            continue
        if line.startswith("-----BEGIN PGP SIGNATURE"):
            in_pgp_sig = True
            continue
        if line.startswith("-----END PGP SIGNATURE"):
            in_pgp_sig = False
            continue
        if in_pgp_sig or not line or line.startswith("#") or line.startswith("Hash:"):
            continue
        m = RFC9116_FIELD_RE.match(line)
        if not m:
            findings.append(
                {
                    "rule_id": "SEC002",
                    "level": "error",
                    "message": f"Invalid RFC 9116 syntax on line {idx}: expected `Field: value`.",
                    "line": idx,
                    "file": source_label,
                }
            )
            continue
        fields.setdefault(m.group(1), []).append((idx, m.group(2).strip()))

    contacts = fields.get("Contact", [])
    if not contacts:
        findings.append(
            {
                "rule_id": "SEC003",
                "level": "error",
                "message": "Missing mandatory RFC 9116 `Contact:` field.",
                "line": 1,
                "file": source_label,
            }
        )
    else:
        for ln, val in contacts:
            if not val.lower().startswith(VALID_CONTACT_SCHEMES):
                findings.append(
                    {
                        "rule_id": "SEC004",
                        "level": "error",
                        "message": f"RFC 9116 `Contact:` URI must use `mailto:`, `https://`, or `tel:` (got `{val}`).",
                        "line": ln,
                        "file": source_label,
                    }
                )

    expires = fields.get("Expires", [])
    if not expires:
        findings.append(
            {
                "rule_id": "SEC005",
                "level": "error",
                "message": "Missing mandatory RFC 9116 `Expires:` timestamp field.",
                "line": 1,
                "file": source_label,
            }
        )
    else:
        if len(expires) > 1:
            findings.append(
                {
                    "rule_id": "SEC006",
                    "level": "error",
                    "message": f"RFC 9116 allows at most one `Expires:` field (found {len(expires)}).",
                    "line": expires[1][0],
                    "file": source_label,
                }
            )
        ln, exp_raw = expires[0]
        try:
            exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                raise ValueError("missing timezone offset")
            if exp_dt <= now:
                findings.append(
                    {
                        "rule_id": "SEC007",
                        "level": "error",
                        "message": f"RFC 9116 `Expires:` timestamp `{exp_raw}` is expired.",
                        "line": ln,
                        "file": source_label,
                    }
                )
            elif exp_dt - now > timedelta(days=366):
                findings.append(
                    {
                        "rule_id": "SEC008",
                        "level": "warning",
                        "message": f"RFC 9116 recommends `Expires:` within 1 year (got `{exp_raw}`).",
                        "line": ln,
                        "file": source_label,
                    }
                )
        except ValueError:
            findings.append(
                {
                    "rule_id": "SEC009",
                    "level": "error",
                    "message": f"Invalid RFC 3339 `Expires:` timestamp `{exp_raw}` (must include timezone, e.g. Z).",
                    "line": ln,
                    "file": source_label,
                }
            )

    for ln, val in fields.get("Canonical", []):
        if not val.lower().startswith("https://"):
            findings.append(
                {
                    "rule_id": "SEC010",
                    "level": "error",
                    "message": f"RFC 9116 `Canonical:` URL must use `https://` (got `{val}`).",
                    "line": ln,
                    "file": source_label,
                }
            )

    errors = sum(1 for f in findings if f["level"] == "error")
    warnings = sum(1 for f in findings if f["level"] == "warning")
    return {
        "artifact": source_label,
        "present": True,
        "passed": errors == 0,
        "error_count": errors,
        "warning_count": warnings,
        "fields": {k: [v for _, v in vals] for k, vals in fields.items()},
        "findings": findings,
    }


def build_sarif_report(
    *,
    llms_result: dict[str, Any],
    security_result: dict[str, Any] | None = None,
    tool_version: str = "1.1.0",
) -> dict[str, Any]:
    """Export findings as SARIF 2.1.0 compatible with GitHub Code Scanning."""
    all_findings = list(llms_result.get("findings") or [])
    if security_result:
        all_findings.extend(list(security_result.get("findings") or []))
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llms-txt-geo-studio-conformance",
                        "version": tool_version,
                        "informationUri": "https://github.com/77svene/llms-txt-geo-studio-action",
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["level"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": str(f.get("file") or "llms.txt")},
                                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                                }
                            }
                        ],
                    }
                    for f in all_findings
                ],
            }
        ],
    }


def audit_ai_trust_bundle(
    *,
    llms_txt_path: Path,
    security_txt_path: Path | None = None,
    link_base_dir: Path | None = None,
    require_security_txt: bool = False,
    out_json_path: Path | None = None,
    out_sarif_path: Path | None = None,
) -> dict[str, Any]:
    """Run combined llms.txt + RFC 9116 security.txt conformance check and export JSON + SARIF."""
    llms_content = llms_txt_path.read_text(encoding="utf-8", errors="replace") if llms_txt_path.exists() else ""
    llms_res = validate_llms_txt(
        llms_content,
        source_label=llms_txt_path.name,
        base_dir=link_base_dir if link_base_dir is not None else llms_txt_path.parent,
    )

    sec_content: str | None = None
    sec_label = ".well-known/security.txt"
    if security_txt_path is not None:
        sec_label = security_txt_path.name
        if security_txt_path.exists():
            sec_content = security_txt_path.read_text(encoding="utf-8", errors="replace")
    sec_res = validate_security_txt(sec_content, source_label=sec_label, require_present=require_security_txt)

    sarif = build_sarif_report(llms_result=llms_res, security_result=sec_res)
    summary = {
        "audited_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "overall_passed": bool(llms_res["passed"] and sec_res["passed"]),
        "total_errors": int(llms_res["error_count"] + sec_res["error_count"]),
        "total_warnings": int(llms_res["warning_count"] + sec_res["warning_count"]),
        "llms_txt": llms_res,
        "security_txt": sec_res,
    }
    if out_json_path is not None:
        out_json_path.parent.mkdir(parents=True, exist_ok=True)
        out_json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        summary["report_json_path"] = str(out_json_path)
    if out_sarif_path is not None:
        out_sarif_path.parent.mkdir(parents=True, exist_ok=True)
        out_sarif_path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
        summary["sarif_path"] = str(out_sarif_path)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llms-txt-geo-validate",
        description="Validate llms.txt (llmstxt.org) and RFC 9116 security.txt with JSON & SARIF 2.1.0 output.",
    )
    parser.add_argument("--llms-txt", required=True, type=Path, help="Path to llms.txt file to validate.")
    parser.add_argument("--security-txt", type=Path, default=None, help="Optional path to .well-known/security.txt.")
    parser.add_argument("--link-base-dir", type=Path, default=None, help="Optional base directory for relative links.")
    parser.add_argument("--require-security-txt", action="store_true", help="Fail with error if security.txt is missing.")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON conformance report to path.")
    parser.add_argument("--sarif-out", type=Path, default=None, help="Write SARIF 2.1.0 report to path.")
    args = parser.parse_args(argv)

    result = audit_ai_trust_bundle(
        llms_txt_path=args.llms_txt,
        security_txt_path=args.security_txt,
        link_base_dir=args.link_base_dir,
        require_security_txt=args.require_security_txt,
        out_json_path=args.json_out,
        out_sarif_path=args.sarif_out,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
