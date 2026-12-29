"""Component 5: Hardened Public HTTP/HTTPS Crawler Guard & RFC-9309 Path Compliance.

Fail-closed network safety layer for `llms_txt_geo_studio` using Python 3.12 stdlib only:
- Public `http://` and `https://` scheme validation only (rejects `file://`, `ftp://`, `data://`, etc.)
- DNS resolution + private/loopback/link-local/cloud-metadata/CGNAT/reserved IPv4 & IPv6 blocking
- Connection-layer DNS rebinding protection: pins the TCP socket strictly to the pre-validated
  public IP (zero second DNS lookup on connect) while preserving HTTP Host and TLS SNI/cert verification
- Safe redirect handler re-validating and re-pinning every redirect hop
- Same-origin boundary enforcement by default (`allow_cross_origin=False`)
- Per-URL RFC-9309 `robots.txt` path `Allow`/`Disallow` compliance
- Bounded response size, timeouts, redirect limits, and explicit failure reason codes
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

DEFAULT_USER_AGENT = "llms-txt-geo-studio/0.2.1 (+https://apify.com; respectful public AI-readiness auditor)"

_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa")
_BLOCKED_EXACT_HOSTS = {"localhost", "ip6-localhost", "ip6-loopback", "metadata.google.internal"}


class UnsafeUrlError(ValueError):
    """Raised when a URL fails public HTTP/HTTPS, SSRF, same-origin, or redirect safety checks."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


def normalize_origin(url: str) -> tuple[str, str, int]:
    """Return canonical `(scheme, hostname_lower, port)` for an HTTP/HTTPS URL."""
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.port is not None:
        port = int(parsed.port)
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = 0
    return (scheme, host, port)


def _is_ip_public(ip_str: str) -> tuple[bool, str]:
    """Fail-closed check ensuring an IP address is strictly globally routable."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False, f"Unparseable IP address: {ip_str}"

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False, f"Non-public IP blocked ({ip})"
    return True, str(ip)


def _default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(str(sockaddr[0]))
    return ips


def validate_public_http_url(
    url: str,
    *,
    allowed_origin: tuple[str, str, int] | None = None,
    allow_cross_origin: bool = False,
    allow_http_to_https_upgrade: bool = True,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> dict[str, Any]:
    """Validate that `url` is a safe public HTTP/HTTPS target.

    Raises `UnsafeUrlError` on any scheme, credential, hostname, origin, DNS, or private-IP violation.
    """
    raw = (url or "").strip()
    if not raw:
        raise UnsafeUrlError("EMPTY_URL", "URL must not be empty.")

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UnsafeUrlError("UNSAFE_SCHEME", f"Only http/https URLs are permitted; got '{scheme or 'none'}'.")

    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("URL_CREDENTIALS_DISALLOWED", "Embedded URL credentials are not permitted.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeUrlError("MISSING_HOST", "URL is missing a valid hostname.")

    if host in _BLOCKED_EXACT_HOSTS or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        raise UnsafeUrlError("PRIVATE_OR_RESTRICTED_HOST", f"Blocked local/internal hostname: '{host}'.")

    origin = normalize_origin(raw)

    # Direct IP literal check before origin/DNS so private/metadata IPs are always reported as SSRF blocks
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        ok_ip, msg = _is_ip_public(host)
        if not ok_ip:
            raise UnsafeUrlError("PRIVATE_OR_RESTRICTED_IP", msg)
        resolved_ips = [msg]
    else:
        resolved_ips = []

    if allowed_origin is not None and not allow_cross_origin:
        same_exact = origin == allowed_origin
        same_host_https_upgrade = (
            allow_http_to_https_upgrade
            and allowed_origin[0] == "http"
            and origin[0] == "https"
            and allowed_origin[1] == origin[1]
            and allowed_origin[2] == 80
            and origin[2] == 443
        )
        if not (same_exact or same_host_https_upgrade):
            raise UnsafeUrlError(
                "CROSS_ORIGIN_BLOCKED",
                f"URL origin {origin[0]}://{origin[1]}:{origin[2]} is outside allowed origin "
                f"{allowed_origin[0]}://{allowed_origin[1]}:{allowed_origin[2]}.",
            )

    if not is_ip_literal:
        resolve_fn = resolver or _default_dns_resolver
        try:
            resolved_ips = resolve_fn(host, origin[2])
        except Exception as exc:
            raise UnsafeUrlError("DNS_RESOLUTION_FAILED", f"DNS lookup failed for '{host}': {exc}") from exc
        if not resolved_ips:
            raise UnsafeUrlError("DNS_RESOLUTION_FAILED", f"DNS lookup returned no addresses for '{host}'.")
        for ip_str in resolved_ips:
            ok_ip, msg = _is_ip_public(ip_str)
            if not ok_ip:
                raise UnsafeUrlError("PRIVATE_OR_RESTRICTED_IP", f"Host '{host}' resolved to {msg}")

    return {
        "url": raw,
        "origin": origin,
        "resolved_ips": resolved_ips,
    }


def _compile_robots_pattern(pattern: str) -> re.Pattern[str]:
    """Convert an RFC-9309 robots.txt path pattern (`*` wildcard, `$` end-anchor) to regex."""
    end_anchor = pattern.endswith("$")
    core = pattern[:-1] if end_anchor else pattern
    parts = [re.escape(seg) for seg in core.split("*")]
    regex_body = "^" + ".*".join(parts) + ("$" if end_anchor else "")
    return re.compile(regex_body)


def is_url_allowed_by_robots(
    robots_text: str,
    url: str,
    *,
    user_agent: str = "llms-txt-geo-studio",
) -> tuple[bool, str]:
    """Evaluate RFC-9309 path-level Allow/Disallow rules for `url` against `robots_text`."""
    if not (robots_text or "").strip():
        return True, "NO_ROBOTS_RESTRICTIONS"

    rules_by_agent: dict[str, list[tuple[str, str]]] = {}
    current_agents: list[str] = []
    saw_rule = False

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        directive = key.strip().lower()
        value = val.strip()
        if directive == "user-agent":
            ag = value.lower()
            if saw_rule:
                current_agents = [ag]
                saw_rule = False
            else:
                current_agents.append(ag)
            rules_by_agent.setdefault(ag, [])
        elif directive in ("allow", "disallow") and current_agents:
            saw_rule = True
            for ag in current_agents:
                rules_by_agent.setdefault(ag, []).append((directive, value))

    ua_lower = user_agent.lower().split("/", 1)[0]
    selected_rules: list[tuple[str, str]] | None = None
    best_agent_len = -1
    for ag, rules in rules_by_agent.items():
        if ag == "*":
            continue
        if ua_lower.startswith(ag) or ag in ua_lower:
            if len(ag) > best_agent_len:
                best_agent_len = len(ag)
                selected_rules = rules
    if selected_rules is None:
        selected_rules = rules_by_agent.get("*", [])

    parsed = urlparse(url)
    target_path = parsed.path or "/"
    if parsed.query:
        target_path = f"{target_path}?{parsed.query}"

    best_len = -1
    best_directive = "allow"
    best_pattern = ""
    for directive, pattern in selected_rules:
        if directive == "disallow" and pattern == "":
            continue
        if not pattern:
            continue
        pat = pattern if pattern.startswith("/") else f"/{pattern}"
        if _compile_robots_pattern(pat).match(target_path):
            eff_len = len(pat.rstrip("$"))
            if eff_len > best_len or (eff_len == best_len and directive == "allow" and best_directive == "disallow"):
                best_len = eff_len
                best_directive = directive
                best_pattern = pat

    if best_directive == "disallow":
        return False, f"DISALLOWED_BY_ROBOTS_TXT:{best_pattern}"
    return True, "ALLOWED_BY_ROBOTS_TXT"


def _connect_pinned_socket(pinned_ip: str, port: int, timeout: float | None, source_address: Any = None) -> socket.socket:
    """Open a TCP connection directly to an already-validated public IP (no second DNS lookup)."""
    ok_ip, msg = _is_ip_public(pinned_ip)
    if not ok_ip:
        raise UnsafeUrlError("DNS_REBINDING_BLOCKED", f"Pinned IP failed re-check: {msg}")
    ip_obj = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
            sock.settimeout(timeout)
        if source_address:
            sock.bind(source_address)
        sock.connect((pinned_ip, int(port)))
        return sock
    except Exception:
        sock.close()
        raise


def _make_pinned_http_connection_cls(pinned_ips: dict[tuple[str, int], str]) -> type[http.client.HTTPConnection]:
    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            host_key = ((self.host or "").lower().rstrip("."), int(self.port))
            target_ip = pinned_ips.get(host_key)
            if not target_ip:
                raise UnsafeUrlError(
                    "DNS_REBINDING_BLOCKED",
                    f"Connection attempted to unpinned host {host_key[0]}:{host_key[1]}.",
                )
            self.sock = _connect_pinned_socket(target_ip, int(self.port), self.timeout, self.source_address)

    return _PinnedHTTPConnection


def _make_pinned_https_connection_cls(
    pinned_ips: dict[tuple[str, int], str],
    ssl_context: ssl.SSLContext,
) -> type[http.client.HTTPSConnection]:
    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            host_key = ((self.host or "").lower().rstrip("."), int(self.port))
            target_ip = pinned_ips.get(host_key)
            if not target_ip:
                raise UnsafeUrlError(
                    "DNS_REBINDING_BLOCKED",
                    f"TLS connection attempted to unpinned host {host_key[0]}:{host_key[1]}.",
                )
            raw_sock = _connect_pinned_socket(target_ip, int(self.port), self.timeout, self.source_address)
            try:
                # Preserve original hostname for TLS SNI and certificate hostname verification
                self.sock = ssl_context.wrap_socket(raw_sock, server_hostname=self.host)
            except Exception:
                raw_sock.close()
                raise

    return _PinnedHTTPSConnection


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips: dict[tuple[str, int], str]) -> None:
        super().__init__()
        self._conn_cls = _make_pinned_http_connection_cls(pinned_ips)

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._conn_cls, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ips: dict[tuple[str, int], str]) -> None:
        ctx = ssl.create_default_context()
        super().__init__(context=ctx)
        self._conn_cls = _make_pinned_https_connection_cls(pinned_ips, ctx)

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._conn_cls, req)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates AND re-pins every redirect hop for SSRF, scheme, origin, and hop count."""

    def __init__(
        self,
        *,
        allowed_origin: tuple[str, str, int] | None,
        allow_cross_origin: bool,
        max_redirects: int,
        resolver: Callable[[str, int], list[str]] | None,
        pinned_ips: dict[tuple[str, int], str] | None = None,
    ) -> None:
        super().__init__()
        self._allowed_origin = allowed_origin
        self._allow_cross_origin = allow_cross_origin
        self._max_redirects = max(0, int(max_redirects))
        self._resolver = resolver
        self._pinned_ips = pinned_ips if pinned_ips is not None else {}
        self.redirect_count = 0

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self.redirect_count += 1
        if self.redirect_count > self._max_redirects:
            raise UnsafeUrlError(
                "TOO_MANY_REDIRECTS",
                f"Exceeded max_redirects={self._max_redirects} redirecting to {newurl}",
            )
        resolved_target = urljoin(req.full_url, newurl)
        try:
            validated = validate_public_http_url(
                resolved_target,
                allowed_origin=self._allowed_origin,
                allow_cross_origin=self._allow_cross_origin,
                resolver=self._resolver,
            )
        except UnsafeUrlError as exc:
            raise UnsafeUrlError(
                "UNSAFE_REDIRECT",
                f"Redirect hop {self.redirect_count} to '{resolved_target}' blocked ({exc.reason_code}: {exc.detail})",
            ) from exc
        origin = validated["origin"]
        self._pinned_ips[(origin[1], origin[2])] = validated["resolved_ips"][0]
        return super().redirect_request(req, fp, code, msg, headers, resolved_target)


def safe_fetch_public_url(
    url: str,
    *,
    allowed_origin: tuple[str, str, int] | None = None,
    allow_cross_origin: bool = False,
    timeout: float = 10.0,
    max_bytes: int = 2_000_000,
    max_redirects: int = 5,
    user_agent: str = DEFAULT_USER_AGENT,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> dict[str, Any]:
    """Safely fetch a public HTTP/HTTPS URL with connection-layer IP pinning, SSRF, redirect, and size bounds."""
    try:
        validated = validate_public_http_url(
            url,
            allowed_origin=allowed_origin,
            allow_cross_origin=allow_cross_origin,
            resolver=resolver,
        )
    except UnsafeUrlError as exc:
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": exc.reason_code,
            "error_detail": exc.detail,
        }

    # Pin the resolved public IP at the actual TCP/TLS socket layer (prevents TOCTOU DNS rebinding)
    origin = validated["origin"]
    pinned_ips: dict[tuple[str, int], str] = {(origin[1], origin[2]): validated["resolved_ips"][0]}

    redirect_handler = _SafeRedirectHandler(
        allowed_origin=allowed_origin,
        allow_cross_origin=allow_cross_origin,
        max_redirects=max_redirects,
        resolver=resolver,
        pinned_ips=pinned_ips,
    )
    opener = urllib.request.build_opener(
        _PinnedHTTPHandler(pinned_ips),
        _PinnedHTTPSHandler(pinned_ips),
        redirect_handler,
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,text/plain,application/xml,application/xhtml+xml,*/*;q=0.5",
        },
    )
    bounded_max = max(1024, int(max_bytes))
    try:
        with opener.open(req, timeout=max(1.0, float(timeout))) as resp:
            status = int(getattr(resp, "status", 200))
            final_url = str(getattr(resp, "geturl", lambda: url)())
            ctype = str(resp.headers.get("Content-Type", "") or "")
            raw = resp.read(bounded_max + 1)
            truncated = len(raw) > bounded_max
            if truncated:
                raw = raw[:bounded_max]
            text = raw.decode("utf-8", errors="replace")
            if status != 200:
                return {
                    "ok": False,
                    "url": url,
                    "final_url": final_url,
                    "status_code": status,
                    "text": "",
                    "content_type": ctype,
                    "bytes_read": len(raw),
                    "truncated": truncated,
                    "error_code": f"HTTP_{status}",
                    "error_detail": f"Unexpected HTTP status {status}",
                }
            if not text.strip():
                return {
                    "ok": False,
                    "url": url,
                    "final_url": final_url,
                    "status_code": status,
                    "text": "",
                    "content_type": ctype,
                    "bytes_read": len(raw),
                    "truncated": truncated,
                    "error_code": "EMPTY_BODY",
                    "error_detail": "HTTP 200 returned an empty response body.",
                }
            return {
                "ok": True,
                "url": url,
                "final_url": final_url,
                "status_code": status,
                "text": text,
                "content_type": ctype,
                "bytes_read": len(raw),
                "truncated": truncated,
                "error_code": None,
                "error_detail": None,
            }
    except UnsafeUrlError as exc:
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": exc.reason_code,
            "error_detail": exc.detail,
        }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "url": url,
            "final_url": str(getattr(exc, "url", url) or url),
            "status_code": int(exc.code),
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": f"HTTP_{int(exc.code)}",
            "error_detail": str(exc.reason or f"HTTP {exc.code}"),
        }
    except TimeoutError as exc:
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": "TIMEOUT",
            "error_detail": str(exc) or f"Request timed out after {timeout}s",
        }
    except urllib.error.URLError as exc:
        is_timeout = isinstance(exc.reason, TimeoutError) or "timed out" in str(exc.reason).lower()
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": "TIMEOUT" if is_timeout else "NETWORK_ERROR",
            "error_detail": str(exc.reason),
        }
    except Exception as exc:
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "text": "",
            "content_type": "",
            "bytes_read": 0,
            "truncated": False,
            "error_code": "NETWORK_ERROR",
            "error_detail": str(exc),
        }
