"""Component 6: Apify Cloud Platform Integration & Pay-Per-Event (PPE) Billing Layer.

Kept strictly separate from `actor_cli.py` so the standalone CLI remains 100% zero-dependency
(`pip install --no-deps`), while the Apify Cloud Docker image installs `.[apify]` and runs
this official `apify` Python SDK integration:
- Strict cloud input allowlisting: rejects local filesystem keys (`html_dir`, `output_dir`) and
  unsafe crawler overrides (`allow_cross_origin`, `respect_robots_txt`, `user_agent`, `max_redirects`)
- Cloud Actor input retrieval (`Actor.get_input()`)
- Dataset result delivery (`Actor.push_data()`)
- Key-Value Store delivery (`Actor.set_value(...)` for `llms.txt`, `llms-full.txt`,
  `AI_READINESS_AUDIT`, `AI_READINESS_REPORT.md`, `BILLING_SUMMARY`, and `PPE_BILLING_STATE`)
- Pay-Per-Event charging (`Actor.charge(event_name=..., count=1, idempotency_key=...)`)
  for `site-audit-completed` and `page-extracted-to-llms-and-rag`
- Customer spending limit enforcement (`ACTOR_MAX_TOTAL_CHARGE_USD`, `event_charge_limit_reached`,
  and `Actor.get_charging_manager().is_event_charge_limit_reached(...)`)
- Persistent billing idempotency & recovery across interrupted runs/container migrations via KVS `PPE_BILLING_STATE`
- Partial failure handling (never charges failed, blocked, SSRF-rejected, or robots-disallowed pages)
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import os
import sys
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from llms_txt_geo_studio.actor_cli import run_audit_and_generate

EVENT_SITE_AUDIT = "site-audit-completed"
EVENT_PAGE_EXTRACTED = "page-extracted-to-llms-and-rag"
BILLING_STATE_KEY = "PPE_BILLING_STATE"

DEFAULT_EVENT_PRICES_USD: dict[str, float] = {
    EVENT_SITE_AUDIT: 0.005,
    EVENT_PAGE_EXTRACTED: 0.001,
}

# Strict allowlist of untrusted cloud Actor input keys.
# Local filesystem paths (`html_dir`, `output_dir`) and unsafe crawler overrides
# (`allow_cross_origin`, `respect_robots_txt`, `user_agent`, `max_redirects`, `max_bytes_per_page`)
# are intentionally excluded and stripped in cloud mode.
CLOUD_ALLOWED_INPUT_KEYS: frozenset[str] = frozenset({
    "start_urls",
    "base_url",
    "site_name",
    "site_summary",
    "max_pages",
    "request_timeout_seconds",
    "max_wall_seconds",
    "chunk_size_chars",
    "chunk_overlap_chars",
})

_TEST_ONLY_INPUT_KEYS: frozenset[str] = frozenset({
    "pages_html",
    "robots_txt",
    "sitemap_xml",
    "existing_llms_txt",
})


def sanitize_cloud_actor_input(
    raw_input: dict[str, Any] | None,
    *,
    allow_offline_test_inputs: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Enforce strict cloud input allowlisting and hard-pin mandatory crawler safety defaults.

    Returns `(sanitized_config, rejected_keys)`.
    """
    src = raw_input if isinstance(raw_input, dict) else {}
    allowed = CLOUD_ALLOWED_INPUT_KEYS | (_TEST_ONLY_INPUT_KEYS if allow_offline_test_inputs else frozenset())

    sanitized: dict[str, Any] = {}
    rejected_keys: list[str] = []

    for k, v in src.items():
        if k not in allowed:
            rejected_keys.append(str(k))
            continue
        sanitized[k] = v

    # Clamp numeric bounds strictly for cloud safety
    if "max_pages" in sanitized:
        try:
            sanitized["max_pages"] = max(1, min(int(sanitized["max_pages"]), 200))
        except (TypeError, ValueError):
            sanitized["max_pages"] = 25
    if "request_timeout_seconds" in sanitized:
        try:
            sanitized["request_timeout_seconds"] = max(1.0, min(float(sanitized["request_timeout_seconds"]), 20.0))
        except (TypeError, ValueError):
            sanitized["request_timeout_seconds"] = 10.0
    if "max_wall_seconds" in sanitized:
        try:
            sanitized["max_wall_seconds"] = max(5.0, min(float(sanitized["max_wall_seconds"]), 300.0))
        except (TypeError, ValueError):
            sanitized["max_wall_seconds"] = 90.0
    if "chunk_size_chars" in sanitized:
        try:
            sanitized["chunk_size_chars"] = max(128, min(int(sanitized["chunk_size_chars"]), 8000))
        except (TypeError, ValueError):
            sanitized["chunk_size_chars"] = 800
    if "chunk_overlap_chars" in sanitized:
        try:
            sanitized["chunk_overlap_chars"] = max(0, min(int(sanitized["chunk_overlap_chars"]), 1000))
        except (TypeError, ValueError):
            sanitized["chunk_overlap_chars"] = 100

    # Hard-pin mandatory cloud safety boundaries regardless of caller input
    sanitized["allow_cross_origin"] = False
    sanitized["respect_robots_txt"] = True
    sanitized["max_redirects"] = 5
    sanitized["max_bytes_per_page"] = 2_000_000

    return sanitized, sorted(rejected_keys)


def _parse_optional_float(raw: str | float | int | None) -> float | None:
    if raw is None or raw == "":
        return None
    try:
        val = float(raw)
        return val if val >= 0.0 else None
    except (TypeError, ValueError):
        return None


@dataclass
class PPEBillingLedger:
    """Persistent, idempotent, budget-enforcing Pay-Per-Event billing ledger."""

    run_id: str
    max_total_charge_usd: float | None = None
    event_prices_usd: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_EVENT_PRICES_USD))
    charged_keys: set[str] = field(default_factory=set)
    delivered_urls: set[str] = field(default_factory=set)
    charged_counts: dict[str, int] = field(default_factory=dict)
    total_charged_usd: float = 0.0
    duplicate_prevented_count: int = 0
    skipped_unbillable_count: int = 0
    event_limits_reached: set[str] = field(default_factory=set)
    spending_limit_reached: bool = False
    resumed_from_persisted_state: bool = False
    events_log: list[dict[str, Any]] = field(default_factory=list)

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize persistent billing state for Apify Key-Value Store recovery across interruptions."""
        return {
            "schema_version": 1,
            "run_id": self.run_id,
            "charged_keys": sorted(self.charged_keys),
            "delivered_urls": sorted(self.delivered_urls),
            "charged_counts": dict(self.charged_counts),
            "total_charged_usd": round(self.total_charged_usd, 8),
            "event_limits_reached": sorted(self.event_limits_reached),
            "spending_limit_reached": self.spending_limit_reached,
        }

    @classmethod
    def from_state_dict(
        cls,
        state: dict[str, Any],
        *,
        fallback_run_id: str,
        max_total_charge_usd: float | None = None,
        event_prices_usd: dict[str, float] | None = None,
    ) -> PPEBillingLedger:
        """Restore persisted billing state after container migration or interrupted run restart."""
        return cls(
            run_id=str(state.get("run_id") or fallback_run_id),
            max_total_charge_usd=max_total_charge_usd,
            event_prices_usd=dict(event_prices_usd or DEFAULT_EVENT_PRICES_USD),
            charged_keys=set(str(k) for k in (state.get("charged_keys") or [])),
            delivered_urls=set(str(u) for u in (state.get("delivered_urls") or [])),
            charged_counts={str(k): int(v) for k, v in (state.get("charged_counts") or {}).items()},
            total_charged_usd=float(state.get("total_charged_usd") or 0.0),
            event_limits_reached=set(str(e) for e in (state.get("event_limits_reached") or [])),
            spending_limit_reached=bool(state.get("spending_limit_reached", False)),
            resumed_from_persisted_state=True,
        )

    def make_idempotency_key(self, event_name: str, resource_id: str) -> str:
        digest = hashlib.sha256(f"{event_name}|{resource_id}".encode()).hexdigest()[:24]
        return f"{self.run_id}:{event_name}:{digest}"

    def would_exceed_budget(self, event_name: str, count: int = 1) -> bool:
        if event_name in self.event_limits_reached:
            return True
        if self.max_total_charge_usd is None:
            return False
        unit_price = float(self.event_prices_usd.get(event_name, 0.0))
        projected = round(self.total_charged_usd + (unit_price * max(0, int(count))), 8)
        return projected > (self.max_total_charge_usd + 1e-9)

    def can_charge_more(
        self,
        event_name: str,
        *,
        limit_check_fn: Callable[[str], bool] | None = None,
    ) -> bool:
        if self.would_exceed_budget(event_name, count=1):
            self.event_limits_reached.add(event_name)
            self.spending_limit_reached = True
            return False
        if limit_check_fn is not None:
            try:
                if bool(limit_check_fn(event_name)):
                    self.event_limits_reached.add(event_name)
                    self.spending_limit_reached = True
                    return False
            except Exception:
                pass
        return True

    def record_skipped_unbillable(self, event_name: str, resource_id: str, reason: str) -> None:
        self.skipped_unbillable_count += 1
        self.events_log.append({
            "event_name": event_name,
            "resource_id": resource_id,
            "status": "SKIPPED_UNBILLABLE",
            "reason": reason,
            "charged_count": 0,
            "estimated_usd": 0.0,
        })

    async def charge_event(
        self,
        event_name: str,
        *,
        resource_id: str,
        charge_fn: Callable[..., Awaitable[Any]],
        limit_check_fn: Callable[[str], bool] | None = None,
        persist_fn: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        key = self.make_idempotency_key(event_name, resource_id)

        if key in self.charged_keys:
            self.duplicate_prevented_count += 1
            entry = {
                "event_name": event_name,
                "resource_id": resource_id,
                "idempotency_key": key,
                "status": "DUPLICATE_PREVENTED",
                "charged_count": 0,
                "estimated_usd": 0.0,
                "event_charge_limit_reached": self.spending_limit_reached,
            }
            self.events_log.append(entry)
            return entry

        if not self.can_charge_more(event_name, limit_check_fn=limit_check_fn):
            entry = {
                "event_name": event_name,
                "resource_id": resource_id,
                "idempotency_key": key,
                "status": "SPENDING_LIMIT_REACHED",
                "charged_count": 0,
                "estimated_usd": 0.0,
                "event_charge_limit_reached": True,
            }
            self.events_log.append(entry)
            return entry

        try:
            sig = inspect.signature(charge_fn)
            kwargs: dict[str, Any] = {"event_name": event_name, "count": 1}
            if "idempotency_key" in sig.parameters:
                kwargs["idempotency_key"] = key
            raw_res = await charge_fn(**kwargs)
        except Exception as exc:
            entry = {
                "event_name": event_name,
                "resource_id": resource_id,
                "idempotency_key": key,
                "status": "CHARGE_ERROR",
                "error": str(exc),
                "charged_count": 0,
                "estimated_usd": 0.0,
                "event_charge_limit_reached": self.spending_limit_reached,
            }
            self.events_log.append(entry)
            return entry

        charged_count = 1
        limit_reached = False
        if isinstance(raw_res, dict):
            charged_count = int(raw_res.get("charged_count", 1))
            limit_reached = bool(raw_res.get("event_charge_limit_reached", False))
        elif raw_res is not None:
            if hasattr(raw_res, "charged_count"):
                charged_count = int(raw_res.charged_count)
            elif hasattr(raw_res, "charged_event_counts"):
                counts = raw_res.charged_event_counts or {}
                if isinstance(counts, dict) and event_name in counts:
                    charged_count = int(counts[event_name])
            if hasattr(raw_res, "event_charge_limit_reached"):
                limit_reached = bool(raw_res.event_charge_limit_reached)

        unit_price = float(self.event_prices_usd.get(event_name, 0.0))
        if charged_count > 0:
            self.charged_keys.add(key)
            self.charged_counts[event_name] = self.charged_counts.get(event_name, 0) + charged_count
            self.total_charged_usd = round(self.total_charged_usd + (unit_price * charged_count), 8)
        if limit_reached:
            self.event_limits_reached.add(event_name)
            if charged_count == 0:
                self.spending_limit_reached = True

        # Persist state immediately after any charge or limit transition for crash/migration recovery
        if persist_fn is not None and (charged_count > 0 or limit_reached):
            await persist_fn(self.to_state_dict())

        status = "CHARGED" if charged_count > 0 else ("SPENDING_LIMIT_REACHED" if limit_reached else "NOT_CHARGED")
        entry = {
            "event_name": event_name,
            "resource_id": resource_id,
            "idempotency_key": key,
            "status": status,
            "charged_count": charged_count,
            "estimated_usd": round(unit_price * charged_count, 8),
            "event_charge_limit_reached": bool(limit_reached or event_name in self.event_limits_reached),
        }
        self.events_log.append(entry)
        return entry

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "resumed_from_persisted_state": self.resumed_from_persisted_state,
            "max_total_charge_usd": self.max_total_charge_usd,
            "event_prices_usd": dict(self.event_prices_usd),
            "charged_counts": dict(self.charged_counts),
            "total_estimated_charge_usd": round(self.total_charged_usd, 6),
            "duplicate_prevented_count": self.duplicate_prevented_count,
            "skipped_unbillable_count": self.skipped_unbillable_count,
            "spending_limit_reached": self.spending_limit_reached,
            "events_logged": len(self.events_log),
            "events": list(self.events_log),
        }


class DryRunActorBackend:
    """In-memory Apify Actor backend for deterministic local Pay-Per-Event testing without real charges."""

    def __init__(
        self,
        actor_input: dict[str, Any],
        *,
        max_total_charge_usd: float | None = None,
        event_prices_usd: dict[str, float] | None = None,
        initial_kv_store: dict[str, Any] | None = None,
    ) -> None:
        self.actor_input = dict(actor_input)
        self.max_total_charge_usd = max_total_charge_usd
        self.event_prices_usd = dict(event_prices_usd or DEFAULT_EVENT_PRICES_USD)
        self.dataset_items: list[dict[str, Any]] = []
        self.kv_store: dict[str, Any] = dict(initial_kv_store or {})
        self.kv_content_types: dict[str, str] = {}
        self.charge_calls: list[dict[str, Any]] = []
        self._seen_idempotency_keys: set[str] = set()
        self._total_usd: float = 0.0
        self._limit_reached: bool = False

    async def get_input(self) -> dict[str, Any]:
        return dict(self.actor_input)

    async def get_value(self, key: str) -> Any:
        return self.kv_store.get(key)

    async def push_data(self, data: dict[str, Any]) -> None:
        self.dataset_items.append(dict(data))

    async def set_value(self, key: str, value: Any, *, content_type: str | None = None) -> None:
        self.kv_store[key] = value
        if content_type:
            self.kv_content_types[key] = content_type

    def get_event_prices_usd(self) -> dict[str, float]:
        return dict(self.event_prices_usd)

    def is_event_charge_limit_reached(self, event_name: str) -> bool:
        if self.max_total_charge_usd is None:
            return False
        price = float(self.event_prices_usd.get(event_name, 0.0))
        return round(self._total_usd + price, 8) > (self.max_total_charge_usd + 1e-9)

    async def charge(
        self,
        *,
        event_name: str,
        count: int = 1,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if idempotency_key and idempotency_key in self._seen_idempotency_keys:
            return {
                "charged_count": 0,
                "event_charge_limit_reached": self.is_event_charge_limit_reached(event_name),
                "duplicate": True,
            }

        price = float(self.event_prices_usd.get(event_name, 0.0))
        if self.max_total_charge_usd is not None and round(self._total_usd + (price * count), 8) > (
            self.max_total_charge_usd + 1e-9
        ):
            self._limit_reached = True
            return {"charged_count": 0, "event_charge_limit_reached": True}

        if idempotency_key:
            self._seen_idempotency_keys.add(idempotency_key)
        self._total_usd = round(self._total_usd + (price * count), 8)
        self.charge_calls.append({
            "event_name": event_name,
            "count": count,
            "idempotency_key": idempotency_key,
            "usd": round(price * count, 8),
        })
        next_would_exceed = (
            self.max_total_charge_usd is not None
            and round(self._total_usd + price, 8) > (self.max_total_charge_usd + 1e-9)
        )
        return {
            "charged_count": count,
            "event_charge_limit_reached": next_would_exceed,
        }


async def run_with_actor_backend(
    backend: Any,
    *,
    max_total_charge_usd: float | None = None,
    run_id: str | None = None,
    resolver: Callable[[str, int], list[str]] | None = None,
    allow_offline_test_inputs: bool = False,
) -> dict[str, Any]:
    """Execute GEO Studio through an Apify Actor backend with strict input allowlisting and persistent PPE recovery."""
    raw_input = (await backend.get_input()) or {}
    actor_input, rejected_input_keys = sanitize_cloud_actor_input(
        raw_input,
        allow_offline_test_inputs=allow_offline_test_inputs,
    )

    env_max = _parse_optional_float(os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"))
    eff_max = max_total_charge_usd if max_total_charge_usd is not None else env_max
    fallback_run_id = run_id or os.environ.get("APIFY_ACTOR_RUN_ID") or f"local-{uuid.uuid4().hex[:12]}"

    prices_fn = getattr(backend, "get_event_prices_usd", None)
    eff_prices = dict(prices_fn()) if callable(prices_fn) else dict(DEFAULT_EVENT_PRICES_USD)

    # Restore persistent billing & delivery state from Key-Value Store if resuming an interrupted run
    get_val_fn = getattr(backend, "get_value", None)
    persisted_state = (await get_val_fn(BILLING_STATE_KEY)) if callable(get_val_fn) else None
    if isinstance(persisted_state, dict) and persisted_state.get("run_id"):
        ledger = PPEBillingLedger.from_state_dict(
            persisted_state,
            fallback_run_id=fallback_run_id,
            max_total_charge_usd=eff_max,
            event_prices_usd=eff_prices,
        )
    else:
        ledger = PPEBillingLedger(run_id=fallback_run_id, max_total_charge_usd=eff_max, event_prices_usd=eff_prices)

    limit_check_fn = getattr(backend, "is_event_charge_limit_reached", None)

    async def _persist_state(state_dict: dict[str, Any]) -> None:
        await backend.set_value(BILLING_STATE_KEY, state_dict, content_type="application/json")

    # Calculate remaining billable pages fitting inside spending ceiling (accounting for already-charged state!)
    audit_already_charged = ledger.charged_counts.get(EVENT_SITE_AUDIT, 0) > 0
    billable_page_budget: int | None = None
    if eff_max is not None:
        audit_price = 0.0 if audit_already_charged else float(eff_prices.get(EVENT_SITE_AUDIT, DEFAULT_EVENT_PRICES_USD[EVENT_SITE_AUDIT]))
        page_price = float(eff_prices.get(EVENT_PAGE_EXTRACTED, DEFAULT_EVENT_PRICES_USD[EVENT_PAGE_EXTRACTED]))
        remaining_for_pages = max(0.0, eff_max - ledger.total_charged_usd - audit_price + 1e-9)
        billable_page_budget = int(remaining_for_pages // page_price) if page_price > 0 else None

    pages_seen_budget = {"count": 0}

    def _before_page_fetch(url: str) -> bool:
        # Allow re-fetching already-paid URLs only if needed for llms.txt synthesis without consuming new page budget
        if url in ledger.delivered_urls:
            return True
        if not ledger.can_charge_more(EVENT_PAGE_EXTRACTED, limit_check_fn=limit_check_fn):
            return False
        if billable_page_budget is not None and pages_seen_budget["count"] >= billable_page_budget:
            ledger.spending_limit_reached = True
            return False
        pages_seen_budget["count"] += 1
        return True

    # Run hardened audit & extraction using sanitized cloud config only
    result = run_audit_and_generate(
        actor_input,
        output_dir=None,
        before_page_fetch=_before_page_fetch,
        resolver=resolver,
    )

    # 1) Charge site-audit-completed ONCE (idempotent across interrupted run restarts)
    crawl_stats = result.get("crawl_stats") or {}
    has_valid_audit_signal = bool(
        result.get("dataset_items")
        or (result.get("robots_audit") or {}).get("has_robots_txt")
        or result.get("sitemap_urls")
        or (result.get("readiness") or {}).get("llms_txt_present")
    )
    audit_resource = result.get("base_url") or result.get("site_name") or "offline-bundle"
    if has_valid_audit_signal:
        await ledger.charge_event(
            EVENT_SITE_AUDIT,
            resource_id=audit_resource,
            charge_fn=backend.charge,
            limit_check_fn=limit_check_fn,
            persist_fn=_persist_state,
        )
    else:
        ledger.record_skipped_unbillable(
            EVENT_SITE_AUDIT,
            audit_resource,
            reason="NO_VALID_AUDIT_SIGNAL_OR_ALL_FETCHES_FAILED",
        )

    # 2) Record failed/skipped URLs explicitly as unbillable (never charged)
    for failed in result.get("failed_urls") or []:
        ledger.record_skipped_unbillable(
            EVENT_PAGE_EXTRACTED,
            str(failed.get("url") or ""),
            reason=f"FETCH_FAILED:{failed.get('error_code', 'UNKNOWN')}",
        )
    for skipped in result.get("skipped_urls") or []:
        ledger.record_skipped_unbillable(
            EVENT_PAGE_EXTRACTED,
            str(skipped.get("url") or ""),
            reason=f"SKIPPED:{skipped.get('reason_code', 'UNKNOWN')}",
        )

    # 3) Charge & deliver Dataset items ONLY for cleanly extracted, not-yet-delivered pages
    delivered_items: list[dict[str, Any]] = []
    for item in result.get("dataset_items") or []:
        purl = str(item.get("url") or "").strip()
        words = int(item.get("word_count", 0))
        md = str(item.get("markdown") or "").strip()
        if words <= 0 or not md:
            ledger.record_skipped_unbillable(EVENT_PAGE_EXTRACTED, purl, reason="EMPTY_EXTRACTED_CONTENT")
            continue

        charge_res = await ledger.charge_event(
            EVENT_PAGE_EXTRACTED,
            resource_id=purl,
            charge_fn=backend.charge,
            limit_check_fn=limit_check_fn,
            persist_fn=_persist_state,
        )
        if charge_res["status"] == "DUPLICATE_PREVENTED":
            # Already charged (e.g., before container migration); push only if not already delivered
            if purl not in ledger.delivered_urls:
                await backend.push_data(item)
                ledger.delivered_urls.add(purl)
                await _persist_state(ledger.to_state_dict())
                delivered_items.append(item)
            continue

        if charge_res["status"] == "CHARGED" or (
            charge_res["status"] == "NOT_CHARGED" and not charge_res.get("event_charge_limit_reached")
        ):
            if purl not in ledger.delivered_urls:
                await backend.push_data(item)
                ledger.delivered_urls.add(purl)
                await _persist_state(ledger.to_state_dict())
                delivered_items.append(item)
        elif charge_res["status"] == "SPENDING_LIMIT_REACHED":
            break

    await _persist_state(ledger.to_state_dict())
    billing_summary = ledger.summary()

    # 4) Persist generated artifacts in Apify Key-Value Store
    generated = result["generated"]
    await backend.set_value("llms.txt", generated["llms_txt"], content_type="text/plain; charset=utf-8")
    await backend.set_value("llms-full.txt", generated["llms_full_txt"], content_type="text/plain; charset=utf-8")
    await backend.set_value(
        "AI_READINESS_REPORT.md",
        result["markdown_report"],
        content_type="text/markdown; charset=utf-8",
    )
    audit_payload = {
        "site_name": result["site_name"],
        "base_url": result["base_url"],
        "measured_execution_ms": result["measured_execution_ms"],
        "rejected_input_keys": rejected_input_keys,
        "crawl_stats": crawl_stats,
        "failed_urls": result.get("failed_urls", []),
        "skipped_urls": result.get("skipped_urls", []),
        "robots_audit": result["robots_audit"],
        "sitemap_urls": result["sitemap_urls"],
        "readiness": result["readiness"],
        "generated_stats": {
            "page_count": generated["page_count"],
            "section_count": generated["section_count"],
        },
        "delivered_dataset_items": len(delivered_items),
        "billing_summary": billing_summary,
    }
    await backend.set_value("AI_READINESS_AUDIT", audit_payload, content_type="application/json")
    await backend.set_value("BILLING_SUMMARY", billing_summary, content_type="application/json")

    return {
        "audit": audit_payload,
        "delivered_dataset_items": len(delivered_items),
        "rejected_input_keys": rejected_input_keys,
        "billing_summary": billing_summary,
    }


class _LiveApifyActorAdapter:
    """Thin adapter over the official `apify.Actor` class."""

    def __init__(self, actor_cls: Any) -> None:
        self._actor = actor_cls
        self._cm = actor_cls.get_charging_manager() if hasattr(actor_cls, "get_charging_manager") else None

    async def get_input(self) -> dict[str, Any]:
        return (await self._actor.get_input()) or {}

    async def get_value(self, key: str) -> Any:
        return await self._actor.get_value(key)

    async def push_data(self, data: dict[str, Any]) -> None:
        await self._actor.push_data(data)

    async def set_value(self, key: str, value: Any, *, content_type: str | None = None) -> None:
        await self._actor.set_value(key, value, content_type=content_type)

    def get_event_prices_usd(self) -> dict[str, float]:
        prices = dict(DEFAULT_EVENT_PRICES_USD)
        if self._cm is not None and hasattr(self._cm, "get_pricing_info"):
            try:
                pinfo = self._cm.get_pricing_info()
                per_event = getattr(pinfo, "per_event_prices", None) or {}
                if per_event:
                    for k, v in per_event.items():
                        prices[str(k)] = float(v)
                elif getattr(pinfo, "is_pay_per_event", False) and os.environ.get("ACTOR_TEST_PAY_PER_EVENT", "").lower() in ("1", "true", "yes"):
                    prices = {k: 1.0 for k in prices}
            except Exception:
                pass
        return prices

    def is_event_charge_limit_reached(self, event_name: str) -> bool:
        if self._cm is None:
            return False
        fn = getattr(self._cm, "is_event_charge_limit_reached", None)
        if callable(fn):
            try:
                return bool(fn(event_name))
            except Exception:
                return False
        return False

    async def charge(
        self,
        *,
        event_name: str,
        count: int = 1,
        idempotency_key: str | None = None,
    ) -> Any:
        if not hasattr(self._actor, "charge"):
            return {"charged_count": count, "event_charge_limit_reached": False}
        try:
            return await self._actor.charge(
                event_name=event_name,
                count=count,
                idempotency_key=idempotency_key,
            )
        except TypeError:
            return await self._actor.charge(event_name=event_name, count=count)


async def run_apify_actor() -> dict[str, Any]:
    """Official Apify Cloud Actor entrypoint using `async with Actor:` (strict cloud allowlisting enabled)."""
    try:
        from apify import Actor  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Official Apify SDK (`apify`) is not installed. Install with `pip install 'llms_txt_geo_studio[apify]'` "
            "or run the standalone zero-dependency CLI via `llms-txt-geo-studio`."
        ) from exc

    async with Actor:
        adapter = _LiveApifyActorAdapter(Actor)
        return await run_with_actor_backend(adapter, allow_offline_test_inputs=False)


def main() -> int:
    """Synchronous console-script entrypoint for the Apify Cloud Actor Docker container."""
    try:
        asyncio.run(run_apify_actor())
        return 0
    except Exception as exc:
        print(f"Apify Actor runtime error: {exc}", file=sys.stderr)
        return 1
