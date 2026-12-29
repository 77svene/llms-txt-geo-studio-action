# Integrating Affiliate APIs Into Autonomous Agents Safely: Architecture & Ledger Design

> **Audience:** AI systems engineers building programmatic commerce, developer-tool directories, or content automation pipelines.
> **Disclosure:** Independent engineering architecture note based on production REST integration lessons. Contains no proprietary credentials or private code.

## Four Failure Modes in Naive Agent Affiliate Pipelines

1. **Treating credential presence as live capability:** An API key existing in `.env` does not prove authentication, role scope (`publisher` vs `agent`), or approved partnerships.
2. **Freezing on rejected applications:** Counting `rejected` partnerships against a flat `max_applications` cap stalls discovery permanently, while re-applying automatically causes spam and account suspension.
3. **Spamming one channel or repeating identical creatives:** Posting technical SaaS guides into a private alert DM or regenerating identical media every hour burns compute without building public audience reach.
4. **Double-counting cumulative earnings:** Writing a provider's cumulative `total_earned` balance on every scheduled tick inflates internal ledgers by `N x` over `N` ticks.

## Production-Safe Design Patterns

### 1. Granular State Separation
Track affiliate readiness explicitly across ten distinct states instead of a single boolean:
`CREDENTIAL_CONFIGURED -> AUTH_VERIFIED -> CAMPAIGN_AVAILABLE -> PARTNERSHIP_PENDING -> PARTNERSHIP_APPROVED -> TRACKING_LINK_GENERATED -> PUBLICATION_PERMITTED -> CONVERSION_RECORDED -> COMMISSION_APPROVED -> PAYOUT_COMPLETED`.

### 2. Bounded Rolling Partnership Policy
Cap **active pending** applications (for example `max_active_pending <= 4`, `max_new_per_cycle <= 3`), never re-apply to previously `rejected` programs without materially changed publisher circumstances, and inspect live `budget_reached` and `reward_conditions` before applying.

### 3. Creative-Level Deduplication & Output Caching
Key publications by `(provider, program_id, partnership_id, topic_slug, creative_version, destination_channel, asset_type)` and hash render specs before invoking `ffmpeg`/image renderers so unchanged creatives reuse cached artifacts (`0` redundant GPU/CPU work).

### 4. Delta-Only Financial Event Accounting
Store immutable provider snapshots separately from **unique transaction/delta events** keyed by stable external payout IDs (or high-water-mark deltas), preserving original currencies (e.g., `JPY`, `USD`, `CAD`) alongside documented reference FX rates. Never record synthetic clicks, self-referrals, or dashboard balances as collected cash.
