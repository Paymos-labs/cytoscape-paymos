# Changelog

All notable changes to `cytoscape-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Browser-safe, zero-runtime-dependency Cytoscape.js 3.x extension registrar (`register(cytoscape)` / `cytoscape.use(cytoscapePaymos)`) attaching `cy.paymos(options?)` (`PaymosGraphController`) and `eles.paymosSummary()`.
- Deterministic Paymos payment topology graph mapper covering invoices, Payment Channels, channel deposits, withdrawals, refunds, and asset/network rails with strict `live`/`sandbox` (`is_test`) partition isolation.
- Accessible `getPaymosCytoscapeStylesheet()` rules covering all 9 canonical invoice statuses, `paid_late` indicators, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) separated from gold-backed `XAUT` (`ERC20`-only), and 13 deposit / 11 withdrawal networks (`NEAR` and `SUI` deposit-only).
- Monotonic 9-state invoice lifecycle reconciler supporting non-stale blockchain reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`), untimestamped/stale transition rejection, immutable stored `expires_at`, strict `invoice.paid_late` validation, and atomic same-domain `(amount, currency)` handling.
- Pure `exportPaymosGraphJson(cy)` exporter with deep `redactObject` scrubbing, prototype-key stripping, and fail-closed `checkoutUrl`/`explorerUrl` sanitization.
- Linear-time `O(N)` `PaymosRedactor` with single-pass stack-based nested SGR collapsing (depth 20,000+ in `O(N)`, fail-closed `> 65,536`), VT500 escape hardening, multi-scheme `Authorization:`/`Proxy-Authorization:` obs-fold & JSON-aware tracking, and deep `redactObject` (`Map`/`Set`/`Error`/`URL`/`URLSearchParams`/`Headers`, cycles, depth `> 16` fail-closed).
- Server-only `cytoscape-paymos/server` entrypoint with `PaymosServerClient` (Payment `pk_*` + optional Payout `rk_*`), `PaymosMerchantSigner`, DNS-pinned IPv4/IPv6 SSRF guard, dual-secret constant-time `createPaymosWebhookHandler` (Node `http` + Web Fetch), bounded min-heap TTL replay store (`InMemoryWebhookReplayStore`), and `createSignedTestWebhook`.
