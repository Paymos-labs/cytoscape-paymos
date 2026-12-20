# cytoscape-paymos

Zero-runtime-dependency, TypeScript-first [Cytoscape.js 3.x](https://js.cytoscape.org/) extension for visualizing, reconciling, and exporting [Paymos](https://paymos.io) custodial crypto payment topology graphs.

Maps Paymos merchant payment flows — **Projects -> Invoices & Payment Channels -> Asset/Network Rails -> On-Chain Settlements, Deposits, Withdrawals & Refunds** — directly onto Cytoscape.js graphs with strict `live`/`test` partition isolation, monotonic 9-state invoice lifecycle updates, fail-closed Hosted Checkout URL validation, and `O(N)` secret scrubbing.

- **Zero runtime dependencies** (`"dependencies": {}`; `cytoscape ^3.26.0` optional peer dependency)
- **Dual entrypoints (ESM + CJS):**
  - `cytoscape-paymos` — 100% browser-safe (`ZERO` `node:*`, `Buffer`, `process`, or `cytoscape` runtime imports)
  - `cytoscape-paymos/server` — Node.js Merchant API v1 client (Payment `pk_*` + optional Payout `rk_*`), DNS-pinned SSRF guard, and constant-time HMAC-SHA256 webhook handler (Node `http` + Web Fetch `Request`/`Response`)
- **Strict TypeScript:** passes `--strict --exactOptionalPropertyTypes --skipLibCheck false` alongside real `@types/cytoscape` without requiring `@types/node` in browser builds.

---

## Installation

```bash
npm install cytoscape-paymos cytoscape
```

---

## Quick Start (Browser / Cytoscape.js 3.x)

### ESM

```ts
import cytoscape from "cytoscape";
import cytoscapePaymos, {
  exportPaymosGraphJson,
  getPaymosCytoscapeStylesheet,
  validatePaymosCheckoutUrl,
  type CytoscapePaymosCollection,
  type CytoscapePaymosCore,
} from "cytoscape-paymos";

cytoscape.use(cytoscapePaymos);

const cy = cytoscape({
  container: document.getElementById("cy"),
  style: getPaymosCytoscapeStylesheet({ theme: "light" }),
}) as CytoscapePaymosCore<ReturnType<typeof cytoscape>>;

const paymos = cy.paymos({
  environment: "live",
  defaultProjectId: "prj_store_main",
});

// Load a server-fetched snapshot atomically inside cy.batch()
paymos.loadSnapshot(snapshotFromBff);

// Apply verified webhook updates monotonically (handles reorg rewinds & paid_late)
paymos.applyWebhookEvent(verifiedWebhookEvent);

// Inspect exact BigInt decimal totals & counts on any Cytoscape collection
const summary = (cy.elements() as CytoscapePaymosCollection<ReturnType<typeof cy.elements>>).paymosSummary();
console.log(summary.invoicesByStatus, summary.totalsByCurrency);

// Fail-closed checkout link verification before opening Hosted Checkout
const urlCheck = validatePaymosCheckoutUrl(checkoutUrl, invoiceId);
if (urlCheck.valid) {
  window.open(urlCheck.url, "_blank", "noopener,noreferrer");
}

// Export strictly scrubbed, prototype-pollution-safe JSON graph
const cleanGraph = exportPaymosGraphJson(cy);
```

### CommonJS

```js
const cytoscape = require("cytoscape");
const cytoscapePaymos = require("cytoscape-paymos");
const { getPaymosCytoscapeStylesheet, exportPaymosGraphJson } = cytoscapePaymos;

cytoscape.use(cytoscapePaymos);

const cy = cytoscape({
  headless: true,
  style: getPaymosCytoscapeStylesheet(),
});
const controller = cy.paymos({ environment: "test" });
```

### Strictly Typed Helpers & Opt-In Augmentation (Zero Runtime `cytoscape` Import)

Because `cytoscape-paymos` ships with **zero runtime dependencies** and never imports `cytoscape` in its emitted `.d.ts` files, you can either use the zero-cast functional helpers directly:

```ts
import cytoscape from "cytoscape";
import {
  createPaymosGraphController,
  getPaymosCytoscapeStylesheet,
  summarizePaymosElements,
  exportPaymosGraphJson,
} from "cytoscape-paymos";

const cy = cytoscape({
  headless: true,
  style: getPaymosCytoscapeStylesheet({ theme: "dark" }),
});

const controller = createPaymosGraphController(cy, { environment: "live" });
const summary = summarizePaymosElements(cy.elements());
const exported = exportPaymosGraphJson(cy);
```

Or opt in to ambient Cytoscape.js augmentation in your own app's `cytoscape-paymos.d.ts`:

```ts
import type {
  PaymosCollectionSummary,
  PaymosGraphController,
  PaymosGraphControllerOptions,
} from "cytoscape-paymos";

declare module "cytoscape" {
  interface Core {
    paymos(options?: PaymosGraphControllerOptions): PaymosGraphController;
  }
  interface CollectionReturnValue {
    paymosSummary(): PaymosCollectionSummary;
  }
}
```

---

## Graph Topology & Visual Styling

`cytoscape-paymos` builds deterministic, partition-isolated element IDs (`paymos:<live|test>:<kind>:<id>`) so live and sandbox (`is_test: true`) entities can never collide:

| Node Kind (`paymosKind`) | Topology Role |
| --- | --- |
| `merchant` / `project` | Root merchant or `prj_*` project node |
| `invoice` | Paymos invoice colored by its canonical 9-state lifecycle + `paid_late` badge |
| `payment_channel` | Reusable customer deposit channel (`active`, `provisioning`, `blocked`) |
| `asset_network` | Crypto rail node (`USDT · TRC20`, `USDC · BASE`, `XAUT (Gold-Backed) · ERC20`, etc.) |
| `currency` | Fiat or crypto pricing currency node prior to rail selection |
| `settlement` | On-chain settlement / transfer node linked from invoice rail |
| `channel_deposit` | Confirmed, confirming, or reorged payment channel deposit |
| `withdrawal` | Merchant payout linked to its asset/network rail |
| `refund` | Invoice refund linked back to its source invoice and payout rail |

### Canonical Paymos Asset & Network Rules

- **4 stablecoins (2 decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset (6 decimal places, `ERC20` only):** `XAUT` (styled distinctly as a gold-backed asset — never labeled a stablecoin)
- **13 deposit networks:** `TRC20`, `ERC20`, `BEP20`, `SOL`, `TON`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`, `NEAR`, `SUI`
- **11 withdrawal & payment-channel networks:** `TRC20`, `ERC20`, `BEP20`, `SOL`, `TON`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA` (`NEAR` and `SUI` are deposit-only and receive dedicated double-border styling)
- **45 fiat pricing currencies** (`0`, `2`, or `3` decimal places per ISO-4217 minor units)
- **9 canonical invoice states:** `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled` (plus late-settlement `paid_late` indicator)

See [Supported Currencies](https://paymos.io/docs/supported-currencies) for the live Paymos matrix.

---

## Server Integration (`cytoscape-paymos/server`)

All Paymos credentials (`pk_*`, `rk_*`, webhook secrets) stay strictly on the server. The browser entrypoint rejects any credential-shaped keys or prefixes with `PaymosBrowserCredentialError`.

### Merchant API v1 Client & Snapshot Loader

```ts
import { PaymosServerClient } from "cytoscape-paymos/server";

const client = new PaymosServerClient({
  // Payment key (pk_*) for invoices, refunds, payment channels, deposits, and sandbox helpers
  apiKey: process.env.PAYMOS_PAYMENT_KEY!,
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!,
  // Optional Payout key (rk_*) for balances and withdrawals on the same client
  payoutApiKey: process.env.PAYMOS_PAYOUT_KEY,
  payoutApiSecret: process.env.PAYMOS_PAYOUT_SECRET,
});

// Fetch a validated multi-entity snapshot ready for browser cy.paymos().loadSnapshot()
const snapshot = await client.fetchGraphSnapshot({
  projectId: "prj_store_main",
  limit: 50,
});
```

Supported Merchant API v1 endpoints:
- `getTime()` (`GET /v1/time`, unsigned)
- `getBalances()` (`GET /v1/balances`, Payout `rk_*` key only)
- `createInvoice`, `getInvoice`, `listInvoices`, `confirmInvoicePayment`, `cancelInvoice`
- `createPaymentChannel`, `getPaymentChannel`, `listPaymentChannels`, `blockPaymentChannel`, `unblockPaymentChannel`
- `getPaymentChannelDeposit`, `listPaymentChannelDeposits`
- `createWithdrawal`, `getWithdrawal`, `listWithdrawals`, `cancelWithdrawal`
- `createRefund`, `getRefund`, `listRefunds` (Payment `pk_*` key)
- `simulateSandboxInvoicePayment`, `simulateSandboxWithdrawalCompletion`, `simulateSandboxRefund`, `simulateSandboxPaymentChannelDeposit` (sandbox `pk_test_*` / `rk_test_*` only)
- `fetchGraphSnapshot` (aggregates invoices, channels, deposits, refunds, and withdrawals for Cytoscape)

All authenticated requests use canonical Paymos request signing (`Authorization` header formatted as `HMAC-SHA256 {api_key}:{signature}` plus `X-Request-Timestamp`), RFC 3986 query sorting, DNS-pinned `node:https`/`node:http` SSRF validation (allowlist-first IPv6 `2000::/3` minus special-purpose subranges + full IPv4 private/reserved denylist), 3xx redirect bans, wall-clock Slowloris deadlines, and a `1 MiB` response cap.

### Webhook Handler (Node `http` & Web Fetch)

```ts
import http from "node:http";
import { createPaymosWebhookHandler, InMemoryWebhookReplayStore } from "cytoscape-paymos/server";

const webhookHandler = createPaymosWebhookHandler({
  environment: "live",
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  previousWebhookSecret: process.env.PAYMOS_WEBHOOK_SECRET_PREVIOUS,
  replayStore: new InMemoryWebhookReplayStore({ maxEntries: 10_000 }),
  onWebhookEvent: async (event) => {
    // Push verified event over SSE/WebSocket to browser cy.paymos().applyWebhookEvent(event)
    broadcastToDashboard(event);
  },
});

const server = http.createServer((req, res) => {
  if (req.url === "/webhooks/paymos") {
    void webhookHandler.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
});
```

Webhook security features:
- Constant-time dual-secret HMAC-SHA256 verification on `X-Webhook-Signature` (`t=<unix_seconds>,v1=<hex>`)
- Strict pre-body preflight order: `405` (method) -> `413` (content length) -> `415` (content-encoding / media type) -> `400` (header framing) before reading request body
- `Connection: close` and clean socket teardown inside `res.end(body, cb)` on pre-body errors (`405`/`400`/`413`/`415`), streaming `413`, and Slowloris `408`
- Two-stage min-heap replay store that evicts expired entries before capacity checks and fails closed with `503` instead of evicting unexpired keys
- Strict 1-to-1 validation between `event_type` and `data.status` across `invoice.*`, `withdrawal.*`, and `payment_channel.deposit.*`
- RFC 9457 `application/problem+json` responses with static, non-leaking `detail` strings

---

## Security & Redaction Guarantees

- **Browser-safe scrubbing:** `PaymosRedactor`, `redactObject`, `scrubPaymosGraphData`, and `exportPaymosGraphJson(cy)` run in `O(N)` time, handle circular references and nesting depth `> 16` (fail-closed to `[REDACTED]`), scrub `Map`, `Set`, `Error`, `URL`, `URLSearchParams`, `Headers`, object keys, ANSI/VT500 escape obfuscation, and multi-scheme HTTP credentials, and reject `javascript:`/`vbscript:`/`data:` URIs.
- **Hosted Checkout URL pinning:** `validatePaymosCheckoutUrl(url, invoiceId?)` accepts only `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}` (exact host, no credentials, no port, no query, no fragment, no percent-encoding, no path traversal).
- **Exact decimal arithmetic:** All currency totals in `eles.paymosSummary()` use `BigInt` minor-unit scaling (`addDecimalStrings`) with zero IEEE-754 floating-point math.

For vulnerability reporting, see [SECURITY.md](./SECURITY.md) or email `security@paymos.io`.

---

## Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## License

MIT © [Paymos Labs](https://paymos.io)
