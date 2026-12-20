import assert from "node:assert/strict";
import test from "node:test";

import cytoscapePaymos, {
  buildPaymosGraphElements,
  createPaymosGraphController,
  exportPaymosGraphJson,
  getPaymosCytoscapeStylesheet,
  PAYMOS_INVOICE_STATUSES,
  PaymosBrowserCredentialError,
  PaymosPartitionConflictError,
  PaymosStateError,
  reconcilePaymosInvoiceEvent,
  reconcilePaymosInvoiceState,
  REDACTED,
  register,
  scrubPaymosGraphData,
  summarizePaymosElements,
  validatePaymosCheckoutUrl,
} from "../dist/esm/index.js";

const PK_LIVE = ["pk_", "live_", "a1b2c3d4e5f6g7h8i9j0k1"].join("");
const SK_LIVE = ["sk_", "live_", "z9y8x7w6v5u4t3s2r1q0p9"].join("");
const WH_SEC = ["wh", "sec_", "abc123def456ghi789jkl0"].join("");

/**
 * Lightweight zero-dependency Cytoscape.js 3.x Core/Collection structural harness
 * matching real Cytoscape 3.x extension registration semantics (`cytoscape(type, name, fn)`).
 */
function createMockCytoscapeEnv() {
  const coreExt = new Map();
  const colExt = new Map();

  function cytoscapeStatic(type, name, fn) {
    if (type === "core") coreExt.set(name, fn);
    if (type === "collection") colExt.set(name, fn);
  }
  cytoscapeStatic.use = (ext) => {
    ext(cytoscapeStatic);
  };

  function makeElement(def) {
    const group = def.group ?? (def.data && "source" in def.data ? "edges" : "nodes");
    const dataObj = { ...def.data };
    const classSet = new Set(
      typeof def.classes === "string"
        ? def.classes.trim().split(/\s+/).filter(Boolean)
        : Array.isArray(def.classes)
          ? def.classes
          : [],
    );

    const ele = {
      id: () => String(dataObj.id),
      group: () => group,
      isNode: () => group === "nodes",
      isEdge: () => group === "edges",
      data: (arg) => {
        if (arg === undefined) return dataObj;
        if (typeof arg === "string") return dataObj[arg];
        if (arg && typeof arg === "object") {
          Object.assign(dataObj, arg);
        }
        return ele;
      },
      classes: () => [...classSet],
      addClass: (cls) => {
        for (const c of String(cls).trim().split(/\s+/).filter(Boolean)) classSet.add(c);
        return ele;
      },
      removeClass: (cls) => {
        for (const c of String(cls).trim().split(/\s+/).filter(Boolean)) classSet.delete(c);
        return ele;
      },
      hasClass: (cls) => classSet.has(cls),
      length: 1,
    };
    return ele;
  }

  function makeCollection(items) {
    const col = {
      length: items.length,
      forEach: (cb) => items.forEach(cb),
      toArray: () => [...items],
      filter: (selector) => {
        if (typeof selector !== "string") return makeCollection(items);
        const parts = selector.split(",").map((s) => s.trim());
        const matched = items.filter((ele) =>
          parts.some((p) => (p.startsWith(".") ? ele.hasClass(p.slice(1)) : true)),
        );
        return makeCollection(matched);
      },
    };
    for (const [name, fn] of colExt.entries()) {
      col[name] = fn;
    }
    return col;
  }

  function createCore() {
    const map = new Map();
    let appliedStyle = null;
    const core = {
      add: (input) => {
        const list = Array.isArray(input) ? input : [input];
        const added = [];
        for (const def of list) {
          const ele = makeElement(def);
          map.set(ele.id(), ele);
          added.push(ele);
        }
        return makeCollection(added);
      },
      remove: (col) => {
        const arr = typeof col?.toArray === "function" ? col.toArray() : [];
        for (const ele of arr) map.delete(ele.id());
        return col;
      },
      batch: (fn) => fn(),
      getElementById: (id) => {
        const found = map.get(id);
        return found ?? makeCollection([]);
      },
      elements: (selector) => {
        const all = makeCollection([...map.values()]);
        return selector ? all.filter(selector) : all;
      },
      nodes: () => makeCollection([...map.values()].filter((e) => e.isNode())),
      edges: () => makeCollection([...map.values()].filter((e) => e.isEdge())),
      style: (sheet) => {
        if (sheet !== undefined) appliedStyle = sheet;
        return appliedStyle;
      },
    };
    for (const [name, fn] of coreExt.entries()) {
      core[name] = fn;
    }
    return core;
  }

  return { cytoscapeStatic, createCore };
}

test("cytoscape.use(cytoscapePaymos) registers cy.paymos() and eles.paymosSummary()", () => {
  const { cytoscapeStatic, createCore } = createMockCytoscapeEnv();
  assert.equal(cytoscapePaymos, register);
  cytoscapeStatic.use(cytoscapePaymos);

  const cy = createCore();
  const ctrl = cy.paymos({ environment: "live", applyStylesheet: true, defaultProjectId: "prj_main" });
  assert.equal(ctrl.environment, "live");
  assert.ok(Array.isArray(cy.style()));
  assert.equal(cy.paymos(), ctrl); // singleton per Core

  const res = ctrl.reconcileInvoice({
    invoice_id: "inv_alpha_1",
    project_id: "prj_main",
    status: "paid",
    is_final: true,
    is_test: false,
    amount: "125.50",
    currency: "USDT",
    network: "TRC20",
    payment_url: "https://pay.paymos.io/i/inv_alpha_1",
    payment: {
      network: "TRC20",
      currency: "USDT",
      chain_id: 728126428,
      expected: "125.50",
      paid: "125.50",
      tx_hash: "0xabc123def456",
    },
    created_at: 1700000000,
    updated_at: 1700000100,
  });
  assert.equal(res.applied, true);
  assert.equal(ctrl.getCheckoutUrl("inv_alpha_1"), "https://pay.paymos.io/i/inv_alpha_1");

  const summary = cy.elements().paymosSummary();
  assert.equal(summary.countsByKind.project, 1);
  assert.equal(summary.countsByKind.invoice, 1);
  assert.equal(summary.countsByKind.asset_network, 1);
  assert.equal(summary.countsByKind.settlement, 1);
  assert.equal(summary.invoicesByStatus.paid, 1);
  assert.equal(summary.totalsByCurrency.USDT, "125.50");
  assert.deepEqual([...summary.stablecoinAssets], ["USDT"]);
  assert.deepEqual([...summary.goldBackedAssets], []);
  assert.deepEqual([...summary.environments], ["live"]);

  ctrl.clear();
  assert.equal(cy.elements().length, 0);
  ctrl.destroy();
});

test("rejects browser credentials with PaymosBrowserCredentialError", () => {
  const { cytoscapeStatic, createCore } = createMockCytoscapeEnv();
  cytoscapeStatic.use(cytoscapePaymos);
  const cy = createCore();

  assert.throws(() => cy.paymos({ apiKey: PK_LIVE }), PaymosBrowserCredentialError);
  assert.throws(() => cy.paymos({ apiSecret: SK_LIVE }), PaymosBrowserCredentialError);
  assert.throws(() => cy.paymos({ webhookSecret: WH_SEC }), PaymosBrowserCredentialError);
  assert.throws(() => cy.paymos({ defaultProjectId: PK_LIVE }), PaymosBrowserCredentialError);
});

test("all 5 Paymos entity types, XAUT gold-backed asset, NEAR/SUI deposit-only rails, and partition isolation", () => {
  const { createCore } = createMockCytoscapeEnv();
  const cy = createCore();
  const ctrl = createPaymosGraphController(cy, { defaultProjectId: "prj_1" });

  // Load multi-entity snapshot across live partition
  const els = ctrl.loadSnapshot({
    invoices: [
      {
        invoice_id: "inv_xaut_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
        amount: "1.250000",
        currency: "XAUT",
        network: "ERC20",
        created_at: 1700000000,
        updated_at: 1700000050,
      },
      {
        invoice_id: "inv_near_1",
        project_id: "prj_1",
        status: "confirming",
        is_final: false,
        is_test: false,
        amount: "50.00",
        currency: "USDC",
        network: "NEAR",
        created_at: 1700000000,
        updated_at: 1700000050,
      },
    ],
    paymentChannels: [
      {
        id: "pch_1",
        project_id: "prj_1",
        external_id: "cust_42",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: false,
        applied_fee_percent: 0.5,
        customer_fee_percent: 0,
        networks: [
          {
            network: "TRC20",
            status: "active",
            address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
            tokens: [{ symbol: "USDT", minimum_deposit: "1.00" }],
          },
        ],
        created_at: 1700000000,
        updated_at: 1700000000,
      },
    ],
    channelDeposits: [
      {
        id: "pcd_1",
        payment_channel_id: "pch_1",
        project_id: "prj_1",
        status: "confirmed",
        is_test: false,
        currency: "USDT",
        network: "TRC20",
        gross: "25.00",
        tx_hash: "0xdep001",
      },
    ],
    withdrawals: [
      {
        withdrawal_id: "wdr_1",
        external_order_id: "payout_1",
        status: "completed",
        is_final: true,
        is_test: false,
        currency: "USDT",
        network: "TRC20",
        amount: "10.00",
        destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
        created_at: 1700000100,
      },
    ],
    refunds: [
      {
        withdrawal_id: "wdr_ref_1",
        invoice_id: "inv_xaut_1",
        project_id: "prj_1",
        mode: "overpayment",
        external_order_id: "ref_1",
        status: "completed",
        is_final: true,
        is_test: false,
        currency: "XAUT",
        network: "ERC20",
        amount: "0.050000",
        first_sender: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
        type: "refund",
        created_at: 1700000200,
      },
    ],
  });

  assert.ok(els.length >= 10);
  const summary = ctrl.summary();
  assert.equal(summary.countsByKind.invoice, 2);
  assert.equal(summary.countsByKind.payment_channel, 1);
  assert.equal(summary.countsByKind.channel_deposit, 1);
  assert.equal(summary.countsByKind.withdrawal, 1);
  assert.equal(summary.countsByKind.refund, 1);
  assert.deepEqual([...summary.goldBackedAssets], ["XAUT"]);
  assert.deepEqual([...summary.stablecoinAssets], ["USDC", "USDT"]);
  assert.deepEqual([...summary.depositOnlyNetworks], ["NEAR"]);

  // Verify XAUT rail node is NEVER labeled a stablecoin
  const xautRail = cy.getElementById("paymos:live:rail:XAUT:ERC20");
  assert.equal(xautRail.data("isGoldBacked"), true);
  assert.equal(xautRail.data("isStablecoin"), false);
  assert.equal(xautRail.data("assetClass"), "gold_backed");
  assert.equal(xautRail.data("decimals"), 6);

  // Verify NEAR rail is flagged deposit-only
  const nearRail = cy.getElementById("paymos:live:rail:USDC:NEAR");
  assert.equal(nearRail.data("depositOnly"), true);
  assert.equal(nearRail.data("withdrawalSupported"), false);

  // Partition conflict on pinned controller
  const liveCy = createCore();
  const liveCtrl = createPaymosGraphController(liveCy, { environment: "live" });
  assert.throws(
    () =>
      liveCtrl.reconcileInvoice({
        invoice_id: "inv_sand_1",
        status: "awaiting_client",
        is_final: false,
        is_test: true,
        created_at: 1700000000,
      }),
    PaymosPartitionConflictError,
  );

  // Unpinned snapshot keeps live & sandbox partitions isolated with distinct node IDs
  const dualEls = buildPaymosGraphElements({
    invoices: [
      { invoice_id: "inv_same", status: "paid", is_final: true, is_test: false, created_at: 1700000000 },
      { invoice_id: "inv_same", status: "paid", is_final: true, is_test: true, created_at: 1700000000 },
    ],
  });
  const ids = dualEls.map((e) => e.data.id);
  assert.ok(ids.includes("paymos:live:invoice:inv_same"));
  assert.ok(ids.includes("paymos:test:invoice:inv_same"));
});

test("monotonic 9-state reconciliation: reorg rewind, stale/untimestamped rejection, immutable expires_at, paid_late, cancelled-only-from-awaiting_client, atomic domain", () => {
  // 1. awaiting_client -> cancelled is valid; awaiting_payment -> cancelled is INVALID
  const awaitingClient = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_cancel_ok",
    status: "awaiting_client",
    is_final: false,
    is_test: true,
    expires_at: 1700001000,
    updated_at: 1700000100,
  }).invoice;
  const cancelledOk = reconcilePaymosInvoiceState(awaitingClient, {
    invoice_id: "inv_cancel_ok",
    status: "cancelled",
    is_final: true,
    is_test: true,
    updated_at: 1700000200,
  });
  assert.equal(cancelledOk.applied, true);
  assert.equal(cancelledOk.invoice.status, "cancelled");
  assert.equal(cancelledOk.invoice.expires_at, 1700001000);

  const awaitingPayment = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_cancel_bad",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    expires_at: 1700001000,
    updated_at: 1700000100,
  }).invoice;
  const cancelledBad = reconcilePaymosInvoiceState(awaitingPayment, {
    invoice_id: "inv_cancel_bad",
    status: "cancelled",
    is_final: true,
    is_test: true,
    updated_at: 1700000200,
  });
  assert.equal(cancelledBad.applied, false);
  assert.equal(cancelledBad.reason, "monotonic_status_preserved");

  // 2. Stored expires_at is immutable once set
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(awaitingPayment, {
        invoice_id: "inv_cancel_bad",
        status: "confirming",
        is_final: false,
        is_test: true,
        expires_at: 1700009999,
        updated_at: 1700000200,
      }),
    PaymosStateError,
  );

  // 3. Stale & untimestamped rejection on non-terminal & same-terminal transitions
  const confirming = reconcilePaymosInvoiceState(awaitingPayment, {
    invoice_id: "inv_cancel_bad",
    status: "confirming",
    is_final: false,
    is_test: true,
    updated_at: 1700000300,
  }).invoice;

  const staleNonTerminal = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_cancel_bad",
    status: "underpaid_waiting",
    is_final: false,
    is_test: true,
    updated_at: 1700000250,
  });
  assert.equal(staleNonTerminal.applied, false);
  assert.equal(staleNonTerminal.reason, "stale_event_ignored");

  const untimestampedNonTerminal = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_cancel_bad",
    status: "underpaid_waiting",
    is_final: false,
    is_test: true,
  });
  assert.equal(untimestampedNonTerminal.applied, false);
  assert.equal(untimestampedNonTerminal.reason, "stale_event_ignored");

  // 4. Canonical Paymos reorg rewind (confirming -> awaiting_payment) requires non-stale timestamp;
  //    terminal paid -> confirming is ALWAYS rejected (terminal immutability).
  const staleReorg = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_cancel_bad",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    updated_at: 1700000200,
  });
  assert.equal(staleReorg.applied, false);
  assert.equal(staleReorg.reason, "stale_event_ignored");

  const untimestampedReorg = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_cancel_bad",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
  });
  assert.equal(untimestampedReorg.applied, false);
  assert.equal(untimestampedReorg.reason, "stale_event_ignored");

  const validReorg = reconcilePaymosInvoiceState(confirming, {
    invoice_id: "inv_cancel_bad",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    updated_at: 1700000400,
  });
  assert.equal(validReorg.applied, true);
  assert.equal(validReorg.reorgRewound, true);
  assert.equal(validReorg.reason, "reorg_rewound");
  assert.equal(validReorg.invoice.status, "awaiting_payment");

  const paid = reconcilePaymosInvoiceState(validReorg.invoice, {
    invoice_id: "inv_cancel_bad",
    status: "paid",
    is_final: true,
    is_test: true,
    updated_at: 1700000500,
  }).invoice;

  const terminalRewindBlocked = reconcilePaymosInvoiceState(paid, {
    invoice_id: "inv_cancel_bad",
    status: "confirming",
    is_final: false,
    is_test: true,
    updated_at: 1700000600,
  });
  assert.equal(terminalRewindBlocked.applied, false);
  assert.equal(terminalRewindBlocked.reason, "monotonic_status_preserved");

  // 5. Same-terminal untimestamped update rejected
  const untimestampedSameTerm = reconcilePaymosInvoiceState(paid, {
    invoice_id: "inv_cancel_bad",
    status: "paid",
    is_final: true,
    is_test: true,
  });
  assert.equal(untimestampedSameTerm.applied, false);

  // 6. invoice.paid_late full validation: is_final === true, paid_late_at >= expires_at
  const expired = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_late_1",
    status: "expired",
    is_final: true,
    is_test: true,
    expires_at: 1700001000,
    updated_at: 1700001000,
  }).invoice;

  // paid_late_at < expires_at MUST throw
  assert.throws(
    () =>
      reconcilePaymosInvoiceEvent(expired, {
        event_id: "evt_late_bad_ts",
        event_type: "invoice.paid_late",
        occurred_at: 1700000900,
        data: {
          invoice_id: "inv_late_1",
          status: "expired",
          is_final: true,
          is_test: true,
          paid_late_at: 1700000950,
        },
      }),
    RangeError,
  );

  // paid_late with is_final: false MUST throw
  assert.throws(
    () =>
      reconcilePaymosInvoiceEvent(expired, {
        event_id: "evt_late_bad_final",
        event_type: "invoice.paid_late",
        occurred_at: 1700001500,
        data: {
          invoice_id: "inv_late_1",
          status: "expired",
          is_final: false,
          is_test: true,
          paid_late_at: 1700001500,
        },
      }),
    RangeError,
  );

  // Valid paid_late with omitted paid_late_at (falls back to occurred_at >= expires_at)
  const lateOk = reconcilePaymosInvoiceEvent(expired, {
    event_id: "evt_late_ok",
    event_type: "invoice.paid_late",
    occurred_at: 1700001500,
    data: {
      invoice_id: "inv_late_1",
      status: "expired",
      is_final: true,
      is_test: true,
    },
  });
  assert.equal(lateOk.applied, true);
  assert.equal(lateOk.invoice.status, "expired");
  assert.equal(lateOk.invoice.paid_late_at, 1700001500);

  // 7. Omitted data.status inference on invoice.paid webhook + atomic same-domain (amount, currency)
  const fiatInv = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_fiat_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    amount: "100.00",
    currency: "USD",
    updated_at: 1700000100,
  }).invoice;

  const cryptoPaidWebhook = reconcilePaymosInvoiceEvent(fiatInv, {
    event_id: "evt_inferred_paid",
    event_type: "invoice.paid",
    occurred_at: 1700000200,
    data: {
      invoice_id: "inv_fiat_1",
      is_test: true,
      payment: {
        currency: "USDT",
        network: "TRC20",
        expected: "100.25",
        paid: "100.25",
      },
    },
  });
  assert.equal(cryptoPaidWebhook.applied, true);
  assert.equal(cryptoPaidWebhook.invoice.status, "paid");
  // MUST NOT overwrite fiat order amount/currency with crypto payment amount/currency!
  assert.equal(cryptoPaidWebhook.invoice.amount, "100.00");
  assert.equal(cryptoPaidWebhook.invoice.currency, "USD");
  assert.equal(cryptoPaidWebhook.invoice.payment?.currency, "USDT");
  assert.equal(cryptoPaidWebhook.invoice.payment?.paid, "100.25");
});

test("getPaymosCytoscapeStylesheet covers all 9 statuses, paid_late, 4 stablecoins vs XAUT, and deposit-only networks", () => {
  for (const theme of ["light", "dark"]) {
    const sheet = getPaymosCytoscapeStylesheet({ theme });
    const selectors = sheet.map((r) => r.selector);
    for (const status of PAYMOS_INVOICE_STATUSES) {
      assert.ok(
        selectors.includes(`node.paymos-status-${status}`),
        `Missing stylesheet rule for status ${status} in ${theme}`,
      );
    }
    assert.ok(selectors.includes("node.paymos-paid-late"));
    assert.ok(selectors.includes("node.paymos-asset-xaut"));
    assert.ok(selectors.includes("node.paymos-asset-class-gold_backed"));
    assert.ok(selectors.includes("node.paymos-asset-class-stablecoin"));
    assert.ok(selectors.includes("node.paymos-deposit-only"));
    assert.ok(selectors.includes("node.paymos-network-near"));
    assert.ok(selectors.includes("node.paymos-network-sui"));
  }
});

test("validatePaymosCheckoutUrl fails closed on every unsafe variant", () => {
  const ok1 = validatePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_abc123", "inv_abc123");
  assert.equal(ok1.valid, true);
  const ok2 = validatePaymosCheckoutUrl("https://pay.paymos.io/i/inv_abc123", "inv_abc123");
  assert.equal(ok2.valid, true);

  const badUrls = [
    ["javascript:alert(1)", "inv_abc123"],
    ["http://pay.paymos.io/i/inv_abc123", "inv_abc123"],
    ["https://evil.example/i/inv_abc123", "inv_abc123"],
    ["https://pay.paymos.io:443/i/inv_abc123", "inv_abc123"],
    ["https://user@pay.paymos.io/i/inv_abc123", "inv_abc123"],
    ["https://pay.paymos.io./i/inv_abc123", "inv_abc123"],
    ["https://pay.paymos.io/i/inv_abc123?next=evil", "inv_abc123"],
    ["https://pay.paymos.io/i/inv_abc123#frag", "inv_abc123"],
    ["https://pay.paymos.io/i/inv_abc123%2fextra", "inv_abc123"],
    ["https://pay.paymos.io/i/../inv_abc123", "inv_abc123"],
    ["https://pay.paymos.io/i/inv_other", "inv_abc123"],
  ];
  for (const [u, invId] of badUrls) {
    assert.equal(validatePaymosCheckoutUrl(u, invId).valid, false, `Should reject ${u}`);
  }
});

test("scrubPaymosGraphData & exportPaymosGraphJson scrub secrets, dangerous URLs, and prototype keys", () => {
  const { createCore } = createMockCytoscapeEnv();
  const cy = createCore();

  const cyclicMeta = {
    note: `leaked=${PK_LIVE}`,
    badLink: "java\tscript:alert(1)",
    checkoutUrl: "javascript:alert(2)",
    explorerUrl: "data:text/html,<script>alert(3)</script>",
    headers: new Headers([["cookie", "sid=SECRET_COOKIE"]]),
    map: new Map([["secret", "RAW_MAP_VAL"]]),
  };
  cyclicMeta.self = cyclicMeta;
  Object.defineProperty(cyclicMeta, "__proto__", {
    value: { polluted: true },
    enumerable: true,
    configurable: true,
  });

  const scrubbed = scrubPaymosGraphData(cyclicMeta);
  const scrubbedJson = JSON.stringify(scrubbed);
  assert.equal(scrubbedJson.includes(PK_LIVE), false);
  assert.equal(scrubbedJson.includes("javascript:"), false);
  assert.equal(scrubbedJson.includes("SECRET_COOKIE"), false);
  assert.equal(scrubbedJson.includes("RAW_MAP_VAL"), false);
  assert.equal(scrubbed.checkoutUrl, REDACTED);
  assert.equal(scrubbed.explorerUrl, REDACTED);
  assert.equal(scrubbed.badLink, REDACTED);
  assert.equal(Object.prototype.hasOwnProperty.call(scrubbed, "__proto__"), false);

  // Add raw rogue node directly into Cytoscape and verify exportPaymosGraphJson scrubs it completely
  cy.add({
    group: "nodes",
    data: {
      id: "rogue_node",
      note: `secret=${SK_LIVE}`,
      checkoutUrl: "javascript:evil()",
      customSecret: "CUSTOM_MARKER_XYZ",
    },
    classes: `tag_${WH_SEC}`,
  });

  const exported = exportPaymosGraphJson(cy, { secrets: ["CUSTOM_MARKER_XYZ"] });
  const serialized = JSON.stringify(exported);
  assert.equal(exported.schemaVersion, 1);
  assert.equal(exported.package, "cytoscape-paymos");
  assert.equal(serialized.includes(SK_LIVE), false);
  assert.equal(serialized.includes(WH_SEC), false);
  assert.equal(serialized.includes("CUSTOM_MARKER_XYZ"), false);
  assert.equal(serialized.includes("javascript:"), false);
  assert.equal(summarizePaymosElements(cy.elements()).totalNodes, 1);
});

test("[H2][H3][H4][M2][M3][M4][M5] Round-1 hostile audit regressions on graph, reconciler, and scrubber", () => {
  // [H2] 14-deep 3-way diamond DAG in scrubPaymosGraphData finishes in O(V+E)
  let dag = { leaf: `leak=${PK_LIVE}`, url: "//evil.example/phish" };
  for (let d = 0; d < 14; d += 1) {
    dag = { a: dag, b: dag, c: dag };
  }
  const t0 = performance.now();
  const scrubbedDag = scrubPaymosGraphData(dag);
  assert.ok(performance.now() - t0 < 200);
  let cur = scrubbedDag;
  for (let d = 0; d < 14; d += 1) cur = cur.a;
  assert.equal(String(cur.leaf).includes(PK_LIVE), false);
  assert.equal(cur.url, REDACTED);

  // [M2] Reject //..., /\..., and \ inside https:// across ALL arbitrary fields,
  // while preserving valid widget external_order_id / external_id values!
  const m2Data = scrubPaymosGraphData({
    id: "n_m2",
    arbitraryNote: "//evil.example/steal",
    backslashRel: "/\\evil.example/steal",
    backslashHttps: "https://pay.paymos.io\\@evil.example/i/inv_1",
    externalOrderId: "WGT_.abc123",
    external_order_id: "order-wgt_123",
    externalId: "wgt_123",
    smuggledOrderId: `wgt_foo ${SK_LIVE}`,
  });
  assert.equal(m2Data.arbitraryNote, REDACTED);
  assert.equal(m2Data.backslashRel, REDACTED);
  assert.equal(m2Data.backslashHttps, REDACTED);
  assert.equal(m2Data.externalOrderId, "WGT_.abc123");
  assert.equal(m2Data.external_order_id, "order-wgt_123");
  assert.equal(m2Data.externalId, "wgt_123");
  assert.equal(String(m2Data.smuggledOrderId).includes(SK_LIVE), false);

  // [M5] Reject cross-domain contradiction between top-level currency (USDT) and fiat order.currency (USD)
  // via BOTH sanitizePaymosInvoiceState and reconcilePaymosInvoiceState!
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(undefined, {
        invoice_id: "inv_m5_bad",
        status: "paid",
        is_final: true,
        is_test: true,
        currency: "USDT",
        order: { amount: "50.00", currency: "USD" },
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(undefined, {
        invoice_id: "inv_m5_bad_amt",
        status: "paid",
        is_final: true,
        is_test: true,
        amount: "49.00",
        currency: "USD",
        order: { amount: "50.00", currency: "USD" },
      }),
    PaymosStateError,
  );

  // [H3] Terminal invoice financial fields, order, currency (even with incoming.order.currency!),
  // network, payment/chain_id, completed_at, and checkout URLs are strictly immutable.
  const termPaid = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_h3_term",
    status: "paid",
    is_final: true,
    is_test: true,
    amount: "100.00",
    currency: "USD",
    network: "TRC20",
    payment_url: "https://pay.paymos.io/i/inv_h3_term",
    order: { amount: "100.00", currency: "USD", external_id: "WGT_.abc123" },
    payment: { currency: "USDT", network: "TRC20", chain_id: 728126428, expected: "100.00", paid: "100.00" },
    completed_at: 1700000100,
    updated_at: 1700000100,
  }).invoice;

  assert.throws(
    () =>
      reconcilePaymosInvoiceState(termPaid, {
        invoice_id: "inv_h3_term",
        status: "paid",
        is_final: true,
        is_test: true,
        order: { amount: "100.00", currency: "EUR" },
        updated_at: 1700000200,
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(termPaid, {
        invoice_id: "inv_h3_term",
        status: "paid",
        is_final: true,
        is_test: true,
        amount: "999.00",
        currency: "USD",
        updated_at: 1700000200,
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(termPaid, {
        invoice_id: "inv_h3_term",
        status: "paid",
        is_final: true,
        is_test: true,
        payment: { currency: "USDT", network: "ERC20", chain_id: 1, expected: "100.00" },
        updated_at: 1700000200,
      }),
    PaymosStateError,
  );
  assert.throws(
    () =>
      reconcilePaymosInvoiceState(termPaid, {
        invoice_id: "inv_h3_term",
        status: "paid",
        is_final: true,
        is_test: true,
        completed_at: 1700009999,
        updated_at: 1700000200,
      }),
    PaymosStateError,
  );

  // [M3] invoice.paid_late requires EXPLICIT is_final === true and validates order/amount/currency even when existing !== undefined
  const termExpired = reconcilePaymosInvoiceState(undefined, {
    invoice_id: "inv_m3_exp",
    status: "expired",
    is_final: true,
    is_test: true,
    amount: "50.00",
    currency: "USD",
    order: { amount: "50.00", currency: "USD" },
    expires_at: 1700001000,
    updated_at: 1700001000,
  }).invoice;

  // Omitted is_final MUST throw
  assert.throws(
    () =>
      reconcilePaymosInvoiceEvent(termExpired, {
        event_id: "evt_m3_no_final",
        event_type: "invoice.paid_late",
        occurred_at: 1700001500,
        data: { invoice_id: "inv_m3_exp", status: "expired", is_test: true },
      }),
    RangeError,
  );
  // Conflicting order amount on paid_late with existing !== undefined MUST throw
  assert.throws(
    () =>
      reconcilePaymosInvoiceEvent(termExpired, {
        event_id: "evt_m3_bad_order",
        event_type: "invoice.paid_late",
        occurred_at: 1700001500,
        data: {
          invoice_id: "inv_m3_exp",
          status: "expired",
          is_final: true,
          is_test: true,
          order: { amount: "999.00", currency: "USD" },
        },
      }),
    PaymosStateError,
  );

  // [H4] loadSnapshot MUST NOT overwrite finalized Cytoscape invoice node with stale confirming invoice
  const { createCore } = createMockCytoscapeEnv();
  const cy = createCore();
  const ctrl = createPaymosGraphController(cy, { environment: "test" });
  ctrl.reconcileInvoice(termPaid);
  assert.equal(cy.getElementById("paymos:test:invoice:inv_h3_term").data("status"), "paid");
  assert.equal(cy.getElementById("paymos:test:invoice:inv_h3_term").data("externalOrderId"), "WGT_.abc123");

  // Reload snapshot containing a stale "confirming" version of the SAME invoice
  ctrl.loadSnapshot({
    invoices: [
      {
        invoice_id: "inv_h3_term",
        status: "confirming",
        is_final: false,
        is_test: true,
        amount: "100.00",
        currency: "USD",
        updated_at: 1700000050,
      },
    ],
  });
  const nodeAfter = cy.getElementById("paymos:test:invoice:inv_h3_term");
  assert.equal(nodeAfter.data("status"), "paid");
  assert.equal(nodeAfter.hasClass("paymos-status-paid"), true);
  assert.equal(nodeAfter.hasClass("paymos-status-confirming"), false);
  // Export preserves clean widget externalOrderId intact
  const exported = exportPaymosGraphJson(cy);
  const invExport = exported.elements.nodes.find((n) => n.data.id === "paymos:test:invoice:inv_h3_term");
  assert.equal(invExport.data.externalOrderId, "WGT_.abc123");

  // [M4] withdrawal.processing rejects non-canonical status "processing" and contradictory is_final
  assert.throws(
    () =>
      ctrl.applyWebhookEvent({
        event_id: "evt_wdr_bad_status",
        event_type: "withdrawal.processing",
        occurred_at: 1700000300,
        data: {
          withdrawal_id: "wdr_m4_1",
          status: "processing",
          is_final: false,
          is_test: true,
          amount: "10.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
        },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      ctrl.applyWebhookEvent({
        event_id: "evt_wdr_bad_final",
        event_type: "withdrawal.processing",
        occurred_at: 1700000300,
        data: {
          withdrawal_id: "wdr_m4_2",
          status: "signed",
          is_final: true,
          is_test: true,
          amount: "10.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
        },
      }),
    RangeError,
  );
});

test("[R2-H1] restoreCleanWidgetOrderIds never unmasks sensitive parent subtrees, rejects lone surrogates, and handles shared DAGs safely", () => {
  // 1) All sensitive parent keys MUST keep descendant external_id / externalOrderId redacted!
  const sensitiveOut = scrubPaymosGraphData({
    secret: { external_id: "hunter2_db_password", externalOrderId: "WGT_.abc123" },
    password: { external_order_id: "root_pass_123" },
    apiKey: { externalId: "my_custom_key_val" },
    token: { externalOrderId: "raw_tok_value" },
    authorization: { external_id: "raw_auth_val" },
    cookie: { external_id: "session_id_xyz" },
  });
  assert.equal(sensitiveOut.secret.external_id, REDACTED);
  assert.equal(sensitiveOut.secret.externalOrderId, REDACTED);
  assert.equal(sensitiveOut.password.external_order_id, REDACTED);
  assert.equal(sensitiveOut.apiKey.externalId, REDACTED);
  assert.equal(sensitiveOut.token.externalOrderId, REDACTED);
  assert.equal(sensitiveOut.authorization.external_id, REDACTED);
  assert.equal(sensitiveOut.cookie.external_id, REDACTED);
  const sensitiveJson = JSON.stringify(sensitiveOut);
  for (const leaked of [
    "hunter2_db_password",
    "WGT_.abc123",
    "root_pass_123",
    "my_custom_key_val",
    "raw_tok_value",
    "raw_auth_val",
    "session_id_xyz",
  ]) {
    assert.equal(sensitiveJson.includes(leaked), false, `Sensitive field leaked: ${leaked}`);
  }

  // 2) Shared DAG object referenced from both public and sensitive parents (both key orders)
  const shared = { external_id: "WGT_.shared1" };
  const dag1 = scrubPaymosGraphData({ pub: shared, secret: shared });
  assert.equal(dag1.pub.external_id, "WGT_.shared1");
  assert.equal(dag1.secret.external_id, REDACTED);

  const dag2 = scrubPaymosGraphData({ secret: shared, pub: shared });
  assert.equal(dag2.pub.external_id, "WGT_.shared1");
  assert.equal(dag2.secret.external_id, REDACTED);

  // 3) Lone surrogate in widget ID is rejected/redacted; clean non-sensitive widget ID preserved
  const surrogateOut = scrubPaymosGraphData({
    externalOrderId: "WGT_\ud800abc",
    order: { external_id: "WGT_.abc123" },
  });
  assert.equal(surrogateOut.externalOrderId, REDACTED);
  assert.equal(surrogateOut.order.external_id, "WGT_.abc123");

  // 4) 14-deep 3-way diamond DAG containing a widget ID stays O(V+E)
  let deepDag = { external_id: "WGT_.dag_leaf" };
  for (let d = 0; d < 14; d += 1) {
    deepDag = { a: deepDag, b: deepDag, c: deepDag };
  }
  const t0 = performance.now();
  const scrubbedDeep = scrubPaymosGraphData(deepDag);
  assert.ok(performance.now() - t0 < 200);
  let cur = scrubbedDeep;
  for (let d = 0; d < 14; d += 1) cur = cur.a;
  assert.equal(cur.external_id, "WGT_.dag_leaf");
});
