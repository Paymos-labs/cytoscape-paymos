/**
 * Accessible Cytoscape.js 3.x stylesheet generator (`getPaymosCytoscapeStylesheet`)
 * coloring:
 * - All 9 canonical Paymos invoice statuses (`awaiting_client`, `awaiting_payment`,
 *   `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`)
 * - `paid_late` badge styling for late settlements on `expired`/`underpaid` invoices
 * - 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) visually separated from gold-backed `XAUT`
 *   (`ERC20`-only — NEVER styled or labeled as a stablecoin)
 * - All 13 deposit networks vs 11 withdrawal/Payment Channel networks (distinct deposit-only
 *   styling for `NEAR` and `SUI`)
 * - Merchant projects, Payment Channels (`active`/`blocked`/`provisioning`), channel deposits,
 *   withdrawals, refunds, settlements, and directed flow edges.
 *
 * 100% browser-safe and zero-dependency.
 */

import {
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import type { CytoscapeStylesheetEntry } from "./cytoscapeTypes.js";

export interface PaymosStylesheetOptions {
  readonly theme?: "light" | "dark" | undefined;
}

/** Accessible WCAG-conscious palette for all 9 canonical Paymos invoice statuses. */
export const PAYMOS_INVOICE_STATUS_COLORS: Readonly<
  Record<PaymosInvoiceStatus, Readonly<{ bg: string; border: string; text: string }>>
> = Object.freeze({
  awaiting_client: Object.freeze({ bg: "#475569", border: "#1E293B", text: "#FFFFFF" }),
  awaiting_payment: Object.freeze({ bg: "#1D4ED8", border: "#1E3A8A", text: "#FFFFFF" }),
  confirming: Object.freeze({ bg: "#B45309", border: "#78350F", text: "#FFFFFF" }),
  underpaid_waiting: Object.freeze({ bg: "#C2410C", border: "#7C2D12", text: "#FFFFFF" }),
  paid: Object.freeze({ bg: "#15803D", border: "#14532D", text: "#FFFFFF" }),
  paid_over: Object.freeze({ bg: "#0F766E", border: "#134E4A", text: "#FFFFFF" }),
  underpaid: Object.freeze({ bg: "#BE123C", border: "#881337", text: "#FFFFFF" }),
  expired: Object.freeze({ bg: "#64748B", border: "#334155", text: "#FFFFFF" }),
  cancelled: Object.freeze({ bg: "#374151", border: "#111827", text: "#F9FAFB" }),
});

/** Network accent colors across all 13 Paymos deposit networks (`NEAR`/`SUI` deposit-only). */
export const PAYMOS_NETWORK_ACCENT_COLORS: Readonly<Record<PaymosDepositNetwork, string>> =
  Object.freeze({
    TRC20: "#B91C1C",
    ERC20: "#4338CA",
    BEP20: "#A16207",
    POLYGON: "#6D28D9",
    ARBITRUM: "#0369A1",
    OPTIMISM: "#DC2626",
    BASE: "#1D4ED8",
    TON: "#0284C7",
    AVAX: "#E11D48",
    SOL: "#7C3AED",
    NEAR: "#047857",
    SUI: "#2563EB",
    PLASMA: "#0E7490",
  });

/**
 * Returns a fresh, accessible Cytoscape.js 3.x stylesheet array covering all 9 canonical
 * invoice states, `paid_late` badges, 4 stablecoins vs gold-backed `XAUT`, and 13 deposit /
 * 11 withdrawal networks (directly assignable to `@types/cytoscape` `StylesheetJson`).
 */
export function getPaymosCytoscapeStylesheet(
  options: PaymosStylesheetOptions = {},
): CytoscapeStylesheetEntry[] {
  const isDark = options?.theme === "dark";
  const labelBg = isDark ? "#0F172A" : "#FFFFFF";
  const edgeText = isDark ? "#E2E8F0" : "#1E293B";
  const edgeLine = isDark ? "#64748B" : "#94A3B8";

  const rules: CytoscapeStylesheetEntry[] = [
    // Base node & edge defaults
    {
      selector: "node.paymos-node",
      style: {
        label: "data(label)",
        "font-family": "system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
        "font-size": 11,
        "font-weight": 600,
        "text-valign": "center",
        "text-halign": "center",
        "text-wrap": "wrap",
        "text-max-width": 140,
        color: "#FFFFFF",
        "background-color": "#334155",
        "border-width": 2,
        "border-color": "#0F172A",
        width: 112,
        height: 46,
        shape: "round-rectangle",
        padding: 8,
      },
    },
    {
      selector: "edge.paymos-edge",
      style: {
        width: 2,
        "line-color": edgeLine,
        "target-arrow-color": edgeLine,
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        label: "data(label)",
        "font-size": 9,
        "font-family": "system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
        color: edgeText,
        "text-background-color": labelBg,
        "text-background-opacity": 0.88,
        "text-background-padding": 2,
        "text-rotation": "autorotate",
      },
    },

    // Environment partition indicators (live vs sandbox/test)
    {
      selector: "node.paymos-env-test",
      style: {
        "border-style": "dashed",
      },
    },
    {
      selector: "node.paymos-env-live",
      style: {
        "border-style": "solid",
      },
    },

    // Root Merchant & Project nodes
    {
      selector: "node.paymos-merchant, node.paymos-project",
      style: {
        shape: "hexagon",
        width: 130,
        height: 56,
        "background-color": "#0F172A",
        "border-color": "#38BDF8",
        "border-width": 3,
        color: "#F8FAFC",
      },
    },

    // Payment Channels (active / blocked / provisioning)
    {
      selector: "node.paymos-channel",
      style: {
        shape: "barrel",
        width: 124,
        height: 48,
        "background-color": "#1E3A8A",
        "border-color": "#60A5FA",
      },
    },
    {
      selector: "node.paymos-channel-active",
      style: {
        "background-color": "#047857",
        "border-color": "#34D399",
      },
    },
    {
      selector: "node.paymos-channel-blocked",
      style: {
        "background-color": "#991B1B",
        "border-color": "#FCA5A5",
      },
    },
    {
      selector: "node.paymos-channel-provisioning",
      style: {
        "background-color": "#92400E",
        "border-color": "#FCD34D",
        "border-style": "dotted",
      },
    },

    // Channel Deposits (confirming / reorged / confirmed)
    {
      selector: "node.paymos-deposit",
      style: {
        shape: "round-tag",
        width: 118,
        height: 42,
      },
    },
    {
      selector: "node.paymos-deposit-confirming",
      style: {
        "background-color": "#B45309",
        "border-color": "#FDE68A",
      },
    },
    {
      selector: "node.paymos-deposit-reorged",
      style: {
        "background-color": "#9A3412",
        "border-color": "#FDBA74",
        "border-style": "dashed",
      },
    },
    {
      selector: "node.paymos-deposit-confirmed",
      style: {
        "background-color": "#15803D",
        "border-color": "#86EFAC",
      },
    },

    // Settlements, Withdrawals, and Refunds
    {
      selector: "node.paymos-settlement",
      style: {
        shape: "ellipse",
        width: 108,
        height: 44,
        "background-color": "#166534",
        "border-color": "#4ADE80",
      },
    },
    {
      selector: "node.paymos-withdrawal",
      style: {
        shape: "vee",
        width: 116,
        height: 52,
        "background-color": "#1E40AF",
        "border-color": "#93C5FD",
      },
    },
    {
      selector: "node.paymos-refund",
      style: {
        shape: "rhomboid",
        width: 118,
        height: 46,
        "background-color": "#7E22CE",
        "border-color": "#D8B4FE",
      },
    },
    {
      selector: "node.paymos-withdrawal-completed",
      style: {
        "background-color": "#15803D",
        "border-color": "#86EFAC",
      },
    },
    {
      selector: "node.paymos-withdrawal-failed, node.paymos-withdrawal-cancelled",
      style: {
        "background-color": "#991B1B",
        "border-color": "#FCA5A5",
      },
    },

    // Asset/Network Rails: 4 Stablecoins vs Gold-Backed XAUT (strictly distinct!) vs Fiat
    {
      selector: "node.paymos-rail",
      style: {
        shape: "diamond",
        width: 116,
        height: 64,
        "border-width": 3,
      },
    },
    {
      selector: "node.paymos-asset-class-stablecoin",
      style: {
        "background-color": "#0F766E",
        "border-color": "#5EEAD4",
        color: "#FFFFFF",
      },
    },
    {
      selector: "node.paymos-asset-class-gold_backed",
      style: {
        shape: "octagon",
        "background-color": "#A16207",
        "border-color": "#FDE047",
        "border-width": 4,
        color: "#FFFBEB",
      },
    },
    {
      selector: "node.paymos-currency",
      style: {
        shape: "ellipse",
        width: 96,
        height: 40,
        "background-color": "#334155",
        "border-color": "#CBD5E1",
        color: "#F8FAFC",
      },
    },

    // Deposit-only networks (`NEAR`, `SUI` — excluded from the 11 withdrawal & channel networks)
    {
      selector: "node.paymos-deposit-only",
      style: {
        "border-style": "double",
        "border-width": 4,
      },
    },
  ];

  // Explicit per-stablecoin accent rules (USDT, USDC, USD1, DAI — 4 stablecoins)
  for (const stable of PAYMOS_STABLECOINS) {
    const bgMap: Record<(typeof PAYMOS_STABLECOINS)[number], string> = {
      USDT: "#0D9488",
      USDC: "#2563EB",
      USD1: "#0284C7",
      DAI: "#D97706",
    };
    rules.push({
      selector: `node.paymos-asset-${stable.toLowerCase()}`,
      style: {
        "background-color": bgMap[stable],
      },
    });
  }

  // Explicit gold-backed XAUT rule (ERC20-only; distinct gold styling, NEVER a stablecoin)
  rules.push({
    selector: "node.paymos-asset-xaut",
    style: {
      shape: "octagon",
      "background-color": "#B45309",
      "border-color": "#FACC15",
      "border-width": 4,
      color: "#FFFBEB",
    },
  });

  // Explicit rules for all 13 deposit networks (11 withdrawal + 2 deposit-only NEAR/SUI)
  for (const network of PAYMOS_DEPOSIT_NETWORKS) {
    const isDepositOnly = (PAYMOS_DEPOSIT_ONLY_NETWORKS as readonly string[]).includes(network);
    rules.push({
      selector: `node.paymos-network-${network.toLowerCase()}`,
      style: {
        "border-color": PAYMOS_NETWORK_ACCENT_COLORS[network],
        ...(isDepositOnly ? { "border-style": "double", "border-width": 4 } : {}),
      },
    });
  }

  // Explicit accessible rules for ALL 9 canonical Paymos invoice statuses
  for (const status of PAYMOS_INVOICE_STATUSES) {
    const palette = PAYMOS_INVOICE_STATUS_COLORS[status];
    rules.push({
      selector: `node.paymos-status-${status}`,
      style: {
        "background-color": palette.bg,
        "border-color": palette.border,
        color: palette.text,
      },
    });
  }

  // `paid_late` badge rule on terminal `expired`/`underpaid` invoices that received a late transfer
  rules.push({
    selector: "node.paymos-paid-late",
    style: {
      "border-color": "#F59E0B",
      "border-width": 4,
      "border-style": "double",
    },
  });

  // Edge kinds
  rules.push(
    {
      selector: "edge.paymos-edge-settled_by, edge.paymos-edge-received_deposit",
      style: {
        "line-color": "#15803D",
        "target-arrow-color": "#15803D",
      },
    },
    {
      selector: "edge.paymos-edge-refunded_by, edge.paymos-edge-refund_via",
      style: {
        "line-color": "#7E22CE",
        "target-arrow-color": "#7E22CE",
        "line-style": "dashed",
      },
    },
    {
      selector: "edge.paymos-edge-payout_via",
      style: {
        "line-color": "#1D4ED8",
        "target-arrow-color": "#1D4ED8",
      },
    },
  );

  return rules.map((r) => ({ selector: r.selector, style: { ...r.style } }));
}
