/**
 * Zero-dependency structural TypeScript definitions for Cytoscape.js 3.x
 * compatible with real `cytoscape@^3.26.0` and `@types/cytoscape` under
 * `--strict --exactOptionalPropertyTypes --skipLibCheck false`.
 *
 * Zero imports of external graph packages or Node built-ins.
 */

import type {
  PaymosAssetClass,
  PaymosDepositOnlyNetwork,
  PaymosGoldBackedAsset,
  PaymosInvoiceStatus,
  PaymosStablecoin,
} from "./catalog.js";
import type {
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelRecord,
  PaymosRefundRecord,
  PaymosWithdrawalRecord,
} from "./types.js";

/** Cytoscape.js 3.x extension namespace accepted by `cytoscape(type, name, fn)`. */
export type CytoscapeExtensionType = "core" | "collection" | "layout" | "renderer";

/**
 * Structural Cytoscape.js 3.x static registrar passed to `register(cytoscape)`
 * via `cytoscape.use(cytoscapePaymos)`.
 */
export type CytoscapeStaticLike = (
  type: CytoscapeExtensionType,
  name: string,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  extension: any,
) => unknown;

/** Minimal structural element definition accepted by `cy.add(...)`. */
export interface CytoscapeElementDefinition {
  readonly group?: "nodes" | "edges";
  readonly data: Record<string, unknown> & {
    readonly id: string;
    readonly source?: string;
    readonly target?: string;
  };
  readonly classes?: string;
}

/** Structural Cytoscape.js 3.x stylesheet entry (`selector` + CSS `style` properties). */
export interface CytoscapeStylesheetEntry {
  selector: string;
  style: Record<string, string | number>;
}

/** Minimal structural Cytoscape.js 3.x singular element interface. */
export interface CytoscapeElementLike {
  id(): string;
  isNode(): boolean;
  isEdge(): boolean;
  data(): unknown;
  data(name: string): unknown;
  data(obj: Record<string, unknown>): unknown;
  addClass?(classes: string): unknown;
  removeClass?(classes: string): unknown;
  hasClass?(className: string): boolean;
  classes?(): unknown;
}

/** Minimal structural Cytoscape.js 3.x collection interface. */
export interface CytoscapeCollectionLike {
  readonly length: number;
  empty?(): boolean;
  data?(): unknown;
  data?(name: string): unknown;
  data?(obj: Record<string, unknown>): unknown;
  addClass?(classes: string): unknown;
  removeClass?(classes: string): unknown;
  forEach(fn: (ele: CytoscapeElementLike, index: number) => void): unknown;
}

/** Minimal structural Cytoscape.js 3.x Core instance interface. */
export interface CytoscapeCoreLike {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  add(eles: any): CytoscapeCollectionLike;
  getElementById(id: string): CytoscapeCollectionLike;
  elements(selector?: string): CytoscapeCollectionLike;
  nodes(selector?: string): CytoscapeCollectionLike;
  edges(selector?: string): CytoscapeCollectionLike;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  remove(eles: any): CytoscapeCollectionLike;
  batch(callback: () => void): void;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  style?(...args: any[]): unknown;
}

export type PaymosGraphNodeKind =
  | "merchant"
  | "project"
  | "invoice"
  | "payment_channel"
  | "asset_network"
  | "currency"
  | "channel_deposit"
  | "withdrawal"
  | "refund"
  | "settlement";

export type PaymosGraphEdgeKind =
  | "owns_invoice"
  | "owns_channel"
  | "routes_via"
  | "priced_in"
  | "accepts_on"
  | "settled_by"
  | "received_deposit"
  | "deposited_via"
  | "payout_via"
  | "refunded_by"
  | "refund_via";

export interface PaymosGraphNodeData {
  readonly id: string;
  readonly label: string;
  readonly paymosKind: PaymosGraphNodeKind;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly status?: string;
  readonly statusCategory?: "open" | "settled" | "failed" | "unknown";
  readonly isFinal?: boolean;
  readonly paidLate?: boolean;
  readonly paidLateAt?: number;
  readonly invoiceId?: string;
  readonly projectId?: string;
  readonly channelId?: string;
  readonly depositId?: string;
  readonly withdrawalId?: string;
  readonly refundId?: string;
  readonly externalOrderId?: string;
  readonly externalId?: string;
  readonly clientId?: string;
  readonly amount?: string;
  readonly gross?: string;
  readonly fee?: string;
  readonly net?: string;
  readonly currency?: string;
  readonly assetClass?: PaymosAssetClass;
  readonly isStablecoin?: boolean;
  readonly isGoldBacked?: boolean;
  readonly network?: string;
  readonly networkDisplayName?: string;
  readonly chainId?: number | string | null;
  readonly depositOnly?: boolean;
  readonly withdrawalSupported?: boolean;
  readonly decimals?: 0 | 2 | 3 | 6;
  readonly checkoutUrl?: string;
  readonly explorerUrl?: string | null;
  readonly txHash?: string;
  readonly paymentAddress?: string;
  readonly destinationAddress?: string;
  readonly refundMode?: "full" | "overpayment";
  readonly isAcceptingPayments?: boolean;
  readonly isFullyProvisioned?: boolean;
  readonly appliedFeePercent?: number;
  readonly customerFeePercent?: number;
  readonly createdAt?: number;
  readonly updatedAt?: number;
  readonly expiresAt?: number;
  readonly completedAt?: number;
  readonly confirmedAt?: number;
  readonly lastOccurredAt?: number;
  readonly lastEventId?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface PaymosGraphEdgeData {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  readonly label: string;
  readonly edgeKind: PaymosGraphEdgeKind;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly currency?: string;
  readonly network?: string;
  readonly amount?: string;
  readonly status?: string;
}

/** Input bundle of Paymos entities for batch graph construction (`loadSnapshot` / `buildPaymosGraphElements`). */
export interface PaymosGraphSnapshot {
  readonly invoices?: readonly (PaymosInvoiceState | Record<string, unknown>)[] | undefined;
  readonly paymentChannels?: readonly (PaymosPaymentChannelRecord | Record<string, unknown>)[] | undefined;
  readonly channelDeposits?: readonly (PaymosPaymentChannelDepositRecord | Record<string, unknown>)[] | undefined;
  readonly withdrawals?: readonly (PaymosWithdrawalRecord | Record<string, unknown>)[] | undefined;
  readonly refunds?: readonly (PaymosRefundRecord | Record<string, unknown>)[] | undefined;
}

/** Aggregate summary returned by `eles.paymosSummary()` and `summarizePaymosElements(eles)`. */
export interface PaymosCollectionSummary {
  readonly totalNodes: number;
  readonly totalEdges: number;
  readonly countsByKind: Readonly<Record<PaymosGraphNodeKind, number>>;
  readonly invoicesByStatus: Readonly<Record<PaymosInvoiceStatus, number>>;
  readonly paidLateCount: number;
  readonly environments: readonly PaymosKeyEnvironment[];
  readonly currencies: readonly string[];
  readonly networks: readonly string[];
  readonly stablecoinAssets: readonly PaymosStablecoin[];
  readonly goldBackedAssets: readonly PaymosGoldBackedAsset[];
  readonly depositOnlyNetworks: readonly PaymosDepositOnlyNetwork[];
  readonly totalsByCurrency: Readonly<Record<string, string>>;
}

/** Scrubbed, prototype-pollution-safe exported graph JSON produced by `exportPaymosGraphJson(cy)`. */
export interface PaymosExportedGraphJson {
  readonly schemaVersion: 1;
  readonly package: "cytoscape-paymos";
  readonly elements: Readonly<{
    readonly nodes: readonly Readonly<{
      readonly group: "nodes";
      readonly data: Readonly<Record<string, unknown>>;
      readonly classes: readonly string[];
    }>[];
    readonly edges: readonly Readonly<{
      readonly group: "edges";
      readonly data: Readonly<Record<string, unknown>>;
      readonly classes: readonly string[];
    }>[];
  }>;
  readonly summary: PaymosCollectionSummary;
}
