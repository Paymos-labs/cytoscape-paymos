/**
 * Browser-safe Cytoscape.js 3.x extension for Paymos (`cytoscape-paymos`):
 * - Standard extension registrar `register(cytoscape)` (`cytoscape.use(cytoscapePaymos)`)
 *   registering `cy.paymos(options?)` (`PaymosGraphController`) and `eles.paymosSummary()`.
 * - Deterministic Paymos payment topology mapping (`Merchant Project -> Invoices /
 *   Payment Channels -> Asset/Network Rails -> Settlements / Refunds / Deposits / Withdrawals`).
 * - Strict `live`/`sandbox` (`is_test`) partition isolation.
 * - Monotonic 9-state invoice lifecycle reconciliation (`reconcileInvoice` / `applyWebhookEvent`).
 * - Fail-closed Hosted Checkout URL binding (`validatePaymosCheckoutUrl`).
 * - Complete `O(N)` secret scrubbing across ALL graph node/edge `data` fields and
 *   pure `exportPaymosGraphJson(cy)` (zero raw secrets, zero `javascript:` URLs,
 *   prototype-pollution safe).
 *
 * 100% browser-safe and zero-dependency (no Node builtins, globals, or hard Cytoscape imports).
 */

import {
  addDecimalStrings,
  getInvoiceStatusCategory,
  getPaymosAssetClass,
  getPaymosCurrencyDecimals,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosStablecoin,
  isPaymosTerminalInvoiceStatus,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_NETWORK_DISPLAY_NAMES,
  validatePaymosCheckoutUrl,
  type PaymosDepositNetwork,
  type PaymosDepositOnlyNetwork,
  type PaymosGoldBackedAsset,
  type PaymosInvoiceStatus,
  type PaymosStablecoin,
} from "./catalog.js";
import type {
  CytoscapeCollectionLike,
  CytoscapeCoreLike,
  CytoscapeElementDefinition,
  CytoscapeElementLike,
  CytoscapeStaticLike,
  CytoscapeStylesheetEntry,
  PaymosCollectionSummary,
  PaymosExportedGraphJson,
  PaymosGraphEdgeKind,
  PaymosGraphNodeKind,
  PaymosGraphSnapshot,
} from "./cytoscapeTypes.js";
import {
  PaymosBrowserCredentialError,
  PaymosPartitionConflictError,
  PaymosStateError,
} from "./problemDetails.js";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  formatInvoicePartitionKey,
  isCanonicalNonNegativeDecimal18,
  isPlainRecord,
  normalizePaymosEnvironment,
  normalizePaymentChannelDepositRecord,
  normalizePaymentChannelRecord,
  normalizeRefundRecord,
  normalizeWithdrawalRecord,
  reconcilePaymosInvoiceEvent,
  reconcilePaymosInvoiceState,
  sanitizePaymosInvoiceState,
} from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isCleanAllowingWidgetToken,
  isSensitiveObjectKey,
  REDACTED,
  redactObject,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";
import { getPaymosCytoscapeStylesheet, type PaymosStylesheetOptions } from "./stylesheet.js";
import type {
  PaymosEnvironmentInput,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelRecord,
  PaymosReconcileInvoiceResult,
  PaymosReconcileWebhookEnvelope,
  PaymosRefundRecord,
  PaymosWithdrawalRecord,
} from "./types.js";

export interface PaymosGraphControllerOptions {
  /**
   * Optional strict environment pin (`"live"`, `"test"`, or `"sandbox"`).
   * When set, any entity or webhook with a mismatched `is_test` throws `PaymosPartitionConflictError`.
   * When omitted, both `"live"` and `"test"` partitions are supported in strictly isolated subgraphs.
   */
  readonly environment?: PaymosEnvironmentInput | undefined;
  /** Optional default `prj_*` project ID used when an entity omits `project_id`. */
  readonly defaultProjectId?: string | undefined;
  /** Automatically apply `getPaymosCytoscapeStylesheet()` on attach (default `false`). */
  readonly applyStylesheet?: boolean | undefined;
  /** Stylesheet theme when `applyStylesheet` is `true` (`"light"` | `"dark"`). */
  readonly theme?: PaymosStylesheetOptions["theme"] | undefined;
  /** Optional additional explicit strings to scrub from graph metadata & exports. */
  readonly redactionSecrets?: readonly (string | null | undefined)[] | undefined;
}

export interface ExportPaymosGraphJsonOptions {
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
}

export type PaymosGraphWebhookApplyResult =
  | {
      readonly applied: boolean;
      readonly kind: "invoice";
      readonly reconcileResult: PaymosReconcileInvoiceResult;
    }
  | {
      readonly applied: boolean;
      readonly kind: "channel_deposit";
      readonly deposit: PaymosPaymentChannelDepositRecord;
    }
  | {
      readonly applied: boolean;
      readonly kind: "refund";
      readonly refund: PaymosRefundRecord;
    }
  | {
      readonly applied: boolean;
      readonly kind: "withdrawal";
      readonly withdrawal: PaymosWithdrawalRecord;
    };

/** Structural Cytoscape.js Core type augmented with `cy.paymos(options?)`. */
export type CytoscapePaymosCore<TCore extends CytoscapeCoreLike = CytoscapeCoreLike> = TCore & {
  paymos(options?: PaymosGraphControllerOptions): PaymosGraphController;
};

/** Alias for {@link CytoscapePaymosCore}. */
export type PaymosCytoscapeCore = CytoscapePaymosCore;

/** Structural Cytoscape.js Collection type augmented with `eles.paymosSummary()`. */
export type CytoscapePaymosCollection<
  TCollection extends CytoscapeCollectionLike = CytoscapeCollectionLike,
> = TCollection & {
  paymosSummary(): PaymosCollectionSummary;
};

/** Alias for {@link CytoscapePaymosCollection}. */
export type PaymosCytoscapeCollection = CytoscapePaymosCollection;

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

const CHECKOUT_URL_FIELD_NAMES: ReadonlySet<string> = new Set([
  "checkouturl",
  "checkout_url",
  "paymenturl",
  "payment_url",
  "hostedcheckouturl",
  "hosted_checkout_url",
]);

const GENERIC_URL_FIELD_NAMES: ReadonlySet<string> = new Set([
  "explorerurl",
  "explorer_url",
  "url",
  "href",
  "uri",
  "link",
]);

const WIDGET_ORDER_ID_FIELD_NAMES: ReadonlySet<string> = new Set([
  "externalorderid",
  "external_order_id",
  "externalid",
  "external_id",
]);

const DANGEROUS_URI_SCHEME_RE = /(?:^|[\s"'`(<])(?:javascript|vbscript|data)\s*:/i;
const PROTOCOL_RELATIVE_OR_BACKSLASH_URL_RE = /^(?:\/\/|\/\\)/;
const HTTP_URL_WITH_BACKSLASH_RE = /https?:\/\/[^\s"'`<>()[\]{}]*\\/i;

const WITHDRAWAL_EVENT_ALLOWED_STATUSES: Readonly<Record<string, ReadonlySet<string>>> =
  Object.freeze({
    "withdrawal.created": new Set(["created"]),
    "withdrawal.processing": new Set(["pending_review", "signed", "cancelling"]),
    "withdrawal.completed": new Set(["completed"]),
    "withdrawal.failed": new Set(["failed"]),
    "withdrawal.cancelled": new Set(["cancelled"]),
    "withdrawal.completion_rewound": new Set(["signed"]),
  });

const WITHDRAWAL_EVENT_DEFAULT_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "withdrawal.created": "created",
  "withdrawal.processing": "signed",
  "withdrawal.completed": "completed",
  "withdrawal.failed": "failed",
  "withdrawal.cancelled": "cancelled",
  "withdrawal.completion_rewound": "signed",
});

const DEPOSIT_EVENT_EXPECTED_STATUS: Readonly<Record<string, "confirming" | "reorged" | "confirmed">> =
  Object.freeze({
    "payment_channel.deposit.confirming": "confirming",
    "payment_channel.deposit.reorged": "reorged",
    "payment_channel.deposit.confirmed": "confirmed",
  });

const PAYMOS_STATUS_CLASSES: readonly string[] = PAYMOS_INVOICE_STATUSES.map(
  (s) => `paymos-status-${s}`,
);

const CONTROLLER_MAP = new WeakMap<object, PaymosGraphController>();

function envSegment(isTest: boolean): PaymosKeyEnvironment {
  return isTest ? "test" : "live";
}

function makeMerchantNodeId(env: PaymosKeyEnvironment): string {
  return `paymos:${env}:merchant`;
}

function makeProjectNodeId(env: PaymosKeyEnvironment, projectId: string): string {
  return `paymos:${env}:project:${projectId}`;
}

function makeInvoiceNodeId(env: PaymosKeyEnvironment, invoiceId: string): string {
  return `paymos:${env}:invoice:${invoiceId}`;
}

function makeChannelNodeId(env: PaymosKeyEnvironment, channelId: string): string {
  return `paymos:${env}:channel:${channelId}`;
}

function makeRailNodeId(env: PaymosKeyEnvironment, currency: string, network: string): string {
  return `paymos:${env}:rail:${currency}:${network}`;
}

function makeCurrencyNodeId(env: PaymosKeyEnvironment, currency: string): string {
  return `paymos:${env}:currency:${currency}`;
}

function makeDepositNodeId(env: PaymosKeyEnvironment, depositId: string): string {
  return `paymos:${env}:deposit:${depositId}`;
}

function makeWithdrawalNodeId(env: PaymosKeyEnvironment, withdrawalId: string): string {
  return `paymos:${env}:withdrawal:${withdrawalId}`;
}

function makeRefundNodeId(env: PaymosKeyEnvironment, refundId: string): string {
  return `paymos:${env}:refund:${refundId}`;
}

function makeSettlementNodeId(
  env: PaymosKeyEnvironment,
  invoiceId: string,
  txHash: string,
): string {
  return `paymos:${env}:settlement:${invoiceId}:${txHash}`;
}

function makeEdgeId(
  env: PaymosKeyEnvironment,
  kind: PaymosGraphEdgeKind,
  source: string,
  target: string,
): string {
  return `paymos:${env}:edge:${kind}:${source}->${target}`;
}

function hasUnsafeUrlPattern(value: string): boolean {
  const stripped = value.replace(/[\x00-\x20]/g, "");
  return (
    DANGEROUS_URI_SCHEME_RE.test(value) ||
    DANGEROUS_URI_SCHEME_RE.test(stripped) ||
    PROTOCOL_RELATIVE_OR_BACKSLASH_URL_RE.test(value.trimStart()) ||
    PROTOCOL_RELATIVE_OR_BACKSLASH_URL_RE.test(stripped) ||
    HTTP_URL_WITH_BACKSLASH_RE.test(value) ||
    HTTP_URL_WITH_BACKSLASH_RE.test(stripped)
  );
}

function isSafeHttpsUrl(value: unknown, secrets?: readonly (string | null | undefined)[]): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2_048) return false;
  if (
    !value.startsWith("https://") ||
    value.includes("\\") ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    hasUnsafeUrlPattern(value)
  ) {
    return false;
  }
  if (redactSecrets(value, secrets) !== value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.username === "" && parsed.password === "";
  } catch {
    return false;
  }
}

const MAX_JSON_SANITIZE_NODES = 10_000;

interface SanitizeJsonState {
  visited: number;
  readonly active: WeakSet<object>;
  readonly memo: WeakMap<object, Map<string, unknown>>;
}

const WIDGET_PREFIX_TOKEN_RE = /(?:^|[^A-Za-z0-9])wgt_/i;

function isPreservableWidgetOrderId(
  fieldName: string,
  value: unknown,
  secrets: readonly (string | null | undefined)[] | undefined,
): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256) return false;
  if (!WIDGET_ORDER_ID_FIELD_NAMES.has(toAsciiLowerCase(fieldName))) return false;
  if (!WIDGET_PREFIX_TOKEN_RE.test(value)) return false;
  if (containsControlChar(value) || containsLoneSurrogate(value) || hasUnsafeUrlPattern(value)) {
    return false;
  }
  return isCleanAllowingWidgetToken(value, secrets);
}

function restoreCleanWidgetOrderIds(
  rawSource: unknown,
  sanitizedTarget: unknown,
  secrets: readonly (string | null | undefined)[] | undefined,
  depth: number,
  active: WeakSet<object>,
  visitedSanitized: WeakSet<object>,
  visited: { count: number },
): void {
  if (depth > 16 || rawSource === null || typeof rawSource !== "object") return;
  if (sanitizedTarget === null || typeof sanitizedTarget !== "object") return;
  if (active.has(rawSource) || visitedSanitized.has(sanitizedTarget)) return;
  visited.count += 1;
  if (visited.count > MAX_JSON_SANITIZE_NODES) return;

  visitedSanitized.add(sanitizedTarget);
  active.add(rawSource);
  try {
    if (Array.isArray(rawSource) && Array.isArray(sanitizedTarget)) {
      const len = Math.min(rawSource.length, sanitizedTarget.length);
      for (let i = 0; i < len; i += 1) {
        restoreCleanWidgetOrderIds(
          rawSource[i],
          sanitizedTarget[i],
          secrets,
          depth + 1,
          active,
          visitedSanitized,
          visited,
        );
      }
      return;
    }
    if (
      rawSource instanceof Map ||
      rawSource instanceof Set ||
      rawSource instanceof Date ||
      rawSource instanceof RegExp ||
      rawSource instanceof Error
    ) {
      return;
    }
    const rawRec = rawSource as Record<string, unknown>;
    const outRec = sanitizedTarget as Record<string, unknown>;
    for (const [key, rawVal] of Object.entries(rawRec)) {
      if (FORBIDDEN_KEYS.has(key) || isSensitiveObjectKey(key)) continue;
      if (!Object.prototype.hasOwnProperty.call(outRec, key)) continue;
      if (isPreservableWidgetOrderId(key, rawVal, secrets)) {
        outRec[key] = rawVal;
      } else if (rawVal !== null && typeof rawVal === "object") {
        restoreCleanWidgetOrderIds(
          rawVal,
          outRec[key],
          secrets,
          depth + 1,
          active,
          visitedSanitized,
          visited,
        );
      }
    }
  } finally {
    active.delete(rawSource);
  }
}

/**
 * Converts a redacted object graph into a strictly JSON-safe, prototype-pollution-free
 * structure with zero raw secrets and zero unsafe URLs (`javascript:`/`vbscript:`/`data:`,
 * protocol-relative `//...`, `/\...`, or `\` inside `http(s)://`).
 * Uses `WeakMap` memoization + total visited-node cap so diamond DAGs execute in `O(V+E)`.
 */
function sanitizeRedactedValueForJson(
  value: unknown,
  secrets: readonly (string | null | undefined)[] | undefined,
  depth: number,
  contextKey: string,
  invoiceIdHint: string | undefined,
  state: SanitizeJsonState,
): { readonly result: unknown; readonly hitCycle: boolean } {
  if (depth > 16) return { result: REDACTED, hitCycle: false };
  if (value === null || value === undefined) return { result: value, hitCycle: false };
  if (typeof value === "boolean") return { result: value, hitCycle: false };
  if (typeof value === "number") return { result: Number.isFinite(value) ? value : null, hitCycle: false };
  if (typeof value === "bigint") return { result: value.toString(10), hitCycle: false };
  if (typeof value === "string") {
    const lowerKey = toAsciiLowerCase(contextKey);
    if (CHECKOUT_URL_FIELD_NAMES.has(lowerKey)) {
      const checked = validatePaymosCheckoutUrl(value, invoiceIdHint);
      return { result: checked.valid ? checked.url : REDACTED, hitCycle: false };
    }
    if (GENERIC_URL_FIELD_NAMES.has(lowerKey)) {
      return { result: isSafeHttpsUrl(value, secrets) ? value : REDACTED, hitCycle: false };
    }
    const scrubbed = redactSecrets(value, secrets);
    if (hasUnsafeUrlPattern(scrubbed)) {
      return { result: REDACTED, hitCycle: false };
    }
    return { result: scrubbed, hitCycle: false };
  }
  if (typeof value !== "object") return { result: undefined, hitCycle: false };

  if (state.active.has(value)) {
    return { result: "[Circular]", hitCycle: true };
  }
  const memoKey = `${depth}:${contextKey}:${invoiceIdHint ?? ""}`;
  const cachedByKey = state.memo.get(value);
  if (cachedByKey !== undefined && cachedByKey.has(memoKey)) {
    return { result: cachedByKey.get(memoKey), hitCycle: false };
  }
  state.visited += 1;
  if (state.visited > MAX_JSON_SANITIZE_NODES) {
    return { result: REDACTED, hitCycle: false };
  }

  state.active.add(value);
  let hitCycle = false;
  let result: unknown;
  try {
    if (Array.isArray(value)) {
      const outArr: unknown[] = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        const child = sanitizeRedactedValueForJson(
          value[i],
          secrets,
          depth + 1,
          contextKey,
          invoiceIdHint,
          state,
        );
        if (child.hitCycle) hitCycle = true;
        outArr[i] = child.result;
      }
      result = outArr;
    } else if (value instanceof Map) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of value.entries()) {
        const keyStr = redactSecrets(String(k), secrets);
        if (FORBIDDEN_KEYS.has(keyStr)) continue;
        const child = sanitizeRedactedValueForJson(
          v,
          secrets,
          depth + 1,
          keyStr,
          invoiceIdHint,
          state,
        );
        if (child.hitCycle) hitCycle = true;
        out[keyStr] = child.result;
      }
      result = out;
    } else if (value instanceof Set) {
      const out: unknown[] = [];
      for (const item of value.values()) {
        const child = sanitizeRedactedValueForJson(
          item,
          secrets,
          depth + 1,
          contextKey,
          invoiceIdHint,
          state,
        );
        if (child.hitCycle) hitCycle = true;
        out.push(child.result);
      }
      result = out;
    } else if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams) {
      const out: Record<string, string> = {};
      for (const [k, v] of value.entries()) {
        const cleanK = redactSecrets(k, secrets);
        if (FORBIDDEN_KEYS.has(cleanK)) continue;
        const cleanV = redactSecrets(v, secrets);
        out[cleanK] = hasUnsafeUrlPattern(cleanV) ? REDACTED : cleanV;
      }
      result = out;
    } else if (typeof Headers !== "undefined" && value instanceof Headers) {
      const out: Record<string, string> = {};
      for (const [k, v] of value.entries()) {
        const cleanK = redactSecrets(k, secrets);
        if (FORBIDDEN_KEYS.has(cleanK)) continue;
        const cleanV = redactSecrets(v, secrets);
        out[cleanK] = hasUnsafeUrlPattern(cleanV) ? REDACTED : cleanV;
      }
      result = out;
    } else if (value instanceof Date) {
      result = Number.isFinite(value.getTime()) ? value.toISOString() : null;
    } else {
      const rec = value as Record<string, unknown>;
      const localInvoiceId =
        typeof rec.invoiceId === "string"
          ? rec.invoiceId
          : typeof rec.invoice_id === "string"
            ? rec.invoice_id
            : invoiceIdHint;
      const out: Record<string, unknown> = {};
      for (const [rawKey, rawVal] of Object.entries(rec)) {
        if (FORBIDDEN_KEYS.has(rawKey)) continue;
        const cleanKey = redactSecrets(rawKey, secrets);
        if (FORBIDDEN_KEYS.has(cleanKey)) continue;
        const child = sanitizeRedactedValueForJson(
          rawVal,
          secrets,
          depth + 1,
          rawKey,
          localInvoiceId,
          state,
        );
        if (child.hitCycle) hitCycle = true;
        if (child.result !== undefined) {
          out[cleanKey] = child.result;
        }
      }
      result = out;
    }
  } finally {
    state.active.delete(value);
  }

  if (!hitCycle && state.visited <= MAX_JSON_SANITIZE_NODES) {
    let byKey = state.memo.get(value);
    if (byKey === undefined) {
      byKey = new Map<string, unknown>();
      state.memo.set(value, byKey);
    }
    byKey.set(memoKey, result);
  }
  return { result, hitCycle };
}

/**
 * Scrubs any graph node/edge `data` object through `redactObject` (depth <= 16 fail-closed,
 * cycle-safe, `O(V+E)` diamond-DAG safe, keys & values scrubbed, Map/Set/Error/URL/URLSearchParams/Headers safe),
 * preserves clean widget `external_order_id` / `external_id` identifiers, and enforces fail-closed
 * URL validation across all URL-like values.
 */
export function scrubPaymosGraphData(
  rawData: Record<string, unknown>,
  secrets?: readonly (string | null | undefined)[],
): Record<string, unknown> {
  const redacted = redactObject(rawData, secrets);
  const state: SanitizeJsonState = {
    visited: 0,
    active: new WeakSet<object>(),
    memo: new WeakMap<object, Map<string, unknown>>(),
  };
  const sanitized = sanitizeRedactedValueForJson(redacted, secrets, 0, "", undefined, state).result;
  if (!isPlainRecord(sanitized)) return {};
  restoreCleanWidgetOrderIds(
    rawData,
    sanitized,
    secrets,
    0,
    new WeakSet<object>(),
    new WeakSet<object>(),
    { count: 0 },
  );
  return sanitized;
}

function assertBrowserOptionsSafe(options: unknown): void {
  if (options === undefined) return;
  if (!isPlainRecord(options)) {
    throw new RangeError("PaymosGraphController options must be a plain object.");
  }
  for (const key of Object.getOwnPropertyNames(options)) {
    if (key === "redactionSecrets") continue;
    const lower = toAsciiLowerCase(key);
    if (
      lower === "apikey" ||
      lower === "api_key" ||
      lower === "apisecret" ||
      lower === "api_secret" ||
      lower === "webhooksecret" ||
      lower === "webhook_secret" ||
      lower === "payoutapikey" ||
      lower === "payout_api_key" ||
      lower === "payoutapisecret" ||
      lower === "payout_api_secret" ||
      lower === "secret" ||
      lower === "secondarywebhooksecret" ||
      lower === "previouswebhooksecret"
    ) {
      if (options[key] !== undefined) {
        throw new PaymosBrowserCredentialError();
      }
    }
  }
  try {
    const checkCopy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(options)) {
      if (k === "redactionSecrets") continue;
      checkCopy[k] = v;
    }
    assertNoCredentialLeak(checkCopy);
  } catch (err) {
    if (err instanceof PaymosStateError) {
      throw new PaymosBrowserCredentialError();
    }
    throw err;
  }
}

function buildRailElement(
  env: PaymosKeyEnvironment,
  currency: string,
  network: PaymosDepositNetwork,
): CytoscapeElementDefinition {
  const isTest = env === "test";
  const assetClass = getPaymosAssetClass(currency) ?? "stablecoin";
  const isStable = isPaymosStablecoin(currency);
  const isGold = isPaymosGoldBackedAsset(currency);
  const depositOnly = isPaymosDepositOnlyNetwork(network);
  const decimals = getPaymosCurrencyDecimals(currency) ?? 2;
  const displayName = PAYMOS_NETWORK_DISPLAY_NAMES[network];
  const chainId = PAYMOS_NETWORK_CHAIN_IDS[network];
  const label = isGold
    ? `${currency} (Gold-Backed)\n${network}`
    : depositOnly
      ? `${currency} · ${network}\n(deposit-only)`
      : `${currency} · ${network}`;

  const classes = [
    "paymos-node",
    "paymos-rail",
    `paymos-env-${env}`,
    `paymos-asset-${currency.toLowerCase()}`,
    `paymos-asset-class-${assetClass}`,
    `paymos-network-${network.toLowerCase()}`,
    ...(depositOnly ? ["paymos-deposit-only"] : []),
  ].join(" ");

  return {
    group: "nodes",
    data: {
      id: makeRailNodeId(env, currency, network),
      label,
      paymosKind: "asset_network",
      environment: env,
      isTest,
      currency,
      assetClass,
      isStablecoin: isStable,
      isGoldBacked: isGold,
      network,
      networkDisplayName: displayName,
      chainId,
      depositOnly,
      withdrawalSupported: !depositOnly,
      decimals,
    },
    classes,
  };
}

function buildCurrencyElement(
  env: PaymosKeyEnvironment,
  currency: string,
): CytoscapeElementDefinition {
  const isTest = env === "test";
  const assetClass = getPaymosAssetClass(currency) ?? "fiat";
  const decimals = getPaymosCurrencyDecimals(currency) ?? 2;
  return {
    group: "nodes",
    data: {
      id: makeCurrencyNodeId(env, currency),
      label: `${currency} (${assetClass === "gold_backed" ? "Gold-Backed" : assetClass})`,
      paymosKind: "currency",
      environment: env,
      isTest,
      currency,
      assetClass,
      isStablecoin: isPaymosStablecoin(currency),
      isGoldBacked: isPaymosGoldBackedAsset(currency),
      decimals,
    },
    classes: [
      "paymos-node",
      "paymos-currency",
      `paymos-env-${env}`,
      `paymos-asset-class-${assetClass}`,
    ].join(" "),
  };
}

function buildProjectOrMerchantElement(
  env: PaymosKeyEnvironment,
  projectId: string | undefined,
): { readonly id: string; readonly element: CytoscapeElementDefinition } {
  const isTest = env === "test";
  if (projectId !== undefined) {
    const id = makeProjectNodeId(env, projectId);
    return {
      id,
      element: {
        group: "nodes",
        data: {
          id,
          label: `${projectId}\n(${env})`,
          paymosKind: "project",
          environment: env,
          isTest,
          projectId,
        },
        classes: `paymos-node paymos-project paymos-env-${env}`,
      },
    };
  }
  const id = makeMerchantNodeId(env);
  return {
    id,
    element: {
      group: "nodes",
      data: {
        id,
        label: `Paymos Merchant\n(${env})`,
        paymosKind: "merchant",
        environment: env,
        isTest,
      },
      classes: `paymos-node paymos-merchant paymos-env-${env}`,
    },
  };
}

function buildEdgeElement(params: {
  readonly env: PaymosKeyEnvironment;
  readonly kind: PaymosGraphEdgeKind;
  readonly source: string;
  readonly target: string;
  readonly label: string;
  readonly currency?: string | undefined;
  readonly network?: string | undefined;
  readonly amount?: string | undefined;
  readonly status?: string | undefined;
}): CytoscapeElementDefinition {
  const data: Record<string, unknown> & { id: string; source: string; target: string } = {
    id: makeEdgeId(params.env, params.kind, params.source, params.target),
    source: params.source,
    target: params.target,
    label: params.label,
    edgeKind: params.kind,
    environment: params.env,
    isTest: params.env === "test",
  };
  if (params.currency !== undefined) data.currency = params.currency;
  if (params.network !== undefined) data.network = params.network;
  if (params.amount !== undefined) data.amount = params.amount;
  if (params.status !== undefined) data.status = params.status;
  return {
    group: "edges",
    data,
    classes: `paymos-edge paymos-edge-${params.kind} paymos-env-${params.env}`,
  };
}

function buildInvoiceElements(
  invoice: PaymosInvoiceState,
  defaultProjectId?: string,
  extraSecrets?: readonly (string | null | undefined)[],
  extraMetadata?: Record<string, unknown>,
): CytoscapeElementDefinition[] {
  const env = envSegment(invoice.is_test);
  const elements: CytoscapeElementDefinition[] = [];
  const root = buildProjectOrMerchantElement(env, invoice.project_id ?? defaultProjectId);
  elements.push(root.element);

  const invoiceNodeId = makeInvoiceNodeId(env, invoice.invoice_id);
  const paidLate = invoice.paid_late_at !== undefined;
  const statusCategory = getInvoiceStatusCategory(invoice.status);
  const amountText =
    invoice.amount !== undefined && invoice.currency !== undefined
      ? `${invoice.amount} ${invoice.currency}`
      : invoice.currency ?? "";
  const label = [
    invoice.invoice_id,
    amountText,
    paidLate ? `${invoice.status} (paid_late)` : invoice.status,
  ]
    .filter((line) => line.length > 0)
    .join("\n");

  const checkoutUrl = invoice.hosted_checkout_url ?? invoice.payment_url;
  let validatedCheckout: string | undefined;
  if (checkoutUrl !== undefined) {
    const check = validatePaymosCheckoutUrl(checkoutUrl, invoice.invoice_id);
    if (!check.valid) {
      throw new PaymosStateError(check.message);
    }
    validatedCheckout = check.url;
  }

  const resolvedAssetClass =
    invoice.currency !== undefined ? getPaymosAssetClass(invoice.currency) : undefined;
  const resolvedNetwork =
    (invoice.payment?.network && isPaymosDepositNetwork(invoice.payment.network)
      ? invoice.payment.network
      : undefined) ?? invoice.network;

  const data: Record<string, unknown> & { id: string } = {
    id: invoiceNodeId,
    label: sanitizeForDisplay(label, extraSecrets),
    paymosKind: "invoice",
    environment: env,
    isTest: invoice.is_test,
    invoiceId: invoice.invoice_id,
    status: invoice.status,
    statusCategory,
    isFinal: invoice.is_final,
    paidLate,
  };
  if (invoice.paid_late_at !== undefined) data.paidLateAt = invoice.paid_late_at;
  if (invoice.project_id !== undefined) data.projectId = invoice.project_id;
  if (invoice.external_order_id !== undefined) data.externalOrderId = invoice.external_order_id;
  if (invoice.client_id !== undefined) data.clientId = invoice.client_id;
  if (invoice.amount !== undefined) data.amount = invoice.amount;
  if (invoice.currency !== undefined) data.currency = invoice.currency;
  if (resolvedAssetClass !== undefined) data.assetClass = resolvedAssetClass;
  if (resolvedNetwork !== undefined) data.network = resolvedNetwork;
  if (invoice.payment?.chain_id !== undefined) data.chainId = invoice.payment.chain_id;
  if (validatedCheckout !== undefined) data.checkoutUrl = validatedCheckout;
  if (invoice.payment?.address !== undefined) data.paymentAddress = invoice.payment.address;
  if (invoice.payment?.tx_hash !== undefined) data.txHash = invoice.payment.tx_hash;
  if (invoice.created_at !== undefined) data.createdAt = invoice.created_at;
  if (invoice.updated_at !== undefined) data.updatedAt = invoice.updated_at;
  if (invoice.expires_at !== undefined) data.expiresAt = invoice.expires_at;
  if (invoice.completed_at !== undefined) data.completedAt = invoice.completed_at;
  if (invoice.last_occurred_at !== undefined) data.lastOccurredAt = invoice.last_occurred_at;
  if (invoice.last_event_id !== undefined) data.lastEventId = invoice.last_event_id;
  if (extraMetadata !== undefined) {
    data.metadata = scrubPaymosGraphData(extraMetadata, extraSecrets);
  }

  const classes = [
    "paymos-node",
    "paymos-invoice",
    `paymos-env-${env}`,
    `paymos-status-${invoice.status}`,
    invoice.is_final ? "paymos-terminal" : "paymos-open",
    ...(paidLate ? ["paymos-paid-late"] : []),
  ].join(" ");

  elements.push({
    group: "nodes",
    data: scrubPaymosGraphData(data, extraSecrets) as Record<string, unknown> & { id: string },
    classes,
  });

  elements.push(
    buildEdgeElement({
      env,
      kind: "owns_invoice",
      source: root.id,
      target: invoiceNodeId,
      label: "invoice",
      currency: invoice.currency,
      amount: invoice.amount,
      status: invoice.status,
    }),
  );

  // Asset/Network rail linkage
  const payCurrency =
    invoice.payment?.currency ??
    (invoice.currency && isPaymosCryptoAsset(invoice.currency) ? invoice.currency : undefined);
  const payNetwork = resolvedNetwork;
  let railNodeId: string | undefined;

  if (payCurrency !== undefined && payNetwork !== undefined) {
    const railEl = buildRailElement(env, payCurrency, payNetwork);
    railNodeId = railEl.data.id;
    elements.push(railEl);
    elements.push(
      buildEdgeElement({
        env,
        kind: "routes_via",
        source: invoiceNodeId,
        target: railNodeId,
        label: invoice.payment?.expected
          ? `${invoice.payment.expected} ${payCurrency}`
          : `${payCurrency}/${payNetwork}`,
        currency: payCurrency,
        network: payNetwork,
        amount: invoice.payment?.expected ?? invoice.amount,
        status: invoice.status,
      }),
    );
  } else if (invoice.currency !== undefined) {
    const curEl = buildCurrencyElement(env, invoice.currency);
    elements.push(curEl);
    elements.push(
      buildEdgeElement({
        env,
        kind: "priced_in",
        source: invoiceNodeId,
        target: curEl.data.id,
        label: invoice.amount ? `${invoice.amount} ${invoice.currency}` : invoice.currency,
        currency: invoice.currency,
        amount: invoice.amount,
      }),
    );
  }

  // On-chain settlement / transfer nodes
  const settlementSource = railNodeId ?? invoiceNodeId;
  if (invoice.payment?.transfers && invoice.payment.transfers.length > 0) {
    for (const tr of invoice.payment.transfers) {
      const sId = makeSettlementNodeId(env, invoice.invoice_id, tr.tx_hash);
      const sData: Record<string, unknown> & { id: string } = {
        id: sId,
        label: sanitizeForDisplay(
          `Settlement\n${tr.amount} ${payCurrency ?? ""}`.trim(),
          extraSecrets,
        ),
        paymosKind: "settlement",
        environment: env,
        isTest: invoice.is_test,
        invoiceId: invoice.invoice_id,
        txHash: tr.tx_hash,
        amount: tr.amount,
        status: tr.status,
      };
      if (payCurrency !== undefined) sData.currency = payCurrency;
      if (payNetwork !== undefined) sData.network = payNetwork;
      if (tr.explorer_url !== undefined) sData.explorerUrl = tr.explorer_url;
      if (tr.confirmed_at !== undefined && tr.confirmed_at !== null) {
        sData.confirmedAt = tr.confirmed_at;
      }
      elements.push({
        group: "nodes",
        data: scrubPaymosGraphData(sData, extraSecrets) as Record<string, unknown> & { id: string },
        classes: `paymos-node paymos-settlement paymos-env-${env}`,
      });
      elements.push(
        buildEdgeElement({
          env,
          kind: "settled_by",
          source: settlementSource,
          target: sId,
          label: tr.amount,
          currency: payCurrency,
          network: payNetwork,
          amount: tr.amount,
          status: tr.status,
        }),
      );
    }
  } else if (invoice.payment?.tx_hash !== undefined) {
    const sId = makeSettlementNodeId(env, invoice.invoice_id, invoice.payment.tx_hash);
    const settledAmt = invoice.payment.paid ?? invoice.payment.received ?? invoice.payment.expected;
    const sData: Record<string, unknown> & { id: string } = {
      id: sId,
      label: sanitizeForDisplay(
        settledAmt !== undefined
          ? `Settlement\n${settledAmt} ${payCurrency ?? ""}`.trim()
          : `Settlement\n${invoice.payment.tx_hash.slice(0, 10)}...`,
        extraSecrets,
      ),
      paymosKind: "settlement",
      environment: env,
      isTest: invoice.is_test,
      invoiceId: invoice.invoice_id,
      txHash: invoice.payment.tx_hash,
      status: invoice.status,
    };
    if (settledAmt !== undefined) sData.amount = settledAmt;
    if (payCurrency !== undefined) sData.currency = payCurrency;
    if (payNetwork !== undefined) sData.network = payNetwork;
    elements.push({
      group: "nodes",
      data: scrubPaymosGraphData(sData, extraSecrets) as Record<string, unknown> & { id: string },
      classes: `paymos-node paymos-settlement paymos-env-${env}`,
    });
    elements.push(
      buildEdgeElement({
        env,
        kind: "settled_by",
        source: settlementSource,
        target: sId,
        label: settledAmt ?? "settled",
        currency: payCurrency,
        network: payNetwork,
        amount: settledAmt,
        status: invoice.status,
      }),
    );
  }

  return elements;
}

function buildPaymentChannelElements(
  channel: PaymosPaymentChannelRecord,
  extraSecrets?: readonly (string | null | undefined)[],
): CytoscapeElementDefinition[] {
  const env = envSegment(channel.is_test);
  const elements: CytoscapeElementDefinition[] = [];
  const root = buildProjectOrMerchantElement(env, channel.project_id);
  elements.push(root.element);

  const channelNodeId = makeChannelNodeId(env, channel.id);
  const data: Record<string, unknown> & { id: string } = {
    id: channelNodeId,
    label: sanitizeForDisplay(`${channel.id}\n(${channel.status})`, extraSecrets),
    paymosKind: "payment_channel",
    environment: env,
    isTest: channel.is_test,
    channelId: channel.id,
    projectId: channel.project_id,
    externalId: channel.external_id,
    status: channel.status,
    isAcceptingPayments: channel.is_accepting_payments,
    isFullyProvisioned: channel.is_fully_provisioned,
    appliedFeePercent: channel.applied_fee_percent,
    customerFeePercent: channel.customer_fee_percent,
    createdAt: channel.created_at,
    updatedAt: channel.updated_at,
  };
  elements.push({
    group: "nodes",
    data: scrubPaymosGraphData(data, extraSecrets) as Record<string, unknown> & { id: string },
    classes: `paymos-node paymos-channel paymos-env-${env} paymos-channel-${channel.status}`,
  });

  elements.push(
    buildEdgeElement({
      env,
      kind: "owns_channel",
      source: root.id,
      target: channelNodeId,
      label: "channel",
      status: channel.status,
    }),
  );

  for (const net of channel.networks) {
    for (const tok of net.tokens) {
      const railEl = buildRailElement(env, tok.symbol, net.network);
      elements.push(railEl);
      elements.push(
        buildEdgeElement({
          env,
          kind: "accepts_on",
          source: channelNodeId,
          target: railEl.data.id,
          label: `${tok.symbol}/${net.network}`,
          currency: tok.symbol,
          network: net.network,
          status: net.status,
        }),
      );
    }
  }

  return elements;
}

function buildChannelDepositElements(
  deposit: PaymosPaymentChannelDepositRecord,
  defaultProjectId?: string,
  extraSecrets?: readonly (string | null | undefined)[],
): CytoscapeElementDefinition[] {
  const env = envSegment(deposit.is_test);
  const elements: CytoscapeElementDefinition[] = [];
  const railEl = buildRailElement(env, deposit.currency, deposit.network);
  elements.push(railEl);

  const depNodeId = makeDepositNodeId(env, deposit.id);
  const assetClass = getPaymosAssetClass(deposit.currency) ?? "stablecoin";
  const data: Record<string, unknown> & { id: string } = {
    id: depNodeId,
    label: sanitizeForDisplay(
      `${deposit.id}\n${deposit.gross} ${deposit.currency} (${deposit.status})`,
      extraSecrets,
    ),
    paymosKind: "channel_deposit",
    environment: env,
    isTest: deposit.is_test,
    depositId: deposit.id,
    status: deposit.status,
    gross: deposit.gross,
    amount: deposit.gross,
    currency: deposit.currency,
    assetClass,
    network: deposit.network,
  };
  if (deposit.payment_channel_id !== undefined) data.channelId = deposit.payment_channel_id;
  if (deposit.project_id !== undefined) data.projectId = deposit.project_id;
  if (deposit.is_final !== undefined) data.isFinal = deposit.is_final;
  if (deposit.chain_id !== undefined) data.chainId = deposit.chain_id;
  if (deposit.fee !== undefined) data.fee = deposit.fee;
  if (deposit.net !== undefined) data.net = deposit.net;
  if (deposit.tx_hash !== undefined) data.txHash = deposit.tx_hash;
  if (deposit.explorer_url !== undefined) data.explorerUrl = deposit.explorer_url;
  if (deposit.created_at !== undefined) data.createdAt = deposit.created_at;
  if (deposit.updated_at !== undefined) data.updatedAt = deposit.updated_at;
  if (deposit.confirmed_at !== undefined) data.confirmedAt = deposit.confirmed_at;

  elements.push({
    group: "nodes",
    data: scrubPaymosGraphData(data, extraSecrets) as Record<string, unknown> & { id: string },
    classes: `paymos-node paymos-deposit paymos-env-${env} paymos-deposit-${deposit.status}`,
  });

  elements.push(
    buildEdgeElement({
      env,
      kind: "deposited_via",
      source: railEl.data.id,
      target: depNodeId,
      label: `${deposit.gross} ${deposit.currency}`,
      currency: deposit.currency,
      network: deposit.network,
      amount: deposit.gross,
      status: deposit.status,
    }),
  );

  if (deposit.payment_channel_id !== undefined) {
    const chId = makeChannelNodeId(env, deposit.payment_channel_id);
    const root = buildProjectOrMerchantElement(env, deposit.project_id ?? defaultProjectId);
    elements.push(root.element);
    elements.push({
      group: "nodes",
      data: {
        id: chId,
        label: deposit.payment_channel_id,
        paymosKind: "payment_channel",
        environment: env,
        isTest: deposit.is_test,
        channelId: deposit.payment_channel_id,
      },
      classes: `paymos-node paymos-channel paymos-env-${env}`,
    });
    elements.push(
      buildEdgeElement({
        env,
        kind: "owns_channel",
        source: root.id,
        target: chId,
        label: "channel",
      }),
    );
    elements.push(
      buildEdgeElement({
        env,
        kind: "received_deposit",
        source: chId,
        target: depNodeId,
        label: deposit.status,
        currency: deposit.currency,
        network: deposit.network,
        amount: deposit.gross,
        status: deposit.status,
      }),
    );
  }

  return elements;
}

function buildWithdrawalElements(
  withdrawal: PaymosWithdrawalRecord,
  extraSecrets?: readonly (string | null | undefined)[],
): CytoscapeElementDefinition[] {
  const env = envSegment(withdrawal.is_test);
  const elements: CytoscapeElementDefinition[] = [];
  const root = buildProjectOrMerchantElement(env, undefined);
  elements.push(root.element);

  const railEl = buildRailElement(env, withdrawal.currency, withdrawal.network);
  elements.push(railEl);

  const wdrNodeId = makeWithdrawalNodeId(env, withdrawal.withdrawal_id);
  const assetClass = getPaymosAssetClass(withdrawal.currency) ?? "stablecoin";
  const data: Record<string, unknown> & { id: string } = {
    id: wdrNodeId,
    label: sanitizeForDisplay(
      `${withdrawal.withdrawal_id}\n${withdrawal.amount} ${withdrawal.currency} (${withdrawal.status})`,
      extraSecrets,
    ),
    paymosKind: "withdrawal",
    environment: env,
    isTest: withdrawal.is_test,
    withdrawalId: withdrawal.withdrawal_id,
    externalOrderId: withdrawal.external_order_id,
    status: withdrawal.status,
    isFinal: withdrawal.is_final,
    amount: withdrawal.amount,
    currency: withdrawal.currency,
    assetClass,
    network: withdrawal.network,
    destinationAddress: withdrawal.destination_address,
    createdAt: withdrawal.created_at,
  };
  if (withdrawal.fee !== undefined) data.fee = withdrawal.fee;
  if (withdrawal.tx_hash !== undefined) data.txHash = withdrawal.tx_hash;
  if (withdrawal.explorer_url !== undefined) data.explorerUrl = withdrawal.explorer_url;
  if (withdrawal.completed_at !== undefined) data.completedAt = withdrawal.completed_at;

  elements.push({
    group: "nodes",
    data: scrubPaymosGraphData(data, extraSecrets) as Record<string, unknown> & { id: string },
    classes: `paymos-node paymos-withdrawal paymos-env-${env} paymos-withdrawal-${withdrawal.status}`,
  });

  elements.push(
    buildEdgeElement({
      env,
      kind: "payout_via",
      source: root.id,
      target: railEl.data.id,
      label: `payout ${withdrawal.currency}`,
      currency: withdrawal.currency,
      network: withdrawal.network,
    }),
  );
  elements.push(
    buildEdgeElement({
      env,
      kind: "payout_via",
      source: railEl.data.id,
      target: wdrNodeId,
      label: `${withdrawal.amount} ${withdrawal.currency}`,
      currency: withdrawal.currency,
      network: withdrawal.network,
      amount: withdrawal.amount,
      status: withdrawal.status,
    }),
  );

  return elements;
}

function buildRefundElements(
  refund: PaymosRefundRecord,
  extraSecrets?: readonly (string | null | undefined)[],
): CytoscapeElementDefinition[] {
  const env = envSegment(refund.is_test);
  const elements: CytoscapeElementDefinition[] = [];
  const root = buildProjectOrMerchantElement(env, refund.project_id);
  elements.push(root.element);

  const railEl = buildRailElement(env, refund.currency, refund.network);
  elements.push(railEl);

  const refNodeId = makeRefundNodeId(env, refund.withdrawal_id);
  const assetClass = getPaymosAssetClass(refund.currency) ?? "stablecoin";
  const data: Record<string, unknown> & { id: string } = {
    id: refNodeId,
    label: sanitizeForDisplay(
      `${refund.withdrawal_id}\n${refund.mode} ${refund.amount} ${refund.currency}`,
      extraSecrets,
    ),
    paymosKind: "refund",
    environment: env,
    isTest: refund.is_test,
    refundId: refund.withdrawal_id,
    invoiceId: refund.invoice_id,
    projectId: refund.project_id,
    refundMode: refund.mode,
    status: refund.status,
    amount: refund.amount,
    currency: refund.currency,
    assetClass,
    network: refund.network,
    createdAt: refund.created_at,
  };
  if (refund.external_order_id !== undefined) data.externalOrderId = refund.external_order_id;
  if (refund.is_final !== undefined) data.isFinal = refund.is_final;
  if (refund.completed_at !== undefined) data.completedAt = refund.completed_at;
  if (refund.destination_address !== undefined) data.destinationAddress = refund.destination_address;
  if (refund.tx_hash !== undefined) data.txHash = refund.tx_hash;
  if (refund.explorer_url !== undefined) data.explorerUrl = refund.explorer_url;

  elements.push({
    group: "nodes",
    data: scrubPaymosGraphData(data, extraSecrets) as Record<string, unknown> & { id: string },
    classes: `paymos-node paymos-refund paymos-env-${env} paymos-refund-${refund.mode} paymos-withdrawal-${refund.status}`,
  });

  const invoiceNodeId = makeInvoiceNodeId(env, refund.invoice_id);
  elements.push({
    group: "nodes",
    data: {
      id: invoiceNodeId,
      label: refund.invoice_id,
      paymosKind: "invoice",
      environment: env,
      isTest: refund.is_test,
      invoiceId: refund.invoice_id,
      projectId: refund.project_id,
    },
    classes: `paymos-node paymos-invoice paymos-env-${env}`,
  });

  elements.push(
    buildEdgeElement({
      env,
      kind: "owns_invoice",
      source: root.id,
      target: invoiceNodeId,
      label: "invoice",
    }),
  );
  elements.push(
    buildEdgeElement({
      env,
      kind: "refunded_by",
      source: invoiceNodeId,
      target: refNodeId,
      label: `refund (${refund.mode})`,
      currency: refund.currency,
      network: refund.network,
      amount: refund.amount,
      status: refund.status,
    }),
  );
  elements.push(
    buildEdgeElement({
      env,
      kind: "refund_via",
      source: railEl.data.id,
      target: refNodeId,
      label: `${refund.amount} ${refund.currency}`,
      currency: refund.currency,
      network: refund.network,
      amount: refund.amount,
      status: refund.status,
    }),
  );

  return elements;
}

/**
 * Pure, browser-safe mapper converting a Paymos entity snapshot (`invoices`, `paymentChannels`,
 * `channelDeposits`, `withdrawals`, `refunds`) into strictly validated, scrubbed, deduplicated
 * Cytoscape.js 3.x element definitions (`nodes` + `edges`).
 */
export function buildPaymosGraphElements(
  snapshot: PaymosGraphSnapshot,
  options?: {
    readonly environment?: PaymosEnvironmentInput | undefined;
    readonly defaultProjectId?: string | undefined;
    readonly redactionSecrets?: readonly (string | null | undefined)[] | undefined;
  },
): readonly CytoscapeElementDefinition[] {
  if (!isPlainRecord(snapshot)) {
    throw new RangeError("PaymosGraphSnapshot must be a plain object.");
  }
  const typedSnapshot = snapshot as PaymosGraphSnapshot;
  const expectedIsTest =
    options?.environment !== undefined
      ? normalizePaymosEnvironment(options.environment) === "test"
      : undefined;

  const nodesById = new Map<string, CytoscapeElementDefinition>();
  const edgesById = new Map<string, CytoscapeElementDefinition>();

  const ingest = (items: readonly CytoscapeElementDefinition[], preferOverwrite: boolean): void => {
    for (const el of items) {
      if (el.group === "edges") {
        if (preferOverwrite || !edgesById.has(el.data.id)) {
          edgesById.set(el.data.id, el);
        }
      } else if (preferOverwrite || !nodesById.has(el.data.id)) {
        nodesById.set(el.data.id, el);
      }
    }
  };

  if (typedSnapshot.invoices !== undefined) {
    if (!Array.isArray(typedSnapshot.invoices)) {
      throw new RangeError("PaymosGraphSnapshot.invoices must be an array.");
    }
    for (const rawInv of typedSnapshot.invoices) {
      const inv = sanitizePaymosInvoiceState(rawInv);
      if (expectedIsTest !== undefined && inv.is_test !== expectedIsTest) {
        throw new PaymosPartitionConflictError(inv.invoice_id, expectedIsTest, inv.is_test);
      }
      ingest(buildInvoiceElements(inv, options?.defaultProjectId, options?.redactionSecrets), true);
    }
  }

  if (typedSnapshot.paymentChannels !== undefined) {
    if (!Array.isArray(typedSnapshot.paymentChannels)) {
      throw new RangeError("PaymosGraphSnapshot.paymentChannels must be an array.");
    }
    for (const rawCh of typedSnapshot.paymentChannels) {
      const ch = normalizePaymentChannelRecord(rawCh, expectedIsTest);
      ingest(buildPaymentChannelElements(ch, options?.redactionSecrets), true);
    }
  }

  if (typedSnapshot.channelDeposits !== undefined) {
    if (!Array.isArray(typedSnapshot.channelDeposits)) {
      throw new RangeError("PaymosGraphSnapshot.channelDeposits must be an array.");
    }
    for (const rawDep of typedSnapshot.channelDeposits) {
      const dep = normalizePaymentChannelDepositRecord(rawDep, expectedIsTest);
      ingest(
        buildChannelDepositElements(dep, options?.defaultProjectId, options?.redactionSecrets),
        false,
      );
      // Ensure deposit node itself always has full data
      const depOnly = buildChannelDepositElements(
        dep,
        options?.defaultProjectId,
        options?.redactionSecrets,
      ).filter((e) => e.data.paymosKind === "channel_deposit");
      ingest(depOnly, true);
    }
  }

  if (typedSnapshot.withdrawals !== undefined) {
    if (!Array.isArray(typedSnapshot.withdrawals)) {
      throw new RangeError("PaymosGraphSnapshot.withdrawals must be an array.");
    }
    for (const rawWdr of typedSnapshot.withdrawals) {
      const wdr = normalizeWithdrawalRecord(rawWdr, expectedIsTest);
      ingest(buildWithdrawalElements(wdr, options?.redactionSecrets), true);
    }
  }

  if (typedSnapshot.refunds !== undefined) {
    if (!Array.isArray(typedSnapshot.refunds)) {
      throw new RangeError("PaymosGraphSnapshot.refunds must be an array.");
    }
    for (const rawRef of typedSnapshot.refunds) {
      const ref = normalizeRefundRecord(rawRef, expectedIsTest);
      const refEls = buildRefundElements(ref, options?.redactionSecrets);
      // Do not overwrite a rich invoice node with the minimal placeholder node
      ingest(
        refEls.filter((e) => e.data.paymosKind !== "invoice"),
        true,
      );
      ingest(
        refEls.filter((e) => e.data.paymosKind === "invoice"),
        false,
      );
    }
  }

  return Object.freeze([...nodesById.values(), ...edgesById.values()]);
}

function upsertElementIntoCore(
  cy: CytoscapeCoreLike,
  el: CytoscapeElementDefinition,
  overwriteExisting: boolean,
): void {
  const existing = cy.getElementById(el.data.id);
  if (existing && existing.length > 0) {
    if (!overwriteExisting) return;
    if (typeof existing.data === "function") {
      existing.data(el.data);
    }
    if (el.group !== "edges" && typeof existing.removeClass === "function" && typeof existing.addClass === "function") {
      if (el.data.paymosKind === "invoice") {
        existing.removeClass(
          [...PAYMOS_STATUS_CLASSES, "paymos-open", "paymos-terminal", "paymos-paid-late"].join(
            " ",
          ),
        );
      }
      if (el.classes) {
        existing.addClass(el.classes);
      }
    }
    return;
  }
  cy.add(el);
}

/**
 * Stateful Cytoscape.js 3.x Paymos graph controller returned by `cy.paymos(options?)`.
 */
export class PaymosGraphController {
  readonly #cy: CytoscapeCoreLike;
  readonly #pinnedEnvironment: PaymosKeyEnvironment | undefined;
  readonly #defaultProjectId: string | undefined;
  readonly #redactionSecrets: readonly (string | null | undefined)[] | undefined;
  readonly #invoices = new Map<string, PaymosInvoiceState>();
  readonly #channels = new Map<string, PaymosPaymentChannelRecord>();
  readonly #deposits = new Map<string, PaymosPaymentChannelDepositRecord>();
  readonly #withdrawals = new Map<string, PaymosWithdrawalRecord>();
  readonly #refunds = new Map<string, PaymosRefundRecord>();

  constructor(cy: CytoscapeCoreLike, options: PaymosGraphControllerOptions = {}) {
    if (!cy || typeof cy !== "object" || typeof cy.add !== "function" || typeof cy.batch !== "function") {
      throw new TypeError("PaymosGraphController requires a valid Cytoscape.js Core instance.");
    }
    assertBrowserOptionsSafe(options);

    this.#cy = cy;
    this.#pinnedEnvironment =
      options.environment !== undefined ? normalizePaymosEnvironment(options.environment) : undefined;
    this.#defaultProjectId = options.defaultProjectId;
    this.#redactionSecrets =
      options.redactionSecrets !== undefined ? Object.freeze([...options.redactionSecrets]) : undefined;

    if (options.applyStylesheet === true) {
      this.applyStylesheet({ theme: options.theme });
    }
  }

  get environment(): PaymosKeyEnvironment | undefined {
    return this.#pinnedEnvironment;
  }

  #assertPartitionAllowed(recordId: string, isTest: boolean): void {
    if (this.#pinnedEnvironment !== undefined) {
      const expectedIsTest = this.#pinnedEnvironment === "test";
      if (isTest !== expectedIsTest) {
        throw new PaymosPartitionConflictError(recordId, expectedIsTest, isTest);
      }
    }
  }

  #applyElementsBatch(
    elements: readonly CytoscapeElementDefinition[],
    overwritePredicate: (el: CytoscapeElementDefinition) => boolean,
  ): void {
    this.#cy.batch(() => {
      for (const el of elements) {
        if (el.group !== "edges") {
          upsertElementIntoCore(this.#cy, el, overwritePredicate(el));
        }
      }
      for (const el of elements) {
        if (el.group === "edges") {
          upsertElementIntoCore(this.#cy, el, overwritePredicate(el));
        }
      }
    });
  }

  /** Applies canonical accessible Paymos Cytoscape stylesheet rules onto the bound `cy` instance. */
  applyStylesheet(options?: PaymosStylesheetOptions): CytoscapeStylesheetEntry[] {
    const sheet = getPaymosCytoscapeStylesheet(options);
    if (typeof this.#cy.style === "function") {
      this.#cy.style(sheet);
    }
    return sheet;
  }

  /**
   * Sanitizes, monotonically reconciles (9 canonical states + non-stale reorg rewinds +
   * immutable `expires_at` + partition isolation), and projects an invoice onto the Cytoscape graph.
   */
  reconcileInvoice(
    rawInvoice: PaymosInvoiceState | Record<string, unknown>,
    metadata?: Record<string, unknown>,
  ): PaymosReconcileInvoiceResult {
    const incoming = sanitizePaymosInvoiceState(rawInvoice);
    this.#assertPartitionAllowed(incoming.invoice_id, incoming.is_test);
    const key = formatInvoicePartitionKey(incoming.is_test, incoming.invoice_id);
    const existing = this.#invoices.get(key);
    const result = reconcilePaymosInvoiceState(existing, incoming);
    if (result.applied || existing === undefined) {
      this.#invoices.set(key, result.invoice);
      const els = buildInvoiceElements(
        result.invoice,
        this.#defaultProjectId,
        this.#redactionSecrets,
        metadata,
      );
      this.#applyElementsBatch(
        els,
        (el) => el.data.paymosKind === "invoice" || el.group === "edges" || el.data.paymosKind === "settlement",
      );
    }
    return result;
  }

  /** Alias for {@link reconcileInvoice}. */
  upsertInvoice(
    rawInvoice: PaymosInvoiceState | Record<string, unknown>,
    metadata?: Record<string, unknown>,
  ): PaymosReconcileInvoiceResult {
    return this.reconcileInvoice(rawInvoice, metadata);
  }

  /** Validates and projects a Paymos Payment Channel and its supported asset/network rails. */
  upsertPaymentChannel(
    rawChannel: PaymosPaymentChannelRecord | Record<string, unknown>,
  ): PaymosPaymentChannelRecord {
    const expectedIsTest =
      this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined;
    const channel = normalizePaymentChannelRecord(rawChannel, expectedIsTest);
    this.#channels.set(`${envSegment(channel.is_test)}:${channel.id}`, channel);
    const els = buildPaymentChannelElements(channel, this.#redactionSecrets);
    this.#applyElementsBatch(
      els,
      (el) => el.data.paymosKind === "payment_channel" || el.group === "edges",
    );
    return channel;
  }

  /** Validates and projects a Paymos Payment Channel deposit onto the graph. */
  upsertChannelDeposit(
    rawDeposit: PaymosPaymentChannelDepositRecord | Record<string, unknown>,
  ): PaymosPaymentChannelDepositRecord {
    const expectedIsTest =
      this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined;
    const deposit = normalizePaymentChannelDepositRecord(rawDeposit, expectedIsTest);
    this.#deposits.set(`${envSegment(deposit.is_test)}:${deposit.id}`, deposit);
    const els = buildChannelDepositElements(
      deposit,
      this.#defaultProjectId,
      this.#redactionSecrets,
    );
    this.#applyElementsBatch(
      els,
      (el) => el.data.paymosKind === "channel_deposit" || el.group === "edges",
    );
    return deposit;
  }

  /** Validates and projects a Paymos withdrawal onto the graph. */
  upsertWithdrawal(
    rawWithdrawal: PaymosWithdrawalRecord | Record<string, unknown>,
  ): PaymosWithdrawalRecord {
    const expectedIsTest =
      this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined;
    const withdrawal = normalizeWithdrawalRecord(rawWithdrawal, expectedIsTest);
    this.#withdrawals.set(`${envSegment(withdrawal.is_test)}:${withdrawal.withdrawal_id}`, withdrawal);
    const els = buildWithdrawalElements(withdrawal, this.#redactionSecrets);
    this.#applyElementsBatch(
      els,
      (el) => el.data.paymosKind === "withdrawal" || el.group === "edges",
    );
    return withdrawal;
  }

  /** Validates and projects a Paymos refund onto the graph (linking back to its source invoice). */
  upsertRefund(rawRefund: PaymosRefundRecord | Record<string, unknown>): PaymosRefundRecord {
    const expectedIsTest =
      this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined;
    const refund = normalizeRefundRecord(rawRefund, expectedIsTest);
    this.#refunds.set(`${envSegment(refund.is_test)}:${refund.withdrawal_id}`, refund);
    const els = buildRefundElements(refund, this.#redactionSecrets);
    this.#applyElementsBatch(
      els,
      (el) => el.data.paymosKind === "refund" || el.group === "edges",
    );
    return refund;
  }

  /**
   * Atomically validates, monotonically reconciles, and loads a multi-entity Paymos snapshot
   * into Cytoscape inside a single `cy.batch(...)` call.
   * - Reconciles `snapshot.invoices` against existing state FIRST so stale/non-final snapshots
   *   NEVER overwrite a finalized Cytoscape invoice node.
   * - If any entity fails validation or violates `is_test` isolation, ZERO nodes or edges are mutated.
   */
  loadSnapshot(snapshot: PaymosGraphSnapshot): readonly CytoscapeElementDefinition[] {
    if (!isPlainRecord(snapshot)) {
      throw new RangeError("PaymosGraphSnapshot must be a plain object.");
    }
    const typedSnapshot = snapshot as PaymosGraphSnapshot;
    const expectedIsTest =
      this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined;

    // Step 1: Validate & monotonically reconcile every invoice BEFORE building graph elements.
    const stagedInvoiceMap = new Map<string, PaymosInvoiceState>(this.#invoices);
    const reconciledInvoicesByKey = new Map<string, PaymosInvoiceState>();
    if (typedSnapshot.invoices !== undefined) {
      if (!Array.isArray(typedSnapshot.invoices)) {
        throw new RangeError("PaymosGraphSnapshot.invoices must be an array.");
      }
      for (const rawInv of typedSnapshot.invoices) {
        const sanitized = sanitizePaymosInvoiceState(rawInv);
        this.#assertPartitionAllowed(sanitized.invoice_id, sanitized.is_test);
        const key = formatInvoicePartitionKey(sanitized.is_test, sanitized.invoice_id);
        const res = reconcilePaymosInvoiceState(stagedInvoiceMap.get(key), sanitized);
        stagedInvoiceMap.set(key, res.invoice);
        reconciledInvoicesByKey.set(key, res.invoice);
      }
    }

    if (typedSnapshot.paymentChannels !== undefined && !Array.isArray(typedSnapshot.paymentChannels)) {
      throw new RangeError("PaymosGraphSnapshot.paymentChannels must be an array.");
    }
    if (typedSnapshot.channelDeposits !== undefined && !Array.isArray(typedSnapshot.channelDeposits)) {
      throw new RangeError("PaymosGraphSnapshot.channelDeposits must be an array.");
    }
    if (typedSnapshot.withdrawals !== undefined && !Array.isArray(typedSnapshot.withdrawals)) {
      throw new RangeError("PaymosGraphSnapshot.withdrawals must be an array.");
    }
    if (typedSnapshot.refunds !== undefined && !Array.isArray(typedSnapshot.refunds)) {
      throw new RangeError("PaymosGraphSnapshot.refunds must be an array.");
    }

    const stagedChannels = (typedSnapshot.paymentChannels ?? []).map((c) =>
      normalizePaymentChannelRecord(c, expectedIsTest),
    );
    const stagedDeposits = (typedSnapshot.channelDeposits ?? []).map((d) =>
      normalizePaymentChannelDepositRecord(d, expectedIsTest),
    );
    const stagedWithdrawals = (typedSnapshot.withdrawals ?? []).map((w) =>
      normalizeWithdrawalRecord(w, expectedIsTest),
    );
    const stagedRefunds = (typedSnapshot.refunds ?? []).map((r) =>
      normalizeRefundRecord(r, expectedIsTest),
    );

    // Step 2: Build Cytoscape elements strictly from the reconciled/normalized entities.
    const elements = buildPaymosGraphElements(
      {
        invoices: [...reconciledInvoicesByKey.values()],
        paymentChannels: stagedChannels,
        channelDeposits: stagedDeposits,
        withdrawals: stagedWithdrawals,
        refunds: stagedRefunds,
      },
      {
        environment: this.#pinnedEnvironment,
        defaultProjectId: this.#defaultProjectId,
        redactionSecrets: this.#redactionSecrets,
      },
    );

    // Step 3: Commit state maps and Cytoscape graph atomically.
    for (const [key, inv] of reconciledInvoicesByKey.entries()) {
      this.#invoices.set(key, inv);
    }
    for (const c of stagedChannels) {
      this.#channels.set(`${envSegment(c.is_test)}:${c.id}`, c);
    }
    for (const d of stagedDeposits) {
      this.#deposits.set(`${envSegment(d.is_test)}:${d.id}`, d);
    }
    for (const w of stagedWithdrawals) {
      this.#withdrawals.set(`${envSegment(w.is_test)}:${w.withdrawal_id}`, w);
    }
    for (const rf of stagedRefunds) {
      this.#refunds.set(`${envSegment(rf.is_test)}:${rf.withdrawal_id}`, rf);
    }

    this.#applyElementsBatch(elements, (el) => {
      if (el.group === "edges") return true;
      const kind = el.data.paymosKind;
      return (
        kind === "invoice" ||
        kind === "payment_channel" ||
        kind === "channel_deposit" ||
        kind === "withdrawal" ||
        kind === "refund" ||
        kind === "settlement"
      );
    });

    return elements;
  }

  /**
   * Applies a verified Paymos webhook event envelope onto the Cytoscape graph:
   * - `invoice.*` (including `invoice.paid_late` and omitted `data.status` inference)
   * - `withdrawal.*` (including refunds with `data.type === "refund"`)
   * - `payment_channel.deposit.*`
   */
  applyWebhookEvent(event: PaymosReconcileWebhookEnvelope): PaymosGraphWebhookApplyResult {
    if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
      throw new RangeError("Webhook event envelope must be a plain object with a data object.");
    }
    const eventType = event.event_type;
    const data = event.data;

    if (eventType.startsWith("invoice.")) {
      const invoiceId = typeof data.invoice_id === "string" ? data.invoice_id : "";
      const isTest =
        typeof data.is_test === "boolean"
          ? data.is_test
          : this.#pinnedEnvironment !== undefined
            ? this.#pinnedEnvironment === "test"
            : undefined;
      if (typeof isTest === "boolean") {
        this.#assertPartitionAllowed(invoiceId || "invoice", isTest);
      }
      const existing =
        typeof isTest === "boolean" && invoiceId.length > 0
          ? this.#invoices.get(`${envSegment(isTest)}:${invoiceId}`)
          : undefined;
      const reconcileResult = reconcilePaymosInvoiceEvent(existing, event);
      this.#assertPartitionAllowed(
        reconcileResult.invoice.invoice_id,
        reconcileResult.invoice.is_test,
      );
      if (reconcileResult.applied || existing === undefined) {
        this.#invoices.set(reconcileResult.key, reconcileResult.invoice);
        const els = buildInvoiceElements(
          reconcileResult.invoice,
          this.#defaultProjectId,
          this.#redactionSecrets,
        );
        this.#applyElementsBatch(
          els,
          (el) =>
            el.data.paymosKind === "invoice" ||
            el.group === "edges" ||
            el.data.paymosKind === "settlement",
        );
      }
      return Object.freeze({
        applied: reconcileResult.applied,
        kind: "invoice" as const,
        reconcileResult,
      });
    }

    // Reject payment_url / hosted_checkout_url on ALL non-invoice webhook events
    if (
      (Object.prototype.hasOwnProperty.call(data, "payment_url") && data.payment_url !== undefined) ||
      (Object.prototype.hasOwnProperty.call(data, "hosted_checkout_url") &&
        data.hosted_checkout_url !== undefined)
    ) {
      throw new RangeError(
        "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.",
      );
    }

    assertNoNumericFinancialFields(data);
    assertNoCredentialLeak(data, {
      allowWidgetExternalOrderId: true,
      allowWidgetExternalId: true,
    });

    if (Object.prototype.hasOwnProperty.call(DEPOSIT_EVENT_EXPECTED_STATUS, eventType)) {
      const expectedStatus = DEPOSIT_EVENT_EXPECTED_STATUS[eventType]!;
      if (data.status !== undefined && data.status !== null && data.status !== expectedStatus) {
        throw new RangeError("Payment channel deposit webhook data.status contradicts event_type.");
      }
      if (data.is_final !== undefined) {
        const expectedFinal = expectedStatus === "confirmed";
        if (typeof data.is_final !== "boolean" || data.is_final !== expectedFinal) {
          throw new RangeError("Payment channel deposit webhook data.is_final contradicts event_type.");
        }
      }
      const deposit = this.upsertChannelDeposit({
        ...data,
        status: expectedStatus,
      });
      return Object.freeze({
        applied: true,
        kind: "channel_deposit" as const,
        deposit,
      });
    }

    if (Object.prototype.hasOwnProperty.call(WITHDRAWAL_EVENT_ALLOWED_STATUSES, eventType)) {
      const allowedStatuses = WITHDRAWAL_EVENT_ALLOWED_STATUSES[eventType]!;
      if (
        data.status !== undefined &&
        data.status !== null &&
        (typeof data.status !== "string" || !allowedStatuses.has(data.status))
      ) {
        throw new RangeError("Withdrawal webhook data.status contradicts event_type.");
      }
      const resolvedStatus =
        typeof data.status === "string"
          ? data.status
          : WITHDRAWAL_EVENT_DEFAULT_STATUS[eventType]!;
      const expectedIsFinal =
        resolvedStatus === "completed" ||
        resolvedStatus === "failed" ||
        resolvedStatus === "cancelled";
      if (data.is_final !== undefined) {
        if (typeof data.is_final !== "boolean" || data.is_final !== expectedIsFinal) {
          throw new RangeError("Withdrawal webhook data.is_final contradicts event_type.");
        }
      }

      if (data.type === "refund" || (typeof data.invoice_id === "string" && typeof data.mode === "string")) {
        const refund = this.upsertRefund({
          ...data,
          type: "refund",
          status: resolvedStatus,
          is_final: expectedIsFinal,
          created_at: typeof data.created_at === "number" ? data.created_at : event.occurred_at,
          project_id:
            typeof data.project_id === "string"
              ? data.project_id
              : this.#defaultProjectId ?? "prj_unknown",
        });
        return Object.freeze({
          applied: true,
          kind: "refund" as const,
          refund,
        });
      }

      const withdrawal = this.upsertWithdrawal({
        ...data,
        status: resolvedStatus,
        is_final: expectedIsFinal,
        external_order_id:
          typeof data.external_order_id === "string"
            ? data.external_order_id
            : typeof data.withdrawal_id === "string"
              ? data.withdrawal_id
              : "withdrawal",
        created_at: typeof data.created_at === "number" ? data.created_at : event.occurred_at,
      });
      return Object.freeze({
        applied: true,
        kind: "withdrawal" as const,
        withdrawal,
      });
    }

    throw new RangeError(`Unsupported Paymos webhook event_type "${eventType}".`);
  }

  /** Returns the stored reconciled invoice snapshot for `(invoiceId, isTest)`. */
  getInvoice(invoiceId: string, isTest?: boolean): PaymosInvoiceState | undefined {
    const resolvedIsTest =
      isTest ?? (this.#pinnedEnvironment !== undefined ? this.#pinnedEnvironment === "test" : undefined);
    if (resolvedIsTest !== undefined) {
      return this.#invoices.get(`${envSegment(resolvedIsTest)}:${invoiceId}`);
    }
    return this.#invoices.get(`live:${invoiceId}`) ?? this.#invoices.get(`test:${invoiceId}`);
  }

  /**
   * Returns the fail-closed, invoice-bound Paymos Hosted Checkout URL for `invoiceId`,
   * or `undefined` if absent or invalid.
   */
  getCheckoutUrl(invoiceId: string, isTest?: boolean): string | undefined {
    const inv = this.getInvoice(invoiceId, isTest);
    const raw = inv?.hosted_checkout_url ?? inv?.payment_url;
    if (raw === undefined) return undefined;
    const checked = validatePaymosCheckoutUrl(raw, inv!.invoice_id);
    return checked.valid ? checked.url : undefined;
  }

  /** Summarizes all Paymos elements currently in the bound Cytoscape instance. */
  summary(): PaymosCollectionSummary {
    return summarizePaymosElements(this.#cy.elements());
  }

  /** Exports a strictly scrubbed, prototype-pollution-safe JSON graph snapshot. */
  exportJson(options?: ExportPaymosGraphJsonOptions): PaymosExportedGraphJson {
    const mergedSecrets = [
      ...(this.#redactionSecrets ?? []),
      ...(options?.secrets ?? []),
    ];
    return exportPaymosGraphJson(
      this.#cy,
      mergedSecrets.length > 0 ? { secrets: mergedSecrets } : undefined,
    );
  }

  /** Removes all Paymos-managed elements from the Cytoscape instance and clears internal state. */
  clear(): void {
    this.#invoices.clear();
    this.#channels.clear();
    this.#deposits.clear();
    this.#withdrawals.clear();
    this.#refunds.clear();
    this.#cy.batch(() => {
      const existing = this.#cy.elements(".paymos-node, .paymos-edge");
      if (existing && existing.length > 0) {
        this.#cy.remove(existing);
      }
    });
  }

  /** Detaches this controller from the Cytoscape instance registry. */
  destroy(): void {
    CONTROLLER_MAP.delete(this.#cy);
  }
}

/**
 * Pure summary aggregator powering `eles.paymosSummary()`.
 * Uses exact `BigInt` decimal addition (`addDecimalStrings`) — ZERO floating-point money math.
 */
export function summarizePaymosElements(eles: CytoscapeCollectionLike): PaymosCollectionSummary {
  const countsByKind: Record<PaymosGraphNodeKind, number> = {
    merchant: 0,
    project: 0,
    invoice: 0,
    payment_channel: 0,
    asset_network: 0,
    currency: 0,
    channel_deposit: 0,
    withdrawal: 0,
    refund: 0,
    settlement: 0,
  };
  const invoicesByStatus: Record<PaymosInvoiceStatus, number> = {
    awaiting_client: 0,
    awaiting_payment: 0,
    confirming: 0,
    underpaid_waiting: 0,
    paid: 0,
    paid_over: 0,
    underpaid: 0,
    expired: 0,
    cancelled: 0,
  };

  let totalNodes = 0;
  let totalEdges = 0;
  let paidLateCount = 0;
  const envs = new Set<PaymosKeyEnvironment>();
  const currencies = new Set<string>();
  const networks = new Set<string>();
  const stablecoins = new Set<PaymosStablecoin>();
  const goldBacked = new Set<PaymosGoldBackedAsset>();
  const depositOnlyNets = new Set<PaymosDepositOnlyNetwork>();
  const totalsByCurrency: Record<string, string> = {};

  if (eles && typeof eles.forEach === "function") {
    eles.forEach((ele: CytoscapeElementLike) => {
      if (!ele || typeof ele.isNode !== "function") return;
      if (ele.isEdge()) {
        totalEdges += 1;
        return;
      }
      if (!ele.isNode()) return;
      totalNodes += 1;

      const rawData = ele.data();
      if (!rawData || typeof rawData !== "object") return;
      const data = rawData as Record<string, unknown>;

      if (data.environment === "live" || data.environment === "test") {
        envs.add(data.environment);
      }

      const kind = data.paymosKind;
      if (typeof kind === "string" && Object.prototype.hasOwnProperty.call(countsByKind, kind)) {
        countsByKind[kind as PaymosGraphNodeKind] += 1;
      }

      if (typeof data.currency === "string" && isPaymosCurrency(data.currency)) {
        currencies.add(data.currency);
        if (isPaymosStablecoin(data.currency)) stablecoins.add(data.currency);
        if (isPaymosGoldBackedAsset(data.currency)) goldBacked.add(data.currency);
      }

      if (typeof data.network === "string" && isPaymosDepositNetwork(data.network)) {
        networks.add(data.network);
        if (isPaymosDepositOnlyNetwork(data.network)) depositOnlyNets.add(data.network);
      }

      if (kind === "invoice") {
        if (typeof data.status === "string" && isPaymosInvoiceStatus(data.status)) {
          invoicesByStatus[data.status] += 1;
        }
        if (data.paidLate === true) {
          paidLateCount += 1;
        }
        if (
          typeof data.currency === "string" &&
          isPaymosCurrency(data.currency) &&
          typeof data.amount === "string" &&
          isCanonicalNonNegativeDecimal18(data.amount)
        ) {
          const decimals = getPaymosCurrencyDecimals(data.currency) ?? 2;
          const prev = totalsByCurrency[data.currency] ?? "0";
          totalsByCurrency[data.currency] = addDecimalStrings(prev, data.amount, decimals);
        }
      } else if (kind === "channel_deposit") {
        const gross = typeof data.gross === "string" ? data.gross : data.amount;
        if (
          typeof data.currency === "string" &&
          isPaymosCurrency(data.currency) &&
          typeof gross === "string" &&
          isCanonicalNonNegativeDecimal18(gross)
        ) {
          const decimals = getPaymosCurrencyDecimals(data.currency) ?? 2;
          const prev = totalsByCurrency[data.currency] ?? "0";
          totalsByCurrency[data.currency] = addDecimalStrings(prev, gross, decimals);
        }
      }
    });
  }

  return Object.freeze({
    totalNodes,
    totalEdges,
    countsByKind: Object.freeze(countsByKind),
    invoicesByStatus: Object.freeze(invoicesByStatus),
    paidLateCount,
    environments: Object.freeze([...envs].sort()),
    currencies: Object.freeze([...currencies].sort()),
    networks: Object.freeze([...networks].sort()),
    stablecoinAssets: Object.freeze([...stablecoins].sort()),
    goldBackedAssets: Object.freeze([...goldBacked].sort()),
    depositOnlyNetworks: Object.freeze([...depositOnlyNets].sort()),
    totalsByCurrency: Object.freeze(totalsByCurrency),
  });
}

function extractElementClasses(
  ele: CytoscapeElementLike,
  secrets?: readonly (string | null | undefined)[],
): readonly string[] {
  if (typeof ele.classes === "function") {
    const raw = ele.classes();
    if (Array.isArray(raw)) {
      return Object.freeze(
        raw
          .filter((c): c is string => typeof c === "string" && c.length > 0)
          .map((c) => redactSecrets(c, secrets)),
      );
    }
    if (typeof raw === "string" && raw.trim().length > 0) {
      return Object.freeze(
        raw
          .trim()
          .split(/\s+/)
          .map((c) => redactSecrets(c, secrets)),
      );
    }
  }
  return Object.freeze([]);
}

/**
 * Pure, prototype-pollution-safe, secret-scrubbed Cytoscape graph JSON exporter.
 * Guarantees ZERO raw Paymos secrets, ZERO `javascript:`/`vbscript:`/`data:` URLs,
 * and fail-closed `depth > 16` redaction across ALL node and edge data.
 */
export function exportPaymosGraphJson(
  cy: CytoscapeCoreLike,
  options?: ExportPaymosGraphJsonOptions,
): PaymosExportedGraphJson {
  if (!cy || typeof cy !== "object" || typeof cy.nodes !== "function" || typeof cy.edges !== "function") {
    throw new TypeError("exportPaymosGraphJson requires a valid Cytoscape.js Core instance.");
  }
  const secrets = options?.secrets;

  const nodes: {
    readonly group: "nodes";
    readonly data: Readonly<Record<string, unknown>>;
    readonly classes: readonly string[];
  }[] = [];

  const edges: {
    readonly group: "edges";
    readonly data: Readonly<Record<string, unknown>>;
    readonly classes: readonly string[];
  }[] = [];

  cy.nodes().forEach((node) => {
    const rawData = node.data();
    const cleanData =
      rawData && typeof rawData === "object"
        ? scrubPaymosGraphData(rawData as Record<string, unknown>, secrets)
        : { id: redactSecrets(node.id(), secrets) };
    nodes.push(
      Object.freeze({
        group: "nodes" as const,
        data: Object.freeze(cleanData),
        classes: extractElementClasses(node, secrets),
      }),
    );
  });

  cy.edges().forEach((edge) => {
    const rawData = edge.data();
    const cleanData =
      rawData && typeof rawData === "object"
        ? scrubPaymosGraphData(rawData as Record<string, unknown>, secrets)
        : { id: redactSecrets(edge.id(), secrets) };
    edges.push(
      Object.freeze({
        group: "edges" as const,
        data: Object.freeze(cleanData),
        classes: extractElementClasses(edge, secrets),
      }),
    );
  });

  const exported: PaymosExportedGraphJson = Object.freeze({
    schemaVersion: 1 as const,
    package: "cytoscape-paymos" as const,
    elements: Object.freeze({
      nodes: Object.freeze(nodes),
      edges: Object.freeze(edges),
    }),
    summary: summarizePaymosElements(cy.elements()),
  });

  // Final fail-closed defense-in-depth verification on serialized JSON.
  // Verified clean widget order/channel IDs on `externalOrderId`/`external_order_id`/`externalId`/`external_id`
  // are individually checked via `isCleanAllowingWidgetToken` so they are preserved without weakening scrubbing.
  const auditSerialized = JSON.stringify(exported, (key, val) => {
    if (isPreservableWidgetOrderId(key, val, secrets)) {
      return "__widget_id_ok__";
    }
    return val;
  });
  if (redactSecrets(auditSerialized, secrets) !== auditSerialized) {
    throw new PaymosStateError("Exported Cytoscape graph JSON failed post-redaction safety check.");
  }

  return exported;
}

/** Creates or retrieves the singleton `PaymosGraphController` bound to a Cytoscape Core instance. */
export function getPaymosController(
  cy: CytoscapeCoreLike,
  options?: PaymosGraphControllerOptions,
): PaymosGraphController {
  if (!cy || typeof cy !== "object") {
    throw new TypeError("getPaymosController requires a valid Cytoscape.js Core instance.");
  }
  assertBrowserOptionsSafe(options);

  const existing = CONTROLLER_MAP.get(cy);
  if (existing !== undefined) {
    if (options?.environment !== undefined) {
      const requestedEnv = normalizePaymosEnvironment(options.environment);
      if (existing.environment !== undefined && existing.environment !== requestedEnv) {
        throw new PaymosPartitionConflictError(
          "cy.paymos",
          existing.environment === "test",
          requestedEnv === "test",
        );
      }
    }
    if (options?.applyStylesheet === true) {
      existing.applyStylesheet({ theme: options.theme });
    }
    return existing;
  }

  const controller = new PaymosGraphController(cy, options);
  CONTROLLER_MAP.set(cy, controller);
  return controller;
}

/** Alias for {@link getPaymosController}. */
export const createPaymosGraphController = getPaymosController;

/**
 * Standard Cytoscape.js 3.x extension registrar (`cytoscape.use(cytoscapePaymos)`).
 * Registers:
 * - Core extension `cy.paymos(options?)` -> {@link PaymosGraphController}
 * - Collection extension `eles.paymosSummary()` -> {@link PaymosCollectionSummary}
 */
export function register(cytoscape: CytoscapeStaticLike): void {
  if (typeof cytoscape !== "function") {
    return;
  }

  cytoscape(
    "core",
    "paymos",
    function paymosCoreExtension(
      this: CytoscapeCoreLike,
      options?: PaymosGraphControllerOptions,
    ): PaymosGraphController {
      return getPaymosController(this, options);
    },
  );

  cytoscape(
    "collection",
    "paymosSummary",
    function paymosCollectionSummaryExtension(
      this: CytoscapeCollectionLike,
    ): PaymosCollectionSummary {
      return summarizePaymosElements(this);
    },
  );
}

/** Named alias for {@link register} (`cytoscape.use(cytoscapePaymos)`). */
export const cytoscapePaymos = register;

export { isPaymosTerminalInvoiceStatus };
