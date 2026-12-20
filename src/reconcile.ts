/**
 * Pure, browser-safe & server-safe Paymos domain validators, environment-partitioned
 * key helpers (`<live|test>:<invoice_id>`), entity normalizers (invoices, payment channels,
 * channel deposits, withdrawals, refunds), and monotonic 9-state reconciler for `cytoscape-paymos`.
 *
 * Zero Node built-ins, zero host globals, zero runtime dependencies.
 */

import {
  assertPaymosCheckoutUrl,
  canTransitionInvoiceStatus,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosRefundMode,
  isPaymosTerminalInvoiceStatus,
  isPaymosWithdrawalNetwork,
  isPaymosWithdrawalStatus,
  isReorgRewindTransition,
  isValidPaymosChainId,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_REFUND_FORBIDDEN_FIELDS,
  parseDecimalAmount,
  validateDestinationAddress,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import { PaymosPartitionConflictError, PaymosStateError } from "./problemDetails.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  redactSecrets,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  PaymosAssetBalance,
  PaymosEnvironmentInput,
  PaymosInvoiceOrderInfo,
  PaymosInvoicePaymentInfo,
  PaymosInvoiceProductItem,
  PaymosInvoiceState,
  PaymosInvoiceTransferInfo,
  PaymosKeyEnvironment,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelStatus,
  PaymosPaymentChannelTokenInfo,
  PaymosReconcileInvoiceResult,
  PaymosReconcileWebhookEnvelope,
  PaymosRefundRecord,
  PaymosWithdrawalRecord,
} from "./types.js";

const MAX_ID_LENGTH = 128;
const MAX_CANCEL_REASON_LENGTH = 500;
const MAX_CLIENT_ID_LENGTH = 200;
const MAX_PRODUCT_TITLE_SCALARS = 200;
const MAX_PRODUCT_DESCRIPTION_SCALARS = 2_000;
const MAX_INT32_QUANTITY = 2_147_483_647;
const MAX_PAYMENT_TRANSFERS = 500;
const MAX_STATE_DEPTH = 32;
const MAX_SCAN_DEPTH = 8;
const MAX_SCAN_NODES = 2_048;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const PARTITION_KEY_RE = /^(live|test):(inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123})$/;
const CANONICAL_NON_NEG_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const HMAC_SCHEME_RE = /(?:^|[^A-Za-z0-9_])hmac-sha256(?:[\s:=+]|$)/i;

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentapikey",
  "payment_api_key",
  "paymentsecret",
  "payment_secret",
  "paymentapisecret",
  "payment_api_secret",
  "payoutkey",
  "payout_key",
  "payoutapikey",
  "payout_api_key",
  "payoutsecret",
  "payout_secret",
  "payoutapisecret",
  "payout_api_secret",
  "webhooksecret",
  "webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previouswebhooksecret",
  "previous_webhook_secret",
  "previoussecret",
  "previous_secret",
]);

const FINANCIAL_AMOUNT_FIELD_NAMES: ReadonlySet<string> = new Set([
  "amount",
  "unit_amount",
  "expected",
  "paid",
  "remaining",
  "received",
  "exchange_rate",
  "minimum_deposit",
  "gross",
  "net",
  "fee",
  "network_fee",
  "processing_fee",
  "balance",
  "available",
  "pending",
  "locked",
  "total",
  "price",
  "subtotal",
  "paid_amount",
  "overpayment",
  "underpayment",
  "refund_amount",
]);

const FORBIDDEN_REFUND_FIELD_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_FORBIDDEN_FIELDS);

const ALLOWED_CREATE_INVOICE_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "amount",
  "currency",
  "external_order_id",
  "network",
  "customer_fee_percent",
  "client_id",
  "products",
]);

const ALLOWED_CREATE_WITHDRAWAL_FIELDS: ReadonlySet<string> = new Set([
  "destination_address",
  "network",
  "currency",
  "amount",
  "external_order_id",
]);

const ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "external_id",
]);

const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "blocked",
  "provisioning",
]);

const PAYMENT_CHANNEL_NETWORK_STATUS_SET: ReadonlySet<string> = new Set([
  "active",
  "provisioning",
]);

const WITHDRAWAL_TERMINAL_STATUS_SET: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);

const DEPOSIT_STATUS_SET: ReadonlySet<string> = new Set(["confirming", "reorged", "confirmed"]);

const WEBHOOK_EVENT_TO_STATUS: Readonly<Record<string, PaymosInvoiceStatus>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, PaymosInvoiceStatus>, {
    "invoice.awaiting_payment": "awaiting_payment",
    "invoice.confirming": "confirming",
    "invoice.underpaid_waiting": "underpaid_waiting",
    "invoice.paid": "paid",
    "invoice.paid_over": "paid_over",
    "invoice.underpaid": "underpaid",
    "invoice.expired": "expired",
    "invoice.cancelled": "cancelled",
  }),
);

/** Normalizes `"live"`, `"test"`, or `"sandbox"` into canonical `"live" | "test"`. */
export function normalizePaymosEnvironment(env: unknown): PaymosKeyEnvironment {
  if (env === "live") return "live";
  if (env === "test" || env === "sandbox") return "test";
  throw new RangeError('environment must be strictly "live", "test", or "sandbox".');
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  if (
    value instanceof Date ||
    value instanceof RegExp ||
    value instanceof Map ||
    value instanceof Set ||
    value instanceof WeakMap ||
    value instanceof WeakSet ||
    value instanceof Error ||
    value instanceof Promise ||
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value) ||
    (typeof Headers !== "undefined" && value instanceof Headers) ||
    (typeof URL !== "undefined" && value instanceof URL) ||
    (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams)
  ) {
    return false;
  }
  return Object.prototype.toString.call(value) === "[object Object]";
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function containsDisallowedMultilineControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      return true;
    }
  }
  return false;
}

/** Validates a canonical non-negative decimal string up to 20 integer digits and 18 decimal places (allows `"0"` / `"0.00"`). */
export function isCanonicalNonNegativeDecimal18(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 39 &&
    CANONICAL_NON_NEG_DECIMAL_RE.test(value)
  );
}

/** Validates a canonical strictly positive (`> 0`) decimal string up to 20 integer digits and 18 decimal places. */
export function isCanonicalPositiveDecimal18(value: unknown): value is string {
  return isCanonicalNonNegativeDecimal18(value) && /[1-9]/.test(value);
}

function assertCleanWireString(value: unknown, fieldName: string, maxLen = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`Paymos field "${fieldName}" must be a clean UTF-8 string.`);
  }
  return value;
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed) ||
    redactSecrets(trimmed) !== trimmed
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalWidgetSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsNonWidgetSecretPrefix(trimmed) ||
    !isCleanAllowingWidgetToken(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

export function normalizeOptionalHttpsUrl(
  value: unknown,
  fieldName: string,
): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_RE.test(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new PaymosStateError(`${fieldName} must be a valid https:// URL or null.`);
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
      throw new PaymosStateError(`${fieldName} must be a valid https:// URL without userinfo.`);
    }
  } catch (err) {
    if (err instanceof PaymosStateError) throw err;
    throw new PaymosStateError(`${fieldName} must be a valid https:// URL or null.`);
  }
  return value;
}

/** Validates a Paymos `inv_*` invoice identifier strictly. */
export function assertValidInvoiceId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > MAX_ID_LENGTH ||
    rawId.includes("..") ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId) ||
    containsAnchoredSecretPrefix(rawId) ||
    !INVOICE_ID_RE.test(rawId)
  ) {
    throw new RangeError('Invalid Paymos invoice_id (must match canonical "inv_*" format).');
  }
  return rawId;
}

/** Validates a Paymos `prj_*` project identifier strictly. */
export function assertValidProjectId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > MAX_ID_LENGTH ||
    rawId.includes("..") ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId) ||
    containsAnchoredSecretPrefix(rawId) ||
    !PROJECT_ID_RE.test(rawId)
  ) {
    throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
  }
  return rawId;
}

/**
 * Formats the strict environment-isolated invoice partition key `<live|test>:<invoice_id>`
 * so sandbox (`test:inv_*`) and live (`live:inv_*`) invoices never collide across environments.
 */
export function formatInvoicePartitionKey(isTest: boolean, invoiceId: string): string {
  if (typeof isTest !== "boolean") {
    throw new RangeError("isTest must be a strict boolean.");
  }
  const validId = assertValidInvoiceId(invoiceId);
  return `${isTest ? "test" : "live"}:${validId}`;
}

export interface ParsedInvoicePartitionKey {
  readonly isTest: boolean;
  readonly environment: PaymosKeyEnvironment;
  readonly invoiceId: string;
}

/** Parses a strict `<live|test>:<invoice_id>` partition key. */
export function parseInvoicePartitionKey(rawKey: unknown): ParsedInvoicePartitionKey | null {
  if (typeof rawKey !== "string") return null;
  const match = PARTITION_KEY_RE.exec(rawKey);
  if (!match) return null;
  const env = match[1] as PaymosKeyEnvironment;
  const invoiceId = match[2]!;
  if (containsAnchoredSecretPrefix(invoiceId)) return null;
  return Object.freeze({
    isTest: env === "test",
    environment: env,
    invoiceId,
  });
}

/**
 * Validates a required `external_order_id`:
 * - Invoices (`maxLen = 128`, `disallowLowercaseWidgetPrefix = true`):
 *   enforces case-sensitive ordinal ban on lowercase `"wgt_"` while explicitly permitting `"WGT_*"` and `"WGT_.abc123"`.
 * - Refunds & Withdrawals (`maxLen = 200`, `disallowLowercaseWidgetPrefix = false`):
 *   permits widget IDs while rejecting real server credentials (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`).
 */
export function assertValidExternalOrderId(
  raw: unknown,
  maxLen: number = MAX_ID_LENGTH,
  disallowLowercaseWidgetPrefix = true,
): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsNonWidgetSecretPrefix(raw)
  ) {
    throw new RangeError(
      `external_order_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new RangeError(
      `external_order_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  if (disallowLowercaseWidgetPrefix && trimmed.startsWith("wgt_")) {
    throw new RangeError(
      'external_order_id must not start with the case-sensitive reserved lowercase "wgt_" prefix.',
    );
  }
  if (!isCleanAllowingWidgetToken(trimmed)) {
    throw new RangeError("external_order_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates a required cancel `reason` (`1..500` UTF-16 code units). */
export function assertValidCancelReason(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > MAX_CANCEL_REASON_LENGTH ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(
      `Cancel reason is required and must be a non-empty string (1..${MAX_CANCEL_REASON_LENGTH} UTF-16 code units) without controls or secrets.`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_CANCEL_REASON_LENGTH) {
    throw new RangeError(
      `Cancel reason is required and must be a non-empty string (1..${MAX_CANCEL_REASON_LENGTH} UTF-16 code units).`,
    );
  }
  if (redactSecrets(trimmed) !== trimmed) {
    throw new RangeError("Cancel reason must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates a required Payment Channel `external_id` (`1..128` chars; no `wgt_` ban). */
export function assertValidExternalId(raw: unknown, maxLen: number = MAX_ID_LENGTH): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsNonWidgetSecretPrefix(raw)
  ) {
    throw new RangeError(
      `external_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new RangeError(
      `external_id is required and must be a valid non-empty UTF-8 string (<= ${maxLen} chars).`,
    );
  }
  if (!isCleanAllowingWidgetToken(trimmed)) {
    throw new RangeError("external_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates an optional invoice `client_id` (`1..200` chars). */
export function assertValidClientId(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(
      `client_id must be a valid non-empty UTF-8 string (<= ${MAX_CLIENT_ID_LENGTH} chars).`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_CLIENT_ID_LENGTH) {
    throw new RangeError(
      `client_id must be a valid non-empty UTF-8 string (<= ${MAX_CLIENT_ID_LENGTH} chars).`,
    );
  }
  if (redactSecrets(trimmed) !== trimmed) {
    throw new RangeError("client_id must not contain credentials or secrets.");
  }
  return trimmed;
}

/** Validates an optional invoice `customer_fee_percent` (strict integer `0..100`). */
export function assertValidCustomerFeePercent(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0 || raw > 100) {
    throw new RangeError("customer_fee_percent must be a strict integer between 0 and 100.");
  }
  return raw;
}

/**
 * Recursively enforces that NO Paymos API keys, signing secrets, webhook secrets,
 * or HMAC tokens appear in validated Paymos payloads or graph state.
 */
export function assertNoCredentialLeak(
  rawOptions: Record<string, unknown>,
  options?: {
    readonly allowWidgetExternalOrderId?: boolean | undefined;
    readonly allowWidgetExternalId?: boolean | undefined;
  },
): void {
  if (!rawOptions || typeof rawOptions !== "object") return;
  const allowWidgetExternalOrderId = options?.allowWidgetExternalOrderId === true;
  const allowWidgetExternalId = options?.allowWidgetExternalId === true;
  const seen = new WeakSet<object>();
  let visited = 0;

  const scan = (node: unknown, depth: number, allowWidgetLeaf = false, parentKey = ""): void => {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      const badString = allowWidgetLeaf
        ? HMAC_SCHEME_RE.test(node) ||
          containsNonWidgetSecretPrefix(node) ||
          !isCleanAllowingWidgetToken(node)
        : HMAC_SCHEME_RE.test(node) || containsAnchoredSecretPrefix(node);
      if (badString) {
        throw new PaymosStateError(
          "Paymos API keys, signing secrets, webhook secrets, and HMAC-SHA256 tokens must never appear in Paymos payloads or graph elements.",
        );
      }
      return;
    }
    if (typeof node !== "object") return;
    if (depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_NODES) {
      throw new PaymosStateError(
        `Paymos payload exceeded maximum credential-scan bounds (depth <= ${MAX_SCAN_DEPTH}, nodes <= ${MAX_SCAN_NODES}).`,
      );
    }
    if (seen.has(node)) return;
    seen.add(node);
    visited += 1;

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        scan(node[i], depth + 1, false, "");
      }
      return;
    }

    let cur: object | null = node;
    while (cur !== null && cur !== Object.prototype) {
      for (const prop of Object.getOwnPropertyNames(cur)) {
        const lowerProp = toAsciiLowerCase(prop);
        if (FORBIDDEN_CREDENTIAL_KEYS.has(lowerProp)) {
          const desc = Object.getOwnPropertyDescriptor(cur, prop);
          if (!desc || "get" in desc || desc.value !== undefined) {
            throw new PaymosStateError(
              "Paymos API keys, signing secrets, and webhook secrets are forbidden in Paymos state.",
            );
          }
          continue;
        }
        let propVal: unknown;
        try {
          propVal = (node as Record<string, unknown>)[prop];
        } catch {
          continue;
        }
        if (propVal === undefined || typeof propVal === "function") continue;
        const childAllowWidget =
          (allowWidgetExternalOrderId &&
            ((depth === 0 && prop === "external_order_id") ||
              (depth === 1 && parentKey === "order" && prop === "external_id"))) ||
          (allowWidgetExternalId &&
            depth === 0 &&
            (prop === "external_id" || prop === "payment_channel_external_id"));
        scan(propVal, depth + 1, childAllowWidget, prop);
      }
      cur = Object.getPrototypeOf(cur);
    }
  };

  scan(rawOptions, 0, false, "");
}

/**
 * Recursively enforces that NO monetary/financial field is represented as a JS `number`.
 */
export function assertNoNumericFinancialFields(value: unknown, path = "$"): void {
  const active = new WeakSet<object>();

  const walk = (node: unknown, currentPath: string, depth: number): void => {
    if (node === null || node === undefined || typeof node !== "object") return;
    if (depth > MAX_STATE_DEPTH) {
      throw new PaymosStateError(
        `Paymos payload exceeded maximum nesting depth (${MAX_STATE_DEPTH}) at ${currentPath}.`,
      );
    }
    if (active.has(node)) {
      throw new PaymosStateError(`Circular reference detected in Paymos payload at ${currentPath}.`);
    }
    active.add(node);
    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          walk(node[i], `${currentPath}[${i}]`, depth + 1);
        }
        return;
      }
      const rec = node as Record<string, unknown>;
      const seenKeys = new Set<string>();
      let cur: object | null = rec;
      while (cur !== null && cur !== Object.prototype) {
        for (const key of Object.getOwnPropertyNames(cur)) {
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          if (FORBIDDEN_OBJECT_KEYS.has(key)) {
            throw new PaymosStateError(`Forbidden prototype key "${key}" at ${currentPath}.`);
          }
          const child = rec[key];
          const lowerKey = toAsciiLowerCase(key);
          if (FINANCIAL_AMOUNT_FIELD_NAMES.has(lowerKey) && typeof child === "number") {
            throw new PaymosStateError(
              `Numeric financial field "${currentPath}.${key}" is forbidden; Paymos monetary amounts must be canonical decimal strings.`,
            );
          }
          if (child !== null && typeof child === "object") {
            walk(child, `${currentPath}.${key}`, depth + 1);
          }
        }
        cur = Object.getPrototypeOf(cur);
      }
    } finally {
      active.delete(node);
    }
  };

  walk(value, path, 0);
}

/**
 * Validates invoice line items per `contract.json` (`products_wire`):
 * - `1..50` items
 * - `title` trimmed `1..200` Unicode scalar values
 * - `description` optional trimmed `<= 2000` Unicode scalar values; whitespace-only or `null` OMITTED
 * - `quantity` positive Int32 integer (`1..2_147_483_647`)
 * - `unit_amount` canonical non-negative decimal string up to 20 int digits / 18dp (allowing `"0"` / `"0.00"`)
 */
export function normalizeInvoiceProducts(
  rawProducts: unknown,
  currency?: string,
): readonly PaymosInvoiceProductItem[] | undefined {
  if (rawProducts === undefined || rawProducts === null) return undefined;
  if (!Array.isArray(rawProducts)) {
    throw new RangeError("products must be an array of line items when provided.");
  }
  if (rawProducts.length < 1 || rawProducts.length > 50) {
    throw new RangeError("products must contain between 1 and 50 items.");
  }
  if (currency !== undefined && !isPaymosCurrency(currency)) {
    throw new RangeError("products currency must be a canonical uppercase Paymos currency code.");
  }

  const items: PaymosInvoiceProductItem[] = [];
  for (const rawItem of rawProducts) {
    if (!isPlainRecord(rawItem)) {
      throw new RangeError("Each product item must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(rawItem)) {
      if (
        key !== "title" &&
        key !== "description" &&
        key !== "quantity" &&
        key !== "unit_amount"
      ) {
        throw new RangeError(`Unsupported product item field "${key}".`);
      }
    }
    if (
      typeof rawItem.title !== "string" ||
      containsControlChar(rawItem.title) ||
      containsLoneSurrogate(rawItem.title) ||
      containsAnchoredSecretPrefix(rawItem.title)
    ) {
      throw new RangeError("Product item title must be a non-empty valid UTF-8 string.");
    }
    const trimmedTitle = rawItem.title.trim();
    if (trimmedTitle.length === 0 || [...trimmedTitle].length > MAX_PRODUCT_TITLE_SCALARS) {
      throw new RangeError(
        `Product item title must contain between 1 and ${MAX_PRODUCT_TITLE_SCALARS} Unicode scalar values.`,
      );
    }
    if (
      typeof rawItem.quantity !== "number" ||
      !Number.isSafeInteger(rawItem.quantity) ||
      rawItem.quantity < 1 ||
      rawItem.quantity > MAX_INT32_QUANTITY
    ) {
      throw new RangeError(
        `Product item quantity must be a positive Int32 integer (1..${MAX_INT32_QUANTITY}).`,
      );
    }
    if (!isCanonicalNonNegativeDecimal18(rawItem.unit_amount)) {
      throw new RangeError(
        'Product item unit_amount must be a canonical non-negative decimal string up to 20 integer digits and 18 decimal places (for example "0.00" or "24.50").',
      );
    }

    let description: string | undefined;
    if (rawItem.description !== undefined && rawItem.description !== null) {
      if (
        typeof rawItem.description !== "string" ||
        containsDisallowedMultilineControlChar(rawItem.description) ||
        containsLoneSurrogate(rawItem.description) ||
        containsAnchoredSecretPrefix(rawItem.description)
      ) {
        throw new RangeError("Product item description must be a valid UTF-8 string.");
      }
      const trimmedDesc = rawItem.description.trim();
      if ([...trimmedDesc].length > MAX_PRODUCT_DESCRIPTION_SCALARS) {
        throw new RangeError(
          `Product item description must not exceed ${MAX_PRODUCT_DESCRIPTION_SCALARS} Unicode scalar values.`,
        );
      }
      if (trimmedDesc.length > 0) {
        description = trimmedDesc;
      }
    }

    items.push(
      Object.freeze({
        title: trimmedTitle,
        ...(description !== undefined ? { description } : {}),
        quantity: rawItem.quantity,
        unit_amount: rawItem.unit_amount,
      }),
    );
  }
  return Object.freeze(items);
}

/**
 * Validates and builds a canonical `POST /v1/invoices` payload matching Paymos domain rules.
 */
export function validateCreateInvoiceInput(
  input: CreatePaymosInvoiceInput,
  defaultProjectId?: string,
): Readonly<Record<string, unknown>> {
  if (!isPlainRecord(input)) {
    throw new RangeError("createInvoice input must be a plain object.");
  }
  assertNoCredentialLeak(input, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(input);

  for (const key of Object.getOwnPropertyNames(input)) {
    if (!ALLOWED_CREATE_INVOICE_FIELDS.has(key)) {
      throw new RangeError(
        `Unsupported field "${key}" on POST /v1/invoices; allowed fields are project_id, amount, currency, external_order_id, network, customer_fee_percent, client_id, and products.`,
      );
    }
  }

  const projectId =
    input.project_id !== undefined || defaultProjectId !== undefined
      ? assertValidProjectId(input.project_id ?? defaultProjectId)
      : undefined;

  if (typeof input.currency !== "string" || !isPaymosCurrency(input.currency)) {
    throw new RangeError(
      "createInvoice requires a canonical uppercase Paymos currency (4 stablecoins, gold-backed XAUT, or 45 ISO 4217 fiats).",
    );
  }
  const amountCheck = parseDecimalAmount(input.amount, input.currency);
  if (!amountCheck.valid) {
    throw new RangeError(amountCheck.message);
  }

  // Case-sensitive ordinal `wgt_` ban while explicitly allowing `WGT_*` and `WGT_.abc123`.
  const externalOrderId = assertValidExternalOrderId(input.external_order_id, 128, true);

  const body: Record<string, unknown> = {
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    amount: amountCheck.amount,
    currency: input.currency,
    external_order_id: externalOrderId,
  };

  if (input.network !== undefined) {
    if (typeof input.network !== "string" || !isPaymosDepositNetwork(input.network)) {
      throw new RangeError(
        "Unsupported Paymos deposit network. Expected one of the 13 supported mainnet deposit networks.",
      );
    }
    if (!isPaymosCryptoAsset(input.currency)) {
      throw new RangeError(
        "network cannot be specified when currency is a fiat currency; only crypto assets (USDT, USDC, USD1, DAI, or gold-backed XAUT) accept a deposit network.",
      );
    }
    if (!isAssetCompatibleWithNetwork(input.currency, input.network, "deposit")) {
      throw new RangeError(
        `Asset "${input.currency}" is not supported for deposits on network "${input.network}".`,
      );
    }
    body.network = input.network;
  }

  if (input.customer_fee_percent !== undefined) {
    body.customer_fee_percent = assertValidCustomerFeePercent(input.customer_fee_percent);
  }

  if (input.client_id !== undefined) {
    body.client_id = assertValidClientId(input.client_id);
  }

  if (input.products !== undefined) {
    body.products =
      input.products === null ? null : normalizeInvoiceProducts(input.products, input.currency);
  }

  return Object.freeze(body);
}

/**
 * Validates and builds a canonical `POST /v1/withdrawals` payload (strictly 5 fields,
 * NO `project_id`, 11 withdrawal networks rejecting `NEAR` and `SUI`, full per-family
 * EVM / TRON Base58Check / TON CRC16 / SOL Base58 address validation).
 */
export function validateCreateWithdrawalInput(
  input: CreatePaymosWithdrawalInput,
): Readonly<Record<string, unknown>> {
  if (!isPlainRecord(input)) {
    throw new RangeError("createWithdrawal input must be a plain object.");
  }
  assertNoCredentialLeak(input, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(input);

  for (const key of Object.getOwnPropertyNames(input)) {
    if (!ALLOWED_CREATE_WITHDRAWAL_FIELDS.has(key)) {
      throw new RangeError(
        `Unsupported field "${key}" on POST /v1/withdrawals; allowed fields are destination_address, network, currency, amount, and external_order_id only (no project_id).`,
      );
    }
  }

  const rawNetwork: unknown = input.network;
  if (typeof rawNetwork !== "string" || !isPaymosWithdrawalNetwork(rawNetwork)) {
    throw new RangeError(
      "createWithdrawal network must be one of the 11 supported Paymos withdrawal networks (NEAR and SUI are deposit-only).",
    );
  }

  const rawCurrency: unknown = input.currency;
  if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
    throw new RangeError(
      "createWithdrawal currency must be a supported Paymos crypto asset (4 stablecoins USDT/USDC/USD1/DAI or gold-backed XAUT).",
    );
  }

  if (!isAssetCompatibleWithNetwork(rawCurrency, rawNetwork, "withdrawal")) {
    throw new RangeError(
      `Asset "${rawCurrency}" is not supported for withdrawals on network "${rawNetwork}".`,
    );
  }

  if (
    typeof input.destination_address !== "string" ||
    input.destination_address.trim().length === 0 ||
    input.destination_address.length > 256 ||
    containsControlChar(input.destination_address) ||
    containsLoneSurrogate(input.destination_address) ||
    containsAnchoredSecretPrefix(input.destination_address) ||
    redactSecrets(input.destination_address) !== input.destination_address
  ) {
    throw new RangeError("destination_address must be a non-empty valid wallet address.");
  }

  const trimmedAddress = input.destination_address.trim();
  const addrCheck = validateDestinationAddress(trimmedAddress, rawNetwork);
  if (!addrCheck.valid) {
    throw new RangeError(addrCheck.reason ?? "Invalid withdrawal destination_address.");
  }

  if (!isCanonicalPositiveDecimal18(input.amount)) {
    throw new RangeError(
      "createWithdrawal amount must be a positive canonical decimal string (up to 18 decimals, never a float).",
    );
  }

  const extOrderId = assertValidExternalOrderId(input.external_order_id, 200, false);

  return Object.freeze({
    destination_address: trimmedAddress,
    network: rawNetwork,
    currency: rawCurrency,
    amount: input.amount,
    external_order_id: extOrderId,
  });
}

/**
 * Validates and builds a canonical `POST /v1/refunds` payload (`external_order_id <= 200`
 * with NO `wgt_` ban; rejects client-supplied amount/currency/network/address/parts).
 */
export function validateCreateRefundInput(
  input: CreatePaymosRefundInput,
): Readonly<Record<string, unknown>> {
  if (!isPlainRecord(input)) {
    throw new RangeError("createRefund input must be a plain object.");
  }
  assertNoCredentialLeak(input, { allowWidgetExternalOrderId: true });
  for (const key of Object.getOwnPropertyNames(input)) {
    if (FORBIDDEN_REFUND_FIELD_SET.has(key)) {
      throw new RangeError(
        `Field "${key}" is forbidden on POST /v1/refunds; refund amount and routing are server-calculated by Paymos.`,
      );
    }
    if (key !== "invoice_id" && key !== "mode" && key !== "external_order_id") {
      throw new RangeError(
        `Unsupported field "${key}" on POST /v1/refunds; allowed fields are invoice_id, mode, and external_order_id.`,
      );
    }
  }
  const invoiceId = assertValidInvoiceId(input.invoice_id);
  if (!isPaymosRefundMode(input.mode)) {
    throw new RangeError('Refund mode must be "full" or "overpayment".');
  }
  const externalOrderId = assertValidExternalOrderId(input.external_order_id, 200, false);

  return Object.freeze({
    invoice_id: invoiceId,
    mode: input.mode,
    external_order_id: externalOrderId,
  });
}

/** Validates and builds a canonical `POST /v1/payment-channels` payload (`{ project_id, external_id }`). */
export function validateCreatePaymentChannelInput(
  input: CreatePaymosPaymentChannelInput,
  defaultProjectId?: string,
): Readonly<Record<string, unknown>> {
  if (!isPlainRecord(input)) {
    throw new RangeError("createPaymentChannel input must be a plain object.");
  }
  assertNoCredentialLeak(input, { allowWidgetExternalId: true });
  for (const key of Object.getOwnPropertyNames(input)) {
    if (!ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS.has(key)) {
      throw new RangeError(
        `Unsupported field "${key}" on POST /v1/payment-channels; allowed fields are project_id and external_id only.`,
      );
    }
  }
  const projectId = assertValidProjectId(input.project_id ?? defaultProjectId);
  const externalId = assertValidExternalId(input.external_id, 128);
  return Object.freeze({
    project_id: projectId,
    external_id: externalId,
  });
}

function normalizeOrderInfo(rawOrder: unknown): PaymosInvoiceOrderInfo | undefined {
  if (rawOrder === undefined || rawOrder === null) return undefined;
  if (!isPlainRecord(rawOrder)) {
    throw new PaymosStateError("Invoice order must be a plain object.");
  }

  let currency: PaymosCurrency | undefined;
  if (rawOrder.currency !== undefined && rawOrder.currency !== null) {
    if (typeof rawOrder.currency !== "string" || !isPaymosCurrency(rawOrder.currency)) {
      throw new PaymosStateError("Invoice order.currency must be a canonical Paymos currency.");
    }
    currency = rawOrder.currency;
  }

  let amount: string | undefined;
  if (rawOrder.amount !== undefined && rawOrder.amount !== null) {
    if (typeof rawOrder.amount !== "string") {
      throw new PaymosStateError("Invoice order.amount must be a decimal string, never a float.");
    }
    if (currency === undefined) {
      throw new PaymosStateError(
        "Invoice order.amount requires a same-domain order.currency atomic pair (never borrow payment.currency).",
      );
    }
    const check = parseDecimalAmount(rawOrder.amount, currency);
    if (!check.valid) {
      throw new PaymosStateError(`Invalid invoice order.amount: ${check.message}`);
    }
    amount = check.amount;
  }

  const externalId = normalizeOptionalWidgetSafeString(rawOrder.external_id, 128);
  const clientId = normalizeOptionalSafeString(rawOrder.client_id, MAX_CLIENT_ID_LENGTH);
  const priceId = normalizeOptionalSafeString(rawOrder.price_id, 128);
  let network: PaymosDepositNetwork | undefined;
  if (rawOrder.network !== undefined && rawOrder.network !== null) {
    if (typeof rawOrder.network !== "string" || !isPaymosDepositNetwork(rawOrder.network)) {
      throw new PaymosStateError("Invoice order.network must be a canonical Paymos deposit network.");
    }
    network = rawOrder.network;
  }
  const products =
    rawOrder.products !== undefined && rawOrder.products !== null
      ? normalizeInvoiceProducts(rawOrder.products, currency)
      : undefined;

  if (
    externalId === undefined &&
    amount === undefined &&
    currency === undefined &&
    network === undefined &&
    clientId === undefined &&
    priceId === undefined &&
    products === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(externalId !== undefined ? { external_id: externalId } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(clientId !== undefined ? { client_id: clientId } : {}),
    ...(priceId !== undefined ? { price_id: priceId } : {}),
    ...(products !== undefined ? { products } : {}),
  });
}

function normalizePaymentTransfers(
  rawTransfers: unknown,
): readonly PaymosInvoiceTransferInfo[] | undefined {
  if (rawTransfers === undefined || rawTransfers === null) return undefined;
  if (!Array.isArray(rawTransfers)) {
    throw new PaymosStateError("Invoice payment.transfers must be an array.");
  }
  if (rawTransfers.length > MAX_PAYMENT_TRANSFERS) {
    throw new PaymosStateError(
      `Invoice payment.transfers exceeded maximum allowed entries (${MAX_PAYMENT_TRANSFERS}).`,
    );
  }
  const out: PaymosInvoiceTransferInfo[] = [];
  for (const item of rawTransfers) {
    if (!isPlainRecord(item)) {
      throw new PaymosStateError("Each invoice payment transfer must be a plain object.");
    }
    const txHash = normalizeOptionalSafeString(item.tx_hash, 256);
    if (txHash === undefined) {
      throw new PaymosStateError("Invoice payment transfer is missing valid tx_hash.");
    }
    if (!isCanonicalNonNegativeDecimal18(item.amount)) {
      throw new PaymosStateError(
        "Invoice payment transfer amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const status = normalizeOptionalSafeString(item.status, 64);
    if (status === undefined) {
      throw new PaymosStateError("Invoice payment transfer is missing valid status.");
    }
    const createdAt = isValidUnixSeconds(item.created_at) ? item.created_at : undefined;
    const confirmedAt =
      item.confirmed_at === null
        ? null
        : isValidUnixSeconds(item.confirmed_at)
          ? item.confirmed_at
          : undefined;
    const requiredConfirmations =
      typeof item.required_confirmations === "number" &&
      Number.isSafeInteger(item.required_confirmations) &&
      item.required_confirmations >= 0
        ? item.required_confirmations
        : undefined;
    const estimatedConfirmationAt =
      item.estimated_confirmation_at === null
        ? null
        : isValidUnixSeconds(item.estimated_confirmation_at)
          ? item.estimated_confirmation_at
          : undefined;
    const explorerUrl = normalizeOptionalHttpsUrl(item.explorer_url, "explorer_url");

    out.push(
      Object.freeze({
        tx_hash: txHash,
        amount: item.amount,
        status,
        ...(createdAt !== undefined ? { created_at: createdAt } : {}),
        ...(confirmedAt !== undefined ? { confirmed_at: confirmedAt } : {}),
        ...(requiredConfirmations !== undefined
          ? { required_confirmations: requiredConfirmations }
          : {}),
        ...(estimatedConfirmationAt !== undefined
          ? { estimated_confirmation_at: estimatedConfirmationAt }
          : {}),
        ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
      }),
    );
  }
  return Object.freeze(out);
}

export function normalizePaymosPaymentInfo(
  rawPayment: unknown,
  isTest?: boolean,
): PaymosInvoicePaymentInfo | undefined {
  if (rawPayment === undefined || rawPayment === null) return undefined;
  if (!isPlainRecord(rawPayment)) {
    throw new PaymosStateError("Invoice payment must be a plain object.");
  }

  const network = normalizeOptionalSafeString(rawPayment.network, 32);
  let currency = undefined;
  if (rawPayment.currency !== undefined && rawPayment.currency !== null) {
    if (typeof rawPayment.currency !== "string" || !isPaymosCryptoAsset(rawPayment.currency)) {
      throw new PaymosStateError(
        "Invoice payment.currency must be a canonical Paymos crypto asset (4 stablecoins USDT/USDC/USD1/DAI or gold-backed XAUT).",
      );
    }
    currency = rawPayment.currency;
  }

  let chainId: number | string | null | undefined;
  if (rawPayment.chain_id === null) {
    chainId = null;
  } else if (typeof rawPayment.chain_id === "number") {
    if (!isValidPaymosChainId(rawPayment.chain_id, isTest)) {
      throw new PaymosStateError(
        isTest === true
          ? "Invoice payment.chain_id must be a canonical Paymos mainnet or testnet chain_id."
          : "Invoice payment.chain_id must be a canonical Paymos mainnet chain_id (TON_TESTNET = -3 is rejected on live invoices).",
      );
    }
    chainId = rawPayment.chain_id;
  } else if (rawPayment.chain_id !== undefined) {
    const cleanChainId = normalizeOptionalSafeString(rawPayment.chain_id, 64);
    if (cleanChainId === undefined) {
      throw new PaymosStateError("Invoice payment.chain_id must be a valid string, integer, or null.");
    }
    chainId = cleanChainId;
  }

  const address = normalizeOptionalSafeString(rawPayment.address, 256);
  const contractAddress = normalizeOptionalSafeString(rawPayment.contract_address, 256);
  const txHash = normalizeOptionalSafeString(rawPayment.tx_hash, 256);

  let expected: string | undefined;
  if (rawPayment.expected !== undefined && rawPayment.expected !== null) {
    if (!isCanonicalPositiveDecimal18(rawPayment.expected)) {
      throw new PaymosStateError(
        "Invoice payment.expected must be a positive canonical decimal string (up to 18 decimals).",
      );
    }
    expected = rawPayment.expected;
  }

  let exchangeRate: string | undefined;
  if (rawPayment.exchange_rate !== undefined && rawPayment.exchange_rate !== null) {
    if (!isCanonicalPositiveDecimal18(rawPayment.exchange_rate)) {
      throw new PaymosStateError(
        "Invoice payment.exchange_rate must be a positive canonical decimal string (up to 18 decimals).",
      );
    }
    exchangeRate = rawPayment.exchange_rate;
  }

  const parseNonNeg = (field: string, value: unknown): string | undefined => {
    if (value === undefined || value === null) return undefined;
    if (!isCanonicalNonNegativeDecimal18(value)) {
      throw new PaymosStateError(
        `Invoice payment.${field} must be a canonical non-negative decimal string (up to 18 decimals).`,
      );
    }
    return value;
  };

  const paid = parseNonNeg("paid", rawPayment.paid);
  const remaining = parseNonNeg("remaining", rawPayment.remaining);
  const fee = parseNonNeg("fee", rawPayment.fee);
  const net = parseNonNeg("net", rawPayment.net);
  const received = parseNonNeg("received", rawPayment.received);
  const transfers = normalizePaymentTransfers(rawPayment.transfers);

  if (
    network === undefined &&
    currency === undefined &&
    chainId === undefined &&
    address === undefined &&
    contractAddress === undefined &&
    expected === undefined &&
    paid === undefined &&
    remaining === undefined &&
    fee === undefined &&
    net === undefined &&
    exchangeRate === undefined &&
    received === undefined &&
    txHash === undefined &&
    transfers === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(network !== undefined ? { network } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(address !== undefined ? { address } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(expected !== undefined ? { expected } : {}),
    ...(paid !== undefined ? { paid } : {}),
    ...(remaining !== undefined ? { remaining } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(exchangeRate !== undefined ? { exchange_rate: exchangeRate } : {}),
    ...(received !== undefined ? { received } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transfers !== undefined ? { transfers } : {}),
  });
}

/**
 * Sanitizes and validates a Paymos invoice snapshot:
 * - Zero API keys / secrets / HMAC tokens
 * - Zero numeric float financial fields (incl. `remaining`, `exchange_rate`, `products[].unit_amount`)
 * - Strict atomic `(amount, currency)` pairing & crypto-vs-fiat domain separation
 * - Strict Hosted Checkout URL allowlist bound to `invoice_id`
 * - `TON_TESTNET = -3` rejected when `is_test === false`
 * - Enforces `paid_late_at` strictly on terminal `"expired"` or `"underpaid"` invoices
 *   AND `paid_late_at >= expires_at` whenever `expires_at` is present.
 */
export function sanitizePaymosInvoiceState(rawState: unknown): PaymosInvoiceState {
  if (!isPlainRecord(rawState)) {
    throw new PaymosStateError("Paymos invoice state must be a plain object.");
  }

  assertNoCredentialLeak(rawState, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(rawState);

  let invoiceId: string;
  try {
    invoiceId = assertValidInvoiceId(rawState.invoice_id);
  } catch (err) {
    throw new PaymosStateError(
      err instanceof Error ? err.message : "Invalid Paymos invoice_id in invoice state.",
    );
  }

  if (!isPaymosInvoiceStatus(rawState.status)) {
    throw new PaymosStateError("Unsupported Paymos invoice status in invoice state.");
  }
  const status: PaymosInvoiceStatus = rawState.status;

  if (typeof rawState.is_test !== "boolean") {
    throw new PaymosStateError("Paymos invoice state requires strict boolean is_test.");
  }

  let projectId: string | undefined;
  if (rawState.project_id !== undefined && rawState.project_id !== null) {
    try {
      projectId = assertValidProjectId(rawState.project_id);
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid Paymos project_id in invoice state.",
      );
    }
  }

  const hasTopAmount = rawState.amount !== undefined && rawState.amount !== null;
  const hasTopCurrency = rawState.currency !== undefined && rawState.currency !== null;
  if (hasTopAmount && !hasTopCurrency) {
    throw new PaymosStateError(
      "Invoice top-level amount requires a matching same-domain top-level currency.",
    );
  }

  let topCurrency: PaymosCurrency | undefined;
  if (hasTopCurrency) {
    if (typeof rawState.currency !== "string" || !isPaymosCurrency(rawState.currency)) {
      throw new PaymosStateError("Unsupported Paymos currency in invoice state.");
    }
    topCurrency = rawState.currency;
  }

  let topClientId: string | undefined;
  if (rawState.client_id !== undefined && rawState.client_id !== null) {
    try {
      topClientId = assertValidClientId(rawState.client_id);
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid Paymos client_id in invoice state.",
      );
    }
  }

  let topNetwork: PaymosDepositNetwork | undefined;
  if (rawState.network !== undefined && rawState.network !== null) {
    if (typeof rawState.network !== "string" || !isPaymosDepositNetwork(rawState.network)) {
      throw new PaymosStateError("Unsupported Paymos deposit network in invoice state.");
    }
    topNetwork = rawState.network;
  }

  const order = normalizeOrderInfo(rawState.order);
  const payment = normalizePaymosPaymentInfo(rawState.payment, rawState.is_test);

  if (topCurrency !== undefined && order?.currency !== undefined && topCurrency !== order.currency) {
    throw new PaymosStateError(
      `Invoice top-level currency "${topCurrency}" contradicts order.currency "${order.currency}".`,
    );
  }
  if (
    topCurrency !== undefined &&
    order?.currency === undefined &&
    isPaymosCryptoAsset(topCurrency) &&
    payment?.currency !== undefined &&
    topCurrency !== payment.currency
  ) {
    throw new PaymosStateError(
      `Invoice top-level crypto currency "${topCurrency}" contradicts payment.currency "${payment.currency}".`,
    );
  }
  if (topNetwork !== undefined && order?.network !== undefined && topNetwork !== order.network) {
    throw new PaymosStateError(
      `Invoice top-level network "${topNetwork}" contradicts order.network "${order.network}".`,
    );
  }
  if (
    topNetwork !== undefined &&
    payment?.network !== undefined &&
    topNetwork !== payment.network
  ) {
    throw new PaymosStateError(
      `Invoice top-level network "${topNetwork}" contradicts payment.network "${payment.network}".`,
    );
  }
  const resolvedClientId = topClientId ?? order?.client_id;
  const resolvedNetwork = topNetwork ?? order?.network;

  // Atomic same-domain (amount, currency) resolution:
  // (rawState.amount, topCurrency) -> else (order.amount, order.currency) -> else (payment.expected, payment.currency).
  // NEVER cross-attribute fiat/order amount with crypto/payment currency or vice versa.
  let amount: string | undefined;
  let resolvedCurrency: PaymosCurrency | undefined;

  if (hasTopAmount && topCurrency !== undefined) {
    if (typeof rawState.amount !== "string") {
      throw new PaymosStateError("Invoice amount must be a canonical decimal string, never a float.");
    }
    const check = parseDecimalAmount(rawState.amount, topCurrency);
    if (!check.valid) {
      throw new PaymosStateError(`Invalid invoice amount: ${check.message}`);
    }
    if (order?.amount !== undefined && check.amount !== order.amount) {
      throw new PaymosStateError(
        `Invoice top-level amount "${check.amount}" contradicts order.amount "${order.amount}".`,
      );
    }
    amount = check.amount;
    resolvedCurrency = topCurrency;
  } else if (order?.amount !== undefined) {
    if (order.currency === undefined) {
      throw new PaymosStateError(
        "Invoice order.amount requires a matching same-domain order.currency atomic pair.",
      );
    }
    amount = order.amount;
    resolvedCurrency = order.currency;
  } else if (topCurrency !== undefined || order?.currency !== undefined) {
    resolvedCurrency = topCurrency ?? order?.currency;
    amount = undefined;
  } else if (payment?.expected !== undefined) {
    if (payment.currency === undefined) {
      throw new PaymosStateError(
        "Invoice payment.expected requires a matching same-domain payment.currency atomic pair.",
      );
    }
    amount = payment.expected;
    resolvedCurrency = payment.currency;
  } else {
    amount = undefined;
    resolvedCurrency = payment?.currency;
  }

  let validatedCheckoutUrl: string | undefined;
  let validatedPaymentUrl: string | undefined;

  if (rawState.hosted_checkout_url !== undefined && rawState.hosted_checkout_url !== null) {
    try {
      validatedCheckoutUrl = assertPaymosCheckoutUrl(rawState.hosted_checkout_url, invoiceId).url;
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid hosted_checkout_url in invoice state.",
      );
    }
  }

  if (rawState.payment_url !== undefined && rawState.payment_url !== null) {
    try {
      validatedPaymentUrl = assertPaymosCheckoutUrl(rawState.payment_url, invoiceId).url;
    } catch (err) {
      throw new PaymosStateError(
        err instanceof Error ? err.message : "Invalid payment_url in invoice state.",
      );
    }
  }

  if (validatedCheckoutUrl === undefined && validatedPaymentUrl !== undefined) {
    validatedCheckoutUrl = validatedPaymentUrl;
  }
  if (validatedPaymentUrl === undefined && validatedCheckoutUrl !== undefined) {
    validatedPaymentUrl = validatedCheckoutUrl;
  }

  const createdAt = isValidUnixSeconds(rawState.created_at) ? rawState.created_at : undefined;
  const updatedAt = isValidUnixSeconds(rawState.updated_at) ? rawState.updated_at : undefined;
  const expiresAt = isValidUnixSeconds(rawState.expires_at) ? rawState.expires_at : undefined;
  const completedAt = isValidUnixSeconds(rawState.completed_at) ? rawState.completed_at : undefined;
  const lastOccurredAt = isValidUnixSeconds(rawState.last_occurred_at)
    ? rawState.last_occurred_at
    : undefined;
  const lastEventId = normalizeOptionalSafeString(rawState.last_event_id, 256);

  let paidLateAt: number | undefined;
  if (rawState.paid_late_at !== undefined && rawState.paid_late_at !== null) {
    if (!isValidUnixSeconds(rawState.paid_late_at)) {
      throw new PaymosStateError("paid_late_at must be a positive Unix timestamp in seconds.");
    }
    if (status !== "expired" && status !== "underpaid") {
      throw new PaymosStateError(
        'paid_late_at is only valid on terminal "expired" or "underpaid" invoices (never "paid").',
      );
    }
    if (expiresAt !== undefined && rawState.paid_late_at < expiresAt) {
      throw new PaymosStateError("paid_late_at must be greater than or equal to expires_at.");
    }
    paidLateAt = rawState.paid_late_at;
  }

  const externalOrderId =
    normalizeOptionalWidgetSafeString(rawState.external_order_id, 128) ?? order?.external_id;

  const expectedIsFinal = isPaymosTerminalInvoiceStatus(status);
  if (rawState.is_final !== undefined) {
    if (typeof rawState.is_final !== "boolean") {
      throw new PaymosStateError("Paymos invoice is_final must be a strict boolean.");
    }
    if (rawState.is_final !== expectedIsFinal) {
      throw new PaymosStateError(
        `Paymos invoice is_final (${String(rawState.is_final)}) contradicts status "${status}".`,
      );
    }
  }

  const sanitized: PaymosInvoiceState = Object.freeze({
    invoice_id: invoiceId,
    status,
    is_final: expectedIsFinal,
    is_test: rawState.is_test,
    ...(validatedCheckoutUrl !== undefined ? { hosted_checkout_url: validatedCheckoutUrl } : {}),
    ...(validatedPaymentUrl !== undefined ? { payment_url: validatedPaymentUrl } : {}),
    ...(paidLateAt !== undefined ? { paid_late_at: paidLateAt } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalOrderId !== undefined ? { external_order_id: externalOrderId } : {}),
    ...(resolvedClientId !== undefined ? { client_id: resolvedClientId } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(resolvedCurrency !== undefined ? { currency: resolvedCurrency } : {}),
    ...(resolvedNetwork !== undefined ? { network: resolvedNetwork } : {}),
    ...(order !== undefined ? { order } : {}),
    ...(payment !== undefined ? { payment } : {}),
    ...(createdAt !== undefined ? { created_at: createdAt } : {}),
    ...(updatedAt !== undefined ? { updated_at: updatedAt } : {}),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(completedAt !== undefined ? { completed_at: completedAt } : {}),
    ...(lastOccurredAt !== undefined ? { last_occurred_at: lastOccurredAt } : {}),
    ...(lastEventId !== undefined ? { last_event_id: lastEventId } : {}),
  });

  // Final defense-in-depth check that serialized JSON survives secret redaction cleanly.
  const auditCopy: Record<string, unknown> = { ...sanitized };
  if (typeof sanitized.external_order_id === "string") {
    if (!isCleanAllowingWidgetToken(sanitized.external_order_id)) {
      throw new PaymosStateError(
        "Sanitized Paymos invoice external_order_id contained a credential pattern.",
      );
    }
    delete auditCopy.external_order_id;
  }
  if (sanitized.order !== undefined) {
    const orderCopy: Record<string, unknown> = { ...sanitized.order };
    if (typeof sanitized.order.external_id === "string") {
      if (!isCleanAllowingWidgetToken(sanitized.order.external_id)) {
        throw new PaymosStateError(
          "Sanitized Paymos invoice order.external_id contained a credential pattern.",
        );
      }
      delete orderCopy.external_id;
    }
    auditCopy.order = orderCopy;
  }
  const serialized = JSON.stringify(auditCopy);
  if (redactSecrets(serialized) !== serialized) {
    throw new PaymosStateError(
      "Sanitized Paymos invoice state still contained a credential pattern.",
    );
  }

  return sanitized;
}

/**
 * Reconciles an incoming sanitized invoice snapshot against an existing state:
 * - Immutable `is_test` partition check
 * - Rejects cross-domain currency replacement (e.g. fiat `JPY` replaced by crypto `USDT`)
 * - Enforces `awaiting_client`-only cancellation and terminal immutability
 * - Supports exact Paymos reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`)
 *   ONLY with a non-stale timestamp
 * - Rejects stale AND untimestamped updates on non-terminal & same-terminal transitions
 * - Enforces stored `expires_at` immutability
 * - Preserves write-once `paid_late_at` (`>= expires_at`)
 * - Preserves atomic same-domain `(amount, currency)` pairing across merges
 */
export function reconcilePaymosInvoiceState(
  existing: PaymosInvoiceState | undefined,
  rawIncoming: PaymosInvoiceState,
): PaymosReconcileInvoiceResult {
  const incoming = sanitizePaymosInvoiceState(rawIncoming);
  const incomingIsFinal = isPaymosTerminalInvoiceStatus(incoming.status);
  if (incoming.is_final !== incomingIsFinal) {
    throw new PaymosStateError(
      `Incoming invoice is_final (${String(incoming.is_final)}) contradicts status "${incoming.status}".`,
    );
  }
  const key = formatInvoicePartitionKey(incoming.is_test, incoming.invoice_id);

  if (existing === undefined) {
    return Object.freeze({
      applied: true,
      created: true,
      reorgRewound: false,
      key,
      reason: "created",
      invoice: incoming,
    });
  }
  if (existing.is_final !== isPaymosTerminalInvoiceStatus(existing.status)) {
    throw new PaymosStateError(
      `Existing invoice is_final (${String(existing.is_final)}) contradicts status "${existing.status}".`,
    );
  }
  if (existing.invoice_id !== incoming.invoice_id) {
    throw new RangeError("Cannot reconcile invoices with different invoice_id values.");
  }
  if (existing.is_test !== incoming.is_test) {
    throw new PaymosPartitionConflictError(existing.invoice_id, existing.is_test, incoming.is_test);
  }
  if (
    existing.expires_at !== undefined &&
    incoming.expires_at !== undefined &&
    incoming.expires_at !== existing.expires_at
  ) {
    throw new PaymosStateError("Stored invoice expires_at is immutable and cannot be modified.");
  }

  const existingIsFinal = isPaymosTerminalInvoiceStatus(existing.status);

  // Strict currency & terminal financial immutability:
  // 1. Once an invoice is terminal (`existing.is_final === true`), recorded financial & settlement
  //    fields (`currency`, `amount`, `order`, `network`, coupled `payment` / `chain_id`, `completed_at`,
  //    and checkout URLs) are strictly locked against conflicting mutation.
  // 2. Even on non-terminal invoices, never silently replace an established order/fiat currency.
  if (
    existing.currency !== undefined &&
    incoming.currency !== undefined &&
    existing.currency !== incoming.currency
  ) {
    const canUpgradePaymentOnlyToOrder =
      !existingIsFinal &&
      existing.order === undefined &&
      existing.payment?.currency === existing.currency &&
      incoming.order?.currency !== undefined;
    if (!canUpgradePaymentOnlyToOrder) {
      throw new PaymosStateError(
        `Cannot replace invoice currency "${existing.currency}" with "${incoming.currency}" during reconciliation.`,
      );
    }
  }
  if (
    existing.order?.currency !== undefined &&
    incoming.order?.currency !== undefined &&
    existing.order.currency !== incoming.order.currency
  ) {
    throw new PaymosStateError(
      `Cannot replace invoice order.currency "${existing.order.currency}" with "${incoming.order.currency}".`,
    );
  }

  if (existingIsFinal) {
    if (
      existing.amount !== undefined &&
      incoming.amount !== undefined &&
      incoming.amount !== existing.amount
    ) {
      throw new PaymosStateError("Terminal invoice amount is immutable and cannot be modified.");
    }
    if (
      existing.order !== undefined &&
      incoming.order !== undefined &&
      JSON.stringify(incoming.order) !== JSON.stringify(existing.order)
    ) {
      throw new PaymosStateError("Terminal invoice order details are immutable and cannot be modified.");
    }
    if (
      existing.network !== undefined &&
      incoming.network !== undefined &&
      incoming.network !== existing.network
    ) {
      throw new PaymosStateError("Terminal invoice network is immutable and cannot be modified.");
    }
    if (
      existing.network !== undefined &&
      incoming.payment?.network !== undefined &&
      incoming.payment.network !== existing.network
    ) {
      throw new PaymosStateError("Terminal invoice payment.network contradicts stored network.");
    }
    if (existing.payment !== undefined && incoming.payment !== undefined) {
      const ep = existing.payment;
      const ip = incoming.payment;
      if (
        (ep.currency !== undefined && ip.currency !== undefined && ip.currency !== ep.currency) ||
        (ep.network !== undefined && ip.network !== undefined && ip.network !== ep.network) ||
        (ep.chain_id !== undefined && ip.chain_id !== undefined && ip.chain_id !== ep.chain_id) ||
        (ep.expected !== undefined && ip.expected !== undefined && ip.expected !== ep.expected) ||
        (ep.paid !== undefined && ip.paid !== undefined && ip.paid !== ep.paid) ||
        (ep.received !== undefined && ip.received !== undefined && ip.received !== ep.received) ||
        (ep.address !== undefined && ip.address !== undefined && ip.address !== ep.address) ||
        (ep.contract_address !== undefined &&
          ip.contract_address !== undefined &&
          ip.contract_address !== ep.contract_address) ||
        (ep.tx_hash !== undefined && ip.tx_hash !== undefined && ip.tx_hash !== ep.tx_hash)
      ) {
        throw new PaymosStateError(
          "Terminal invoice payment and chain_id fields are immutable and cannot be modified.",
        );
      }
    }
    if (
      existing.completed_at !== undefined &&
      incoming.completed_at !== undefined &&
      incoming.completed_at !== existing.completed_at
    ) {
      throw new PaymosStateError("Terminal invoice completed_at is immutable and cannot be modified.");
    }
    if (
      existing.hosted_checkout_url !== undefined &&
      incoming.hosted_checkout_url !== undefined &&
      incoming.hosted_checkout_url !== existing.hosted_checkout_url
    ) {
      throw new PaymosStateError(
        "Terminal invoice hosted_checkout_url is immutable and cannot be modified.",
      );
    }
    if (
      existing.payment_url !== undefined &&
      incoming.payment_url !== undefined &&
      incoming.payment_url !== existing.payment_url
    ) {
      throw new PaymosStateError("Terminal invoice payment_url is immutable and cannot be modified.");
    }
  }
  if (
    incoming.last_event_id !== undefined &&
    existing.last_event_id !== undefined &&
    incoming.last_event_id === existing.last_event_id
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "duplicate_event",
      invoice: existing,
    });
  }
  if (!canTransitionInvoiceStatus(existing.status, incoming.status)) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "monotonic_status_preserved",
      invoice: existing,
    });
  }

  const existingHighWater =
    existing.last_occurred_at !== undefined && existing.updated_at !== undefined
      ? Math.max(existing.last_occurred_at, existing.updated_at)
      : existing.last_occurred_at ?? existing.updated_at;

  const incomingMinStamp =
    incoming.last_occurred_at !== undefined && incoming.updated_at !== undefined
      ? Math.min(incoming.last_occurred_at, incoming.updated_at)
      : incoming.last_occurred_at ?? incoming.updated_at;

  const reorgRewound = isReorgRewindTransition(existing.status, incoming.status);

  // Reorg rewinds ALWAYS require an explicit non-stale timestamp.
  if (reorgRewound && incomingMinStamp === undefined) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "stale_event_ignored",
      invoice: existing,
    });
  }

  // Reject stale AND untimestamped updates on ALL non-terminal & same-terminal transitions
  // whenever existing state already carries a timestamp watermark.
  if (
    existingHighWater !== undefined &&
    ((!existingIsFinal && !incomingIsFinal) ||
      (existingIsFinal && incomingIsFinal && existing.status === incoming.status)) &&
    (incomingMinStamp === undefined || incomingMinStamp < existingHighWater)
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "stale_event_ignored",
      invoice: existing,
    });
  }

  // Stored `expires_at` is strictly immutable.
  const resolvedExpiresAt = existing.expires_at ?? incoming.expires_at;

  // Write-once paid_late_at: never overwrite once recorded; enforce >= expires_at.
  const mergedPaidLateAt =
    existing.paid_late_at !== undefined ? existing.paid_late_at : incoming.paid_late_at;
  if (
    mergedPaidLateAt !== undefined &&
    resolvedExpiresAt !== undefined &&
    mergedPaidLateAt < resolvedExpiresAt
  ) {
    throw new PaymosStateError("paid_late_at must be greater than or equal to expires_at.");
  }

  const mergedOrder = existingIsFinal
    ? existing.order ?? incoming.order
    : incoming.order ?? existing.order;
  // Preserve atomic same-domain (amount, currency) pairing across merges.
  let mergedAmount: string | undefined;
  let mergedCurrency: PaymosCurrency | undefined;
  if (existingIsFinal && existing.currency !== undefined) {
    mergedCurrency = existing.currency;
    mergedAmount =
      existing.amount ??
      (incoming.currency === existing.currency ? incoming.amount : undefined);
  } else if (mergedOrder?.amount !== undefined && mergedOrder.currency !== undefined) {
    mergedAmount = mergedOrder.amount;
    mergedCurrency = mergedOrder.currency;
  } else if (existing.amount !== undefined && existing.currency !== undefined) {
    mergedCurrency = existing.currency;
    mergedAmount =
      incoming.amount !== undefined && incoming.currency === existing.currency
        ? incoming.amount
        : existing.amount;
  } else if (incoming.amount !== undefined && incoming.currency !== undefined) {
    mergedAmount = incoming.amount;
    mergedCurrency = incoming.currency;
  } else {
    mergedAmount = undefined;
    mergedCurrency = existing.currency ?? incoming.currency;
  }

  const mergedPayment = existingIsFinal
    ? existing.payment ?? incoming.payment
    : incoming.payment ?? existing.payment;
  const mergedNetwork = existingIsFinal
    ? existing.network ?? incoming.network
    : incoming.network ?? existing.network;
  const mergedHostedCheckoutUrl = existingIsFinal
    ? existing.hosted_checkout_url ?? incoming.hosted_checkout_url
    : incoming.hosted_checkout_url ?? existing.hosted_checkout_url;
  const mergedPaymentUrl = existingIsFinal
    ? existing.payment_url ?? incoming.payment_url
    : incoming.payment_url ?? existing.payment_url;
  const mergedCompletedAt = existingIsFinal
    ? existing.completed_at ?? incoming.completed_at
    : incoming.completed_at ?? existing.completed_at;

  const mergedLastOccurredAt =
    existing.last_occurred_at !== undefined && incoming.last_occurred_at !== undefined
      ? Math.max(existing.last_occurred_at, incoming.last_occurred_at)
      : incoming.last_occurred_at ?? existing.last_occurred_at;

  const merged: PaymosInvoiceState = Object.freeze({
    invoice_id: existing.invoice_id,
    status: incoming.status,
    is_final: incomingIsFinal,
    is_test: existing.is_test,
    ...(mergedHostedCheckoutUrl !== undefined
      ? { hosted_checkout_url: mergedHostedCheckoutUrl }
      : {}),
    ...(mergedPaymentUrl !== undefined ? { payment_url: mergedPaymentUrl } : {}),
    ...(mergedPaidLateAt !== undefined ? { paid_late_at: mergedPaidLateAt } : {}),
    ...(incoming.project_id !== undefined || existing.project_id !== undefined
      ? { project_id: existingIsFinal ? existing.project_id ?? incoming.project_id : incoming.project_id ?? existing.project_id }
      : {}),
    ...(incoming.external_order_id !== undefined || existing.external_order_id !== undefined
      ? { external_order_id: existingIsFinal ? existing.external_order_id ?? incoming.external_order_id : incoming.external_order_id ?? existing.external_order_id }
      : {}),
    ...(incoming.client_id !== undefined || existing.client_id !== undefined
      ? { client_id: existingIsFinal ? existing.client_id ?? incoming.client_id : incoming.client_id ?? existing.client_id }
      : {}),
    ...(mergedAmount !== undefined ? { amount: mergedAmount } : {}),
    ...(mergedCurrency !== undefined ? { currency: mergedCurrency } : {}),
    ...(mergedNetwork !== undefined ? { network: mergedNetwork } : {}),
    ...(mergedOrder !== undefined ? { order: mergedOrder } : {}),
    ...(mergedPayment !== undefined ? { payment: mergedPayment } : {}),
    ...(existing.created_at !== undefined || incoming.created_at !== undefined
      ? {
          created_at:
            existing.created_at !== undefined && incoming.created_at !== undefined
              ? Math.min(existing.created_at, incoming.created_at)
              : incoming.created_at ?? existing.created_at,
        }
      : {}),
    ...(existing.updated_at !== undefined || incoming.updated_at !== undefined
      ? {
          updated_at:
            existing.updated_at !== undefined && incoming.updated_at !== undefined
              ? Math.max(existing.updated_at, incoming.updated_at)
              : incoming.updated_at ?? existing.updated_at,
        }
      : {}),
    ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
    ...(mergedCompletedAt !== undefined ? { completed_at: mergedCompletedAt } : {}),
    ...(mergedLastOccurredAt !== undefined ? { last_occurred_at: mergedLastOccurredAt } : {}),
    ...(incoming.last_event_id !== undefined || existing.last_event_id !== undefined
      ? { last_event_id: incoming.last_event_id ?? existing.last_event_id }
      : {}),
  });

  const changed = JSON.stringify(merged) !== JSON.stringify(existing);
  return Object.freeze({
    applied: changed,
    created: false,
    reorgRewound: changed && reorgRewound,
    key,
    reason: !changed ? "unchanged" : reorgRewound ? "reorg_rewound" : "updated",
    invoice: changed ? merged : existing,
  });
}

/**
 * Pure Paymos invoice webhook event reconciler enforcing:
 * - Rejects non-invoice events carrying `payment_url` or `hosted_checkout_url`
 * - Enforces 1-to-1 `event_type <-> data.status` (and infers expected status when `data.status` is omitted)
 * - Rejects stale `occurred_at < last_occurred_at` on ALL non-terminal & same-terminal transitions
 * - Supports exact reorg rewinds (`confirming`/`underpaid_waiting -> awaiting_payment`) with non-stale timestamp
 * - Enforces `awaiting_client`-only cancellation and terminal immutability
 * - `invoice.paid_late` enforces `is_final === true`, immutable stored `expires_at`, write-once `paid_late_at >= expires_at`,
 *   zero floats/creds, valid `payment_url`, and preserves `"expired"`/`"underpaid"`
 * - Enforces immutable `is_test` partition check (`<live|test>:<invoice_id>`)
 */
export function reconcilePaymosInvoiceEvent(
  existing: PaymosInvoiceState | undefined,
  event: PaymosReconcileWebhookEnvelope,
): PaymosReconcileInvoiceResult {
  if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
    throw new RangeError("Webhook event envelope must be a plain object with a data object.");
  }
  const eventId = normalizeOptionalSafeString(event.event_id, 256);
  if (eventId === undefined) {
    throw new RangeError("Webhook event envelope requires a valid event_id.");
  }
  if (typeof event.event_type !== "string" || event.event_type.length === 0) {
    throw new RangeError("Webhook event envelope requires a valid event_type.");
  }
  if (!isValidUnixSeconds(event.occurred_at)) {
    throw new RangeError("Webhook event envelope requires a valid Unix timestamp occurred_at.");
  }

  const data = event.data;

  if (!event.event_type.startsWith("invoice.")) {
    if (
      (Object.prototype.hasOwnProperty.call(data, "payment_url") && data.payment_url !== undefined) ||
      (Object.prototype.hasOwnProperty.call(data, "hosted_checkout_url") &&
        data.hosted_checkout_url !== undefined)
    ) {
      throw new RangeError(
        "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.",
      );
    }
    throw new RangeError("Unsupported non-invoice webhook event_type for invoice reconciliation.");
  }

  const invoiceId = assertValidInvoiceId(data.invoice_id);
  const isTest = typeof data.is_test === "boolean" ? data.is_test : existing?.is_test;
  if (typeof isTest !== "boolean") {
    throw new RangeError("Invoice webhook payload requires strict boolean field is_test.");
  }
  if (existing !== undefined && existing.is_test !== isTest) {
    throw new PaymosPartitionConflictError(invoiceId, existing.is_test, isTest);
  }

  const key = formatInvoicePartitionKey(isTest, invoiceId);

  if (existing !== undefined && existing.last_event_id === eventId) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "duplicate_event",
      invoice: existing,
    });
  }

  if (event.event_type === "invoice.paid_late") {
    assertNoNumericFinancialFields(data);
    assertNoCredentialLeak(data, { allowWidgetExternalOrderId: true });

    if (data.payment_url !== undefined && data.payment_url !== null) {
      assertPaymosCheckoutUrl(data.payment_url, invoiceId);
    }
    if (data.hosted_checkout_url !== undefined && data.hosted_checkout_url !== null) {
      assertPaymosCheckoutUrl(data.hosted_checkout_url, invoiceId);
    }

    if (
      data.status !== undefined &&
      data.status !== null &&
      data.status !== "expired" &&
      data.status !== "underpaid"
    ) {
      throw new RangeError(
        'invoice.paid_late payload cannot carry a status other than "expired" or "underpaid".',
      );
    }
    if (data.is_final !== true) {
      throw new RangeError("invoice.paid_late payload requires explicit is_final === true.");
    }
    if (data.paid_late_at !== undefined && !isValidUnixSeconds(data.paid_late_at)) {
      throw new RangeError(
        "invoice.paid_late paid_late_at must be a positive integer Unix timestamp in seconds.",
      );
    }
    if (
      data.expires_at !== undefined &&
      data.expires_at !== null &&
      !isValidUnixSeconds(data.expires_at)
    ) {
      throw new RangeError(
        "invoice.paid_late expires_at must be a positive integer Unix timestamp in seconds.",
      );
    }

    const incomingExpiresAt = isValidUnixSeconds(data.expires_at) ? data.expires_at : undefined;
    if (
      existing?.expires_at !== undefined &&
      incomingExpiresAt !== undefined &&
      incomingExpiresAt !== existing.expires_at
    ) {
      throw new PaymosStateError("Stored invoice expires_at is immutable and cannot be modified.");
    }

    const paidLateAt = isValidUnixSeconds(data.paid_late_at)
      ? data.paid_late_at
      : event.occurred_at;
    const resolvedExpiresAt = existing?.expires_at ?? incomingExpiresAt;

    if (resolvedExpiresAt !== undefined && paidLateAt < resolvedExpiresAt) {
      throw new RangeError(
        "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
      );
    }

    const resolvedLateStatus: "expired" | "underpaid" | undefined =
      existing !== undefined
        ? existing.status === "expired" || existing.status === "underpaid"
          ? existing.status
          : data.status === "expired" || data.status === "underpaid"
            ? data.status
            : existing.status === "underpaid_waiting"
              ? "underpaid"
              : "expired"
        : data.status === "expired" || data.status === "underpaid"
          ? data.status
          : undefined;

    if (resolvedLateStatus === undefined) {
      throw new RangeError(
        'invoice.paid_late requires an existing open/expired/underpaid invoice or explicit data.status of "expired" or "underpaid".',
      );
    }

    // ALWAYS validate order, amount, currency, network, payment, and checkout URLs on
    // `invoice.paid_late` even when `existing !== undefined`.
    const sanitizedLate = sanitizePaymosInvoiceState({
      ...data,
      invoice_id: invoiceId,
      status: resolvedLateStatus,
      is_final: true,
      is_test: isTest,
      paid_late_at: paidLateAt,
      ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
      updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
      created_at: isValidUnixSeconds(data.created_at) ? data.created_at : event.occurred_at,
      last_occurred_at: event.occurred_at,
      last_event_id: eventId,
    });

    if (existing !== undefined) {
      if (
        existing.status === "paid" ||
        existing.status === "paid_over" ||
        existing.status === "cancelled"
      ) {
        return Object.freeze({
          applied: false,
          created: false,
          reorgRewound: false,
          key,
          reason: "monotonic_status_preserved",
          invoice: existing,
        });
      }

      // Enforce terminal immutability on already-recorded financial fields.
      if (
        existing.currency !== undefined &&
        sanitizedLate.currency !== undefined &&
        sanitizedLate.currency !== existing.currency
      ) {
        throw new PaymosStateError(
          `Cannot replace invoice currency "${existing.currency}" with "${sanitizedLate.currency}" via invoice.paid_late.`,
        );
      }
      if (
        existing.amount !== undefined &&
        sanitizedLate.amount !== undefined &&
        sanitizedLate.amount !== existing.amount
      ) {
        throw new PaymosStateError(
          "Cannot modify stored invoice amount via invoice.paid_late.",
        );
      }
      if (
        existing.order !== undefined &&
        sanitizedLate.order !== undefined &&
        JSON.stringify(sanitizedLate.order) !== JSON.stringify(existing.order)
      ) {
        throw new PaymosStateError(
          "Cannot modify stored invoice order details via invoice.paid_late.",
        );
      }

      const existingHighWater =
        existing.last_occurred_at !== undefined && existing.updated_at !== undefined
          ? Math.max(existing.last_occurred_at, existing.updated_at)
          : existing.last_occurred_at ?? existing.updated_at;
      if (
        existingHighWater !== undefined &&
        (event.occurred_at < existingHighWater ||
          (isValidUnixSeconds(data.updated_at) && data.updated_at < existingHighWater))
      ) {
        return Object.freeze({
          applied: false,
          created: false,
          reorgRewound: false,
          key,
          reason: "stale_event_ignored",
          invoice: existing,
        });
      }

      // Write-once paid_late_at: never overwrite once recorded.
      const finalPaidLateAt =
        existing.paid_late_at !== undefined ? existing.paid_late_at : paidLateAt;
      const alreadyRecorded =
        existing.status === resolvedLateStatus && existing.paid_late_at !== undefined;

      const updated: PaymosInvoiceState = Object.freeze({
        ...existing,
        status: resolvedLateStatus,
        is_final: true,
        paid_late_at: finalPaidLateAt,
        ...(resolvedExpiresAt !== undefined ? { expires_at: resolvedExpiresAt } : {}),
        updated_at:
          existing.updated_at !== undefined
            ? Math.max(existing.updated_at, event.occurred_at)
            : event.occurred_at,
        last_occurred_at:
          existing.last_occurred_at !== undefined
            ? Math.max(existing.last_occurred_at, event.occurred_at)
            : event.occurred_at,
        last_event_id: eventId,
      });

      return Object.freeze({
        applied: !alreadyRecorded,
        created: false,
        reorgRewound: false,
        key,
        reason: alreadyRecorded ? "unchanged" : "paid_late_recorded",
        invoice: alreadyRecorded ? existing : updated,
      });
    }

    const created = sanitizedLate;

    return Object.freeze({
      applied: true,
      created: true,
      reorgRewound: false,
      key,
      reason: "paid_late_recorded",
      invoice: created,
    });
  }

  const mappedStatus = Object.prototype.hasOwnProperty.call(
    WEBHOOK_EVENT_TO_STATUS,
    event.event_type,
  )
    ? WEBHOOK_EVENT_TO_STATUS[event.event_type]
    : undefined;
  if (mappedStatus === undefined) {
    throw new RangeError("Unsupported invoice webhook event_type.");
  }
  if (data.status !== undefined && data.status !== null && data.status !== mappedStatus) {
    throw new RangeError("Webhook data.status conflicts with event_type.");
  }

  // Reject stale occurred_at < last_occurred_at (or existing.updated_at) on ALL non-terminal
  // and same-terminal transitions so delayed deliveries never masquerade as reorg rewinds.
  const highWater =
    existing !== undefined
      ? existing.last_occurred_at !== undefined && existing.updated_at !== undefined
        ? Math.max(existing.last_occurred_at, existing.updated_at)
        : existing.last_occurred_at ?? existing.updated_at
      : undefined;

  const existingTerminal =
    existing !== undefined && isPaymosTerminalInvoiceStatus(existing.status);
  const incomingTerminal = isPaymosTerminalInvoiceStatus(mappedStatus);

  if (
    existing !== undefined &&
    highWater !== undefined &&
    ((!existingTerminal && !incomingTerminal) ||
      (existingTerminal && incomingTerminal && existing.status === mappedStatus)) &&
    (event.occurred_at < highWater ||
      (isValidUnixSeconds(data.updated_at) && data.updated_at < highWater))
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reorgRewound: false,
      key,
      reason: "stale_event_ignored",
      invoice: existing,
    });
  }

  const hasIncomingOrderDomain =
    (data.amount !== undefined && data.amount !== null) ||
    (data.currency !== undefined && data.currency !== null) ||
    (data.order !== undefined && data.order !== null);

  const incoming = sanitizePaymosInvoiceState({
    ...data,
    ...(existing !== undefined && !hasIncomingOrderDomain
      ? {
          ...(existing.amount !== undefined ? { amount: existing.amount } : {}),
          ...(existing.currency !== undefined ? { currency: existing.currency } : {}),
          ...(existing.order !== undefined ? { order: existing.order } : {}),
        }
      : {}),
    invoice_id: invoiceId,
    status: mappedStatus,
    is_test: isTest,
    updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
    last_occurred_at: event.occurred_at,
    last_event_id: eventId,
  });

  return reconcilePaymosInvoiceState(existing, incoming);
}

/** Alias for {@link reconcilePaymosInvoiceEvent}. */
export const reconcilePaymosInvoiceWebhook = reconcilePaymosInvoiceEvent;

// ---------------------------------------------------------------------------
// Browser-Safe Entity Normalizers (Refunds, Withdrawals, Channels, Deposits, Balances)
// ---------------------------------------------------------------------------

export function normalizeRefundRecord(
  raw: unknown,
  expectedIsTest?: boolean,
): PaymosRefundRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos refund record must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);
  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (raw.mode !== "full" && raw.mode !== "overpayment") {
    throw new RangeError("Paymos refund record has invalid mode.");
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos refund record has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos refund record has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos refund record amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos refund record has invalid withdrawal/refund status.");
  }
  const firstSender = assertCleanWireString(raw.first_sender, "first_sender", 256);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos refund record is missing valid created_at.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos refund record requires strict boolean is_test.");
  }
  if (expectedIsTest !== undefined && raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (raw.type !== undefined && raw.type !== "refund") {
    throw new RangeError('Paymos refund record field "type" must be "refund".');
  }
  const projectId = assertValidProjectId(raw.project_id);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    invoice_id: invoiceId,
    mode: raw.mode,
    amount: raw.amount,
    currency: raw.currency,
    network: raw.network,
    status: raw.status,
    first_sender: firstSender,
    created_at: raw.created_at,
    type: "refund",
    project_id: projectId,
    is_test: raw.is_test,
    ...(typeof raw.external_order_id === "string"
      ? { external_order_id: assertValidExternalOrderId(raw.external_order_id, 200, false) }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
  });
}

export function normalizeWithdrawalRecord(
  raw: unknown,
  expectedIsTest?: boolean,
): PaymosWithdrawalRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos withdrawal record must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);

  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const externalOrderId = assertValidExternalOrderId(raw.external_order_id, 200, false);
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos withdrawal record has invalid status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos withdrawal record requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos withdrawal is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos withdrawal record requires strict boolean is_test.");
  }
  if (expectedIsTest !== undefined && raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos withdrawal record amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  let fee: string | undefined;
  if (raw.fee !== undefined && raw.fee !== null) {
    if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
      throw new RangeError(
        "Paymos withdrawal record fee must be a non-negative canonical decimal string (up to 18 decimals).",
      );
    }
    fee = raw.fee;
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos withdrawal record has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosWithdrawalNetwork(raw.network)) {
    throw new RangeError(
      "Paymos withdrawal record has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  const destinationAddress = assertCleanWireString(
    raw.destination_address,
    "destination_address",
    256,
  );
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos withdrawal record is missing valid created_at.");
  }
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    external_order_id: externalOrderId,
    status: raw.status,
    is_final: raw.is_final,
    is_test: raw.is_test,
    amount: raw.amount,
    ...(fee !== undefined ? { fee } : {}),
    currency: raw.currency,
    network: raw.network,
    destination_address: destinationAddress,
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    created_at: raw.created_at,
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(isValidUnixSeconds(raw.failed_at) ? { failed_at: raw.failed_at } : {}),
    ...(isValidUnixSeconds(raw.cancelled_at) ? { cancelled_at: raw.cancelled_at } : {}),
  });
}

export function normalizePaymentChannelRecord(
  raw: unknown,
  expectedIsTest?: boolean,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel record must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  const projectId = assertValidProjectId(raw.project_id);
  const externalId = assertValidExternalId(raw.external_id, 128);
  const status = assertCleanWireString(raw.status, "status", 64);
  if (!PAYMENT_CHANNEL_STATUS_SET.has(status)) {
    throw new RangeError(
      'Paymos payment channel status must be "active", "blocked", or "provisioning".',
    );
  }

  if (typeof raw.is_accepting_payments !== "boolean") {
    throw new RangeError("Paymos payment channel record requires boolean is_accepting_payments.");
  }
  if (typeof raw.is_fully_provisioned !== "boolean") {
    throw new RangeError("Paymos payment channel record requires boolean is_fully_provisioned.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel record requires boolean is_test.");
  }
  if (expectedIsTest !== undefined && raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (
    typeof raw.applied_fee_percent !== "number" ||
    !Number.isFinite(raw.applied_fee_percent) ||
    raw.applied_fee_percent < 0 ||
    raw.applied_fee_percent > 100
  ) {
    throw new RangeError("Paymos payment channel record has invalid numeric applied_fee_percent.");
  }
  const customerFeePercent = assertValidCustomerFeePercent(raw.customer_fee_percent);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos payment channel record has invalid created_at.");
  }
  if (!isValidUnixSeconds(raw.updated_at)) {
    throw new RangeError("Paymos payment channel record has invalid updated_at.");
  }
  if (!Array.isArray(raw.networks)) {
    throw new RangeError("Paymos payment channel record requires a networks array.");
  }

  const networks: PaymosPaymentChannelNetworkInfo[] = [];
  for (const rawNet of raw.networks) {
    if (!isPlainRecord(rawNet)) {
      throw new RangeError("Each payment channel network entry must be a JSON object.");
    }
    if (typeof rawNet.network !== "string" || !isPaymosPaymentChannelNetwork(rawNet.network)) {
      throw new RangeError(
        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
      );
    }
    const netStatus = assertCleanWireString(rawNet.status, "networks[].status", 64);
    if (!PAYMENT_CHANNEL_NETWORK_STATUS_SET.has(netStatus)) {
      throw new RangeError(
        'Paymos payment channel network status must be "active" or "provisioning".',
      );
    }
    let address: string | null | undefined;
    if (netStatus === "provisioning") {
      if (rawNet.address !== undefined && rawNet.address !== null) {
        throw new RangeError(
          "Provisioning payment channel network must not carry a non-null address.",
        );
      }
      address = rawNet.address === null ? null : undefined;
    } else if (rawNet.address === undefined) {
      address = undefined;
    } else if (rawNet.address === null) {
      address = null;
    } else {
      address = assertCleanWireString(rawNet.address, "networks[].address", 256);
    }
    if (!Array.isArray(rawNet.tokens)) {
      throw new RangeError("Each payment channel network entry requires a tokens array.");
    }
    const tokens: PaymosPaymentChannelTokenInfo[] = [];
    for (const rawTok of rawNet.tokens) {
      if (!isPlainRecord(rawTok)) {
        throw new RangeError("Each payment channel token entry must be a JSON object.");
      }
      if (typeof rawTok.symbol !== "string" || !isPaymosCryptoAsset(rawTok.symbol)) {
        throw new RangeError(
          "Payment channel token symbol must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
        );
      }
      let minimumDeposit: string | null | undefined;
      if (netStatus === "provisioning") {
        if (rawTok.minimum_deposit !== undefined && rawTok.minimum_deposit !== null) {
          throw new RangeError(
            "Provisioning payment channel token must not carry a non-null minimum_deposit.",
          );
        }
        minimumDeposit = rawTok.minimum_deposit === null ? null : undefined;
      } else if (rawTok.minimum_deposit === undefined) {
        minimumDeposit = undefined;
      } else if (rawTok.minimum_deposit === null) {
        minimumDeposit = null;
      } else if (isCanonicalNonNegativeDecimal18(rawTok.minimum_deposit)) {
        minimumDeposit = rawTok.minimum_deposit;
      } else {
        throw new RangeError(
          "Payment channel token minimum_deposit must be a canonical non-negative decimal string or null.",
        );
      }
      tokens.push(
        Object.freeze({
          symbol: rawTok.symbol,
          ...(minimumDeposit !== undefined ? { minimum_deposit: minimumDeposit } : {}),
        }),
      );
    }
    networks.push(
      Object.freeze({
        network: rawNet.network,
        status: netStatus as PaymosPaymentChannelNetworkStatus,
        ...(address !== undefined ? { address } : {}),
        tokens: Object.freeze(tokens),
      }),
    );
  }

  return Object.freeze({
    id,
    project_id: projectId,
    external_id: externalId,
    status: status as PaymosPaymentChannelStatus,
    is_accepting_payments: raw.is_accepting_payments,
    is_fully_provisioned: raw.is_fully_provisioned,
    is_test: raw.is_test,
    applied_fee_percent: raw.applied_fee_percent,
    customer_fee_percent: customerFeePercent,
    networks: Object.freeze(networks),
    created_at: raw.created_at,
    updated_at: raw.updated_at,
  });
}

export function normalizePaymentChannelDepositRecord(
  raw: unknown,
  expectedIsTest?: boolean,
): PaymosPaymentChannelDepositRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel deposit record must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  if (typeof raw.status !== "string" || !DEPOSIT_STATUS_SET.has(raw.status)) {
    throw new RangeError("Paymos payment channel deposit has invalid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel deposit requires strict boolean is_test.");
  }
  if (expectedIsTest !== undefined && raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  const effectiveIsTest = expectedIsTest ?? raw.is_test;
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos payment channel deposit has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.gross)) {
    throw new RangeError(
      "Paymos payment channel deposit gross must be a positive canonical decimal string.",
    );
  }

  let chainId: number | undefined;
  if (raw.chain_id !== undefined && raw.chain_id !== null) {
    if (!isValidPaymosChainId(raw.chain_id, effectiveIsTest)) {
      throw new RangeError("Paymos payment channel deposit has invalid chain_id.");
    }
    chainId = raw.chain_id;
  }

  const fee =
    raw.fee !== undefined && raw.fee !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
            throw new RangeError("Paymos payment channel deposit fee must be a decimal string.");
          }
          return raw.fee;
        })()
      : undefined;

  const net =
    raw.net !== undefined && raw.net !== null
      ? (() => {
          if (!isCanonicalNonNegativeDecimal18(raw.net)) {
            throw new RangeError("Paymos payment channel deposit net must be a decimal string.");
          }
          return raw.net;
        })()
      : undefined;

  const paymentChannelId = normalizeOptionalSafeString(raw.payment_channel_id, 128);
  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidProjectId(raw.project_id)
      : undefined;
  const paymentChannelExternalId = normalizeOptionalWidgetSafeString(
    raw.payment_channel_external_id,
    128,
  );
  const contractAddress = normalizeOptionalSafeString(raw.contract_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const transferId = normalizeOptionalSafeString(raw.transfer_id, 128);
  const sourceAddress = normalizeOptionalSafeString(raw.source_address, 256);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    id,
    status: raw.status as PaymosPaymentChannelDepositStatus,
    is_test: raw.is_test,
    currency: raw.currency,
    network: raw.network,
    gross: raw.gross,
    ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(paymentChannelExternalId !== undefined
      ? { payment_channel_external_id: paymentChannelExternalId }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transferId !== undefined ? { transfer_id: transferId } : {}),
    ...(sourceAddress !== undefined ? { source_address: sourceAddress } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(typeof raw.block_height === "number" &&
    Number.isSafeInteger(raw.block_height) &&
    raw.block_height >= 0
      ? { block_height: raw.block_height }
      : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    ...(isValidUnixSeconds(raw.created_at) ? { created_at: raw.created_at } : {}),
    ...(isValidUnixSeconds(raw.updated_at) ? { updated_at: raw.updated_at } : {}),
    ...(isValidUnixSeconds(raw.confirmed_at) ? { confirmed_at: raw.confirmed_at } : {}),
  });
}

export function normalizeBalancesPayload(raw: unknown): readonly PaymosAssetBalance[] {
  if (!Array.isArray(raw)) {
    throw new RangeError(
      "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.",
    );
  }
  assertNoNumericFinancialFields(raw);

  const normalized: PaymosAssetBalance[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new RangeError("Each Paymos balance item must be a JSON object.");
    }
    assertNoCredentialLeak(entry);
    if (typeof entry.currency !== "string" || !isPaymosCryptoAsset(entry.currency)) {
      throw new RangeError("Paymos balance entry contains unsupported crypto asset.");
    }
    if (!isCanonicalNonNegativeDecimal18(entry.available)) {
      throw new RangeError(
        "Paymos balance available amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const parseOptBalance = (field: string, val: unknown): string | undefined => {
      if (val === undefined || val === null) return undefined;
      if (!isCanonicalNonNegativeDecimal18(val)) {
        throw new RangeError(
          `Paymos balance ${field} amount must be a canonical non-negative decimal string (up to 18 decimals).`,
        );
      }
      return val;
    };
    const pending = parseOptBalance("pending", entry.pending);
    const locked = parseOptBalance("locked", entry.locked);
    const total = parseOptBalance("total", entry.total);
    normalized.push(
      Object.freeze({
        currency: entry.currency,
        available: entry.available,
        ...(pending !== undefined ? { pending } : {}),
        ...(locked !== undefined ? { locked } : {}),
        ...(total !== undefined ? { total } : {}),
      }),
    );
  }

  return Object.freeze(normalized);
}

export type { PaymosEnvironmentInput };
