/**
 * Server-only branchless constant-time Paymos `X-Webhook-Signature` verifier,
 * strict HTTP framing validator (`405` -> `413` -> `415` before body read),
 * strict RFC 8259 webhook envelope parser, bounded min-heap TTL two-stage replay
 * store (`<live|test>:<event_id>`) with 128-bit lease ownership tokens, and Node `http` /
 * Web Fetch handler (`cytoscape-paymos/server`).
 *
 * Uses ONLY `node:crypto` + `node:http` types (zero third-party runtime dependencies).
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  assertPaymosCheckoutUrl,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaymosTerminalInvoiceStatus,
  isPaymosWebhookEventType,
  isValidPaymosChainId,
  MAX_PAYLOAD_BYTES,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  type PaymosInvoiceStatus,
  type PaymosWebhookEventType,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  mergeProtectedHttpHeaders,
  parseStrictJsonObject,
  type ProblemDetailsHttpResponse,
} from "./problemDetails.js";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidInvoiceId,
  normalizePaymosEnvironment,
} from "./reconcile.js";
import {
  containsControlChar,
  containsLoneSurrogate,
  containsSecretOrCredential,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from "./redactor.js";
import type { PaymosEnvironmentInput, PaymosKeyEnvironment } from "./types.js";

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyPaymosWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly secondarySecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
}

export interface VerifyPaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
}

export interface VerifyWebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly rawBody: string | Uint8Array;
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly secondarySecret?: string | null | undefined;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly requireJsonContentType?: boolean | undefined;
  readonly instance?: string | undefined;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_signature"
        | "duplicate_header"
        | "forbidden_legacy_header"
        | "invalid_header_name"
        | "malformed_header"
        | "unsupported_content_encoding";
      readonly message: string;
    };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "unsupported_content_encoding"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "invalid_header_name"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

export interface BuildPaymosWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export type ParseWebhookEventResult<TData = Record<string, unknown>> =
  | { readonly ok: true; readonly event: PaymosWebhookEvent<TData>; readonly payloadSha256: string }
  | { readonly ok: false; readonly reason: string; readonly message: string };

export type VerifyPaymosWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

export type VerifyWebhookHttpRequestResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly response: ProblemDetailsHttpResponse;
    };

const MAX_CREDENTIAL_LENGTH = 256;
const MAX_IDENTIFIER_LENGTH = 256;
const MAX_VERSION_INT = 2_147_483_647;
const DEFAULT_BODY_READ_TIMEOUT_MS = 15_000;
const MIN_BODY_READ_TIMEOUT_MS = 50;
const MAX_BODY_READ_TIMEOUT_MS = 60_000;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const RFC9110_FIELD_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX_32_RE = /^[0-9a-f]{32}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x21-\x7e]/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{1,250}$/;
const UNICODE_FORMAT_OR_SPACE_RE = /[\s\p{Cf}]/u;

// Non-prefixed constant-work dummy HMAC pad (zero secret-presence or timing oracle).
const DUMMY_TIMING_HMAC_KEY = Buffer.from("paymos-cytoscape-constant-work-pad", "utf8");

const WHSEC_PFX = "whsec";
const BARE_WEBHOOK_SECRETS: ReadonlySet<string> = new Set([
  `${WHSEC_PFX}_`,
  `${WHSEC_PFX}_live_`,
  `${WHSEC_PFX}_test_`,
]);

const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

const INVOICE_WEBHOOK_EVENT_STATUS_MAP: Readonly<Record<string, PaymosInvoiceStatus>> =
  Object.freeze(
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

const WITHDRAWAL_WEBHOOK_EVENT_STATUS_MAP: Readonly<Record<string, ReadonlySet<string>>> =
  Object.freeze({
    "withdrawal.created": new Set(["created"]),
    "withdrawal.processing": new Set(["pending_review", "signed", "cancelling"]),
    "withdrawal.completed": new Set(["completed"]),
    "withdrawal.failed": new Set(["failed"]),
    "withdrawal.cancelled": new Set(["cancelled"]),
    "withdrawal.completion_rewound": new Set(["signed"]),
  });

const WITHDRAWAL_WEBHOOK_EVENT_FINAL_MAP: Readonly<Record<string, boolean>> = Object.freeze({
  "withdrawal.created": false,
  "withdrawal.processing": false,
  "withdrawal.completed": true,
  "withdrawal.failed": true,
  "withdrawal.cancelled": true,
  "withdrawal.completion_rewound": false,
});

const PAYMENT_CHANNEL_DEPOSIT_EVENT_FINAL_MAP: Readonly<Record<string, boolean>> = Object.freeze({
  "payment_channel.deposit.confirming": false,
  "payment_channel.deposit.reorged": false,
  "payment_channel.deposit.confirmed": true,
});

const PAYMENT_CHANNEL_DEPOSIT_EVENT_STATUS_MAP: Readonly<Record<string, string>> = Object.freeze({
  "payment_channel.deposit.confirming": "confirming",
  "payment_channel.deposit.reorged": "reorged",
  "payment_channel.deposit.confirmed": "confirmed",
});

export const FORBIDDEN_SIGNATURE_ALIASES: ReadonlySet<string> = (() => {
  const vendor = "paymos";
  return new Set([
    ["x", vendor, "signature"].join("-"),
    ["x", vendor, "signatures"].join("-"),
    ["x", vendor, "webhook"].join("-"),
    ["x", vendor, "webhook", "signature"].join("-"),
    [vendor, "webhook", "signature"].join("-"),
    [vendor, "signature"].join("-"),
    "x-webhook-signatures",
    "webhook-signature",
    "webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
  ]);
})();

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function trimAsciiOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end) {
    const c = value.charCodeAt(start);
    if (c === 0x20 || c === 0x09) start += 1;
    else break;
  }
  while (end > start) {
    const c = value.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09) end -= 1;
    else break;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function hasForbiddenHeaderValueChar(value: string): boolean {
  if (!isWellFormedUtf8String(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x08 || (code >= 0x0a && code <= 0x1f) || code >= 0x7f) {
      return true;
    }
  }
  return false;
}

export function isValidHttpHeaderName(name: unknown): name is string {
  return typeof name === "string" && RFC9110_FIELD_NAME_RE.test(name);
}

export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  if (typeof secret !== "string" || secret.length > MAX_CREDENTIAL_LENGTH) return false;
  if (!WEBHOOK_SECRET_FORMAT_RE.test(secret)) return false;
  if (BARE_WEBHOOK_SECRETS.has(toAsciiLowerCase(secret))) return false;
  return true;
}

export function isIdentityContentEncoding(
  headerValue: string | readonly string[] | null | undefined,
): boolean {
  if (headerValue === undefined || headerValue === null) return true;
  if (Array.isArray(headerValue)) {
    if (headerValue.length === 0) return true;
    if (headerValue.length > 1) return false;
    return isIdentityContentEncoding(headerValue[0]);
  }
  if (typeof headerValue !== "string") return false;
  if (hasForbiddenHeaderValueChar(headerValue) || headerValue.includes(",")) return false;
  const trimmed = trimAsciiOws(headerValue);
  if (trimmed === "") return false;
  return toAsciiLowerCase(trimmed) === "identity";
}

export function isJsonWebhookContentType(headerValue: string | null | undefined): boolean {
  if (typeof headerValue !== "string" || hasForbiddenHeaderValueChar(headerValue)) {
    return false;
  }
  const trimmedHeader = trimAsciiOws(headerValue);
  if (trimmedHeader === "" || trimmedHeader.includes(",")) return false;

  const parts = trimmedHeader.split(";");
  const essence = toAsciiLowerCase(trimAsciiOws(parts[0]!));
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = trimAsciiOws(parts[i]!);
    if (param === "") continue;
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) return false;
    const rawName = trimAsciiOws(param.slice(0, eqIdx));
    const rawVal = trimAsciiOws(param.slice(eqIdx + 1));
    if (!RFC9110_FIELD_NAME_RE.test(rawName) || rawVal === "") return false;

    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) return false;
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || containsControlChar(unquoted)) return false;
    } else if (!RFC9110_FIELD_NAME_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") return false;
    }
  }

  return true;
}

export function hasDuplicateTimestampInSignatureHeader(header: string): boolean {
  const n = header.length;
  let tCount = 0;
  let start = 0;
  while (start <= n) {
    let end = start;
    while (end < n && header.charCodeAt(end) !== 0x2c) end += 1;
    const seg = header.slice(start, end);
    const eqIdx = seg.indexOf("=");
    if (eqIdx > 0) {
      const key = trimAsciiOws(seg.slice(0, eqIdx));
      if (key === "t") {
        tCount += 1;
        if (tCount > 1) return true;
      }
    }
    if (end === n) break;
    start = end + 1;
  }
  return false;
}

function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) return false;
  return toAsciiLowerCase(trimAsciiOws(raw)) === "chunked";
}

function parseValidatedContentLength(
  values: readonly string[],
  maxBodyBytes: number,
):
  | { readonly ok: true; readonly declared: number | null }
  | {
      readonly ok: false;
      readonly status: 400 | 413;
      readonly reason: "invalid_content_length" | "payload_too_large";
      readonly message: string;
    } {
  if (values.length === 0) {
    return Object.freeze({ ok: true, declared: null });
  }
  if (values.length > 1) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Duplicate Content-Length headers are forbidden.",
    });
  }
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const clStr = trimAsciiOws(raw);
  if (!/^(?:0|[1-9]\d*)$/.test(clStr) || clStr.length > 64) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  if (clStr.length > 15) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: "Webhook payload exceeds maximum allowed size.",
    });
  }
  const declared = Number(clStr);
  if (!Number.isSafeInteger(declared) || declared > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: "Webhook payload exceeds maximum allowed size.",
    });
  }
  return Object.freeze({ ok: true, declared });
}

const MAX_QUERY_DECODE_PASSES = 6;
const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });
const utf8QueryEncoder = new TextEncoder();

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function decodePercentOnceUtf8(
  input: string,
): { readonly value: string; readonly changed: boolean } {
  if (!input.includes("%")) return { value: input, changed: false };
  const n = input.length;
  const bytes: number[] = [];
  let changed = false;

  for (let i = 0; i < n; ) {
    const ch = input.charCodeAt(i);
    if (ch === 0x25 && i + 2 < n) {
      const hi = hexNibble(input.charCodeAt(i + 1));
      const lo = hexNibble(input.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        changed = true;
        i += 3;
        continue;
      }
    }
    if (ch < 0x80) {
      bytes.push(ch);
      i += 1;
    } else {
      const nextIdx =
        ch >= 0xd800 &&
        ch <= 0xdbff &&
        i + 1 < n &&
        input.charCodeAt(i + 1) >= 0xdc00 &&
        input.charCodeAt(i + 1) <= 0xdfff
          ? i + 2
          : i + 1;
      const encoded = utf8QueryEncoder.encode(input.slice(i, nextIdx));
      for (let k = 0; k < encoded.length; k += 1) {
        bytes.push(encoded[k]!);
      }
      i = nextIdx;
    }
  }

  if (!changed) return { value: input, changed: false };
  return { value: utf8LenientDecoder.decode(Uint8Array.from(bytes)), changed: true };
}

function hasMalformedPercentEncoding(value: string): boolean {
  const n = value.length;
  for (let i = 0; i < n; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (
        i + 2 >= n ||
        hexNibble(value.charCodeAt(i + 1)) < 0 ||
        hexNibble(value.charCodeAt(i + 2)) < 0
      ) {
        return true;
      }
      i += 2;
    }
  }
  return false;
}

function hasDisallowedPercentEncoding(value: string): boolean {
  const n = value.length;
  for (let i = 0; i < n; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (i + 2 >= n) return true;
      const hi = hexNibble(value.charCodeAt(i + 1));
      const lo = hexNibble(value.charCodeAt(i + 2));
      if (hi < 0 || lo < 0) return true;
      const byte = (hi << 4) | lo;
      // Reject percent-encoded C0 controls (%00..%1f) and DEL (%7f) in both path and query.
      if (byte <= 0x1f || byte === 0x7f) return true;
      i += 2;
    }
  }
  return false;
}

function isValidWebhookUrlSyntax(rawUrl: unknown): boolean {
  if (rawUrl === undefined) return true;
  if (typeof rawUrl !== "string") return false;
  if (rawUrl.length === 0) return true;
  if (
    rawUrl.length > 8_192 ||
    containsControlChar(rawUrl) ||
    containsLoneSurrogate(rawUrl) ||
    !isWellFormedUtf8String(rawUrl)
  ) {
    return false;
  }
  // Check malformed percent-encoding (%ZZ, truncated %) AND percent-encoded C0/DEL (%00..%1f, %7f)
  // across BOTH URL path AND query string.
  const hashIdx = rawUrl.indexOf("#");
  const withoutFrag = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;
  const qIdx = withoutFrag.indexOf("?");
  const pathPart = qIdx >= 0 ? withoutFrag.slice(0, qIdx) : withoutFrag;
  const queryPart = qIdx >= 0 ? withoutFrag.slice(qIdx + 1) : "";
  if (hasMalformedPercentEncoding(pathPart) || hasDisallowedPercentEncoding(pathPart)) {
    return false;
  }
  if (
    queryPart.length > 0 &&
    (hasMalformedPercentEncoding(queryPart) || hasDisallowedPercentEncoding(queryPart))
  ) {
    return false;
  }
  return true;
}

function hasMethodOverrideQueryParam(rawUrl: string | undefined): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) return false;
  let query = rawUrl.slice(qIdx + 1);
  const hashIdx = query.indexOf("#");
  if (hashIdx >= 0) query = query.slice(0, hashIdx);
  if (query.length === 0) return false;

  for (const seg of query.split(/[&;]/)) {
    if (seg === "") continue;
    const eqIdx = seg.indexOf("=");
    const key = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
    if (toAsciiLowerCase(key) === "_method") return true;
    if (!key.includes("%")) continue;

    let current = key;
    let stillChanging = false;
    for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
      const step = decodePercentOnceUtf8(current);
      if (!step.changed || step.value === current) {
        stillChanging = false;
        break;
      }
      current = step.value;
      if (toAsciiLowerCase(current) === "_method") return true;
      stillChanging = true;
    }

    if (stillChanging) {
      let probe = current.replace(/%(?:25)+/gi, "%");
      for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
        if (toAsciiLowerCase(probe) === "_method") return true;
        const step = decodePercentOnceUtf8(probe);
        if (!step.changed || step.value === probe) break;
        probe = step.value;
        if (toAsciiLowerCase(probe) === "_method") return true;
      }
      const finalCheck = decodePercentOnceUtf8(probe);
      if (
        finalCheck.changed &&
        finalCheck.value !== probe &&
        /^[%0-9a-fA-F_mMeEtThHoOdD]+$/.test(probe)
      ) {
        return true;
      }
    }
  }
  return false;
}

function collectRawHeaderEntries(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly entries: [string, string][] }
  | {
      readonly ok: false;
      readonly reason: "missing_signature" | "malformed_header";
      readonly message: string;
    } {
  if (headers === undefined) {
    return Object.freeze({ ok: true, entries: [] });
  }
  if (headers === null || typeof headers !== "object") {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  const rawEntries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, name) => {
      rawEntries.push([name, value]);
    });
  } else if (Array.isArray(headers)) {
    for (const item of headers) {
      if (
        !Array.isArray(item) ||
        item.length !== 2 ||
        typeof item[0] !== "string" ||
        typeof item[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      rawEntries.push([item[0], item[1]]);
    }
  } else if (
    typeof headers === "object" &&
    (Object.getPrototypeOf(headers) === Object.prototype || Object.getPrototypeOf(headers) === null)
  ) {
    const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    const sortedKeys = Object.keys(record).sort(compareAscii);
    for (const key of sortedKeys) {
      const rawVal = record[key];
      if (rawVal === undefined) continue;
      if (Array.isArray(rawVal)) {
        for (const v of rawVal) {
          if (typeof v !== "string") {
            return Object.freeze({
              ok: false,
              reason: "malformed_header",
              message: "Header values must be strings.",
            });
          }
          rawEntries.push([key, v]);
        }
      } else if (typeof rawVal === "string") {
        rawEntries.push([key, rawVal]);
      } else {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Header values must be strings.",
        });
      }
    }
  } else {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  rawEntries.sort((a, b) => compareAscii(toAsciiLowerCase(a[0]), toAsciiLowerCase(b[0])));
  return Object.freeze({ ok: true, entries: rawEntries });
}

interface NormalizedHeaderMap {
  readonly entries: readonly (readonly [string, string])[];
  readonly contentEncodings: readonly string[];
  readonly contentTypes: readonly string[];
  readonly contentLengths: readonly string[];
  readonly transferEncodings: readonly string[];
  readonly signatures: readonly string[];
  readonly hasForbiddenAlias: boolean;
  readonly hasMethodOverride: boolean;
}

function normalizeAndValidateHeaders(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly data: NormalizedHeaderMap }
  | {
      readonly ok: false;
      readonly reason: "missing_signature" | "invalid_header_name" | "malformed_header";
      readonly message: string;
    } {
  const collected = collectRawHeaderEntries(headers);
  if (!collected.ok) return collected;

  const sigTargetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
  const contentEncodings: string[] = [];
  const contentTypes: string[] = [];
  const contentLengths: string[] = [];
  const transferEncodings: string[] = [];
  const signatures: string[] = [];
  let hasForbiddenAlias = false;
  let hasMethodOverride = false;

  for (const [name, value] of collected.entries) {
    if (!isValidHttpHeaderName(name)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_header_name",
        message: "HTTP header name violates RFC 9110 token syntax.",
      });
    }
    if (hasForbiddenHeaderValueChar(value)) {
      return Object.freeze({
        ok: false,
        reason: "malformed_header",
        message: "HTTP header value contains disallowed control or non-ASCII characters.",
      });
    }
    const lower = toAsciiLowerCase(name);
    if (METHOD_OVERRIDE_HEADERS.has(lower)) {
      hasMethodOverride = true;
    }
    if (FORBIDDEN_SIGNATURE_ALIASES.has(lower)) {
      hasForbiddenAlias = true;
    } else if (lower === "content-encoding") {
      contentEncodings.push(value);
    } else if (lower === "content-type") {
      contentTypes.push(value);
    } else if (lower === "content-length") {
      contentLengths.push(value);
    } else if (lower === "transfer-encoding") {
      transferEncodings.push(value);
    } else if (lower === sigTargetLower) {
      signatures.push(value);
    }
  }

  return Object.freeze({
    ok: true,
    data: Object.freeze({
      entries: collected.entries,
      contentEncodings,
      contentTypes,
      contentLengths,
      transferEncodings,
      signatures,
      hasForbiddenAlias,
      hasMethodOverride,
    }),
  });
}

export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  const norm = normalizeAndValidateHeaders(headers);
  if (!norm.ok) return norm;

  const { contentEncodings, signatures, hasForbiddenAlias } = norm.data;

  if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
    return Object.freeze({
      ok: false,
      reason: "unsupported_content_encoding",
      message: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
    });
  }

  if (hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      reason: "forbidden_legacy_header",
      message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
    });
  }

  if (signatures.length === 0) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (signatures.length > 1) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
    });
  }

  const trimmed = trimAsciiOws(signatures[0]!);
  if (trimmed === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (trimmed.includes(", ") || hasDuplicateTimestampInSignatureHeader(trimmed)) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
    });
  }

  return Object.freeze({ ok: true, value: trimmed });
}

export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (typeof header !== "string" || header.length === 0 || hasForbiddenHeaderValueChar(header)) {
    return null;
  }
  const trimmed = trimAsciiOws(header);
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(trimmed, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(trimmed)
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const part of trimmed.split(",")) {
    if (part.length === 0) return null;
    const eqIdx = part.indexOf("=");
    if (eqIdx < 1) return null;
    const key = part.slice(0, eqIdx);
    const value = part.slice(eqIdx + 1);
    if (key === "" || value === "" || value.includes("=")) return null;

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) return null;
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value)) return null;
      if (signatures.length >= MAX_WEBHOOK_SIGNATURES) return null;
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestampCount !== 1 || timestamp === undefined || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

function getRawBodyByteLength(rawBody: string | Uint8Array, maxBytes: number): number {
  if (rawBody instanceof Uint8Array) return rawBody.byteLength;
  if (rawBody.length > maxBytes) return maxBytes + 1;
  return Buffer.byteLength(rawBody, "utf8");
}

function toUtf8Buffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  return Buffer.isBuffer(rawBody)
    ? rawBody
    : Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

export function computeWebhookPayloadSha256(rawBody: string | Uint8Array): string {
  return createHash("sha256").update(toUtf8Buffer(rawBody)).digest("hex");
}

function computeWebhookDigestBytes(
  secretBytes: Buffer,
  timestamp: number,
  bodyBytes: Buffer,
): Buffer {
  const hmac = createHmac("sha256", secretBytes);
  hmac.update(`${timestamp}.`, "utf8");
  hmac.update(bodyBytes);
  return hmac.digest();
}

export function computePaymosWebhookSignatureHex(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (!isPaymosWebhookSecretFormat(secret)) {
    throw new RangeError("Webhook secret must match canonical whsec_* format.");
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(
      `Webhook timestamp must be a positive integer <= ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
    );
  }
  if (!isStringOrBytes(rawBody) || (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody))) {
    throw new RangeError("Webhook rawBody must be a valid UTF-8 string or Uint8Array.");
  }
  return computeWebhookDigestBytes(Buffer.from(secret, "utf8"), timestamp, toUtf8Buffer(rawBody)).toString(
    "hex",
  );
}

export function buildPaymosWebhookSignatureHeader(input: BuildPaymosWebhookHeaderInput): string {
  const sig1 = computePaymosWebhookSignatureHex(input.secret, input.timestamp, input.rawBody);
  if (input.previousSecret !== undefined) {
    const sig2 = computePaymosWebhookSignatureHex(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    return `t=${input.timestamp},v1=${sig1},v1=${sig2}`;
  }
  return `t=${input.timestamp},v1=${sig1}`;
}

function resolveCandidateSecrets(input: VerifyPaymosWebhookSignatureInput): {
  readonly allValid: boolean;
  readonly buffers: readonly Buffer[];
} {
  const rawList: unknown[] = [];
  let primaryValid = true;

  if (Array.isArray(input.secret)) {
    if (input.secret.length === 0 || input.secret.length > MAX_ROTATION_SECRETS) {
      primaryValid = false;
    } else {
      for (const s of input.secret) rawList.push(s);
    }
  } else {
    rawList.push(input.secret);
  }

  if (input.previousSecret !== undefined && input.previousSecret !== null) {
    rawList.push(input.previousSecret);
  }
  if (input.secondarySecret !== undefined && input.secondarySecret !== null) {
    rawList.push(input.secondarySecret);
  }

  if (!primaryValid || rawList.length === 0 || rawList.length > MAX_ROTATION_SECRETS) {
    return { allValid: false, buffers: [DUMMY_TIMING_HMAC_KEY] };
  }

  const buffers: Buffer[] = [];
  let allOk = true;
  for (let i = 0; i < rawList.length; i += 1) {
    const item = rawList[i];
    if (isPaymosWebhookSecretFormat(item)) {
      buffers.push(Buffer.from(item, "utf8"));
    } else {
      allOk = false;
      buffers.push(DUMMY_TIMING_HMAC_KEY);
    }
  }

  return { allValid: allOk, buffers };
}

/**
 * Branchless constant-time Paymos `X-Webhook-Signature` verifier supporting primary
 * + rotated dual `whsec_*` secrets with zero secret-presence timing oracle.
 */
export function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): WebhookVerificationResult {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_input",
      message: "Webhook verification input must be a plain object.",
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains unpaired UTF-16 surrogate code units.",
    });
  }

  const bodyLen = getRawBodyByteLength(input.rawBody, maxBodyBytes);
  if (bodyLen > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: "Webhook payload exceeds maximum allowed size.",
    });
  }

  const toleranceSeconds =
    input.toleranceSeconds === undefined ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_tolerance",
      message: `toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1_000) : input.nowSeconds;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_timestamp",
      message: "nowSeconds must be a valid positive Unix timestamp in seconds.",
    });
  }

  let rawHeaderValue: string | null | undefined = input.signatureHeader;
  if (rawHeaderValue === undefined && input.headers !== undefined) {
    const extracted = extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
    rawHeaderValue = extracted.value;
  } else if (rawHeaderValue !== undefined && input.headers !== undefined) {
    const extracted = extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok && extracted.reason !== "missing_signature") {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
  }

  if (rawHeaderValue === undefined || rawHeaderValue === null || trimAsciiOws(rawHeaderValue) === "") {
    return Object.freeze({
      valid: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const parsed = parsePaymosWebhookSignatureHeader(rawHeaderValue);
  if (parsed === null) {
    return Object.freeze({
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  const bodyBytes = toUtf8Buffer(input.rawBody);
  const candidateSecrets = resolveCandidateSecrets(input);

  // Branchless constant-work comparison across ALL (secret, v1) pairs.
  let matched = 0;
  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let sIdx = 0; sIdx < candidateSecrets.buffers.length; sIdx += 1) {
    const expected = computeWebhookDigestBytes(
      candidateSecrets.buffers[sIdx]!,
      parsed.timestamp,
      bodyBytes,
    );
    for (let vIdx = 0; vIdx < parsed.signatures.length; vIdx += 1) {
      const provided = Buffer.from(parsed.signatures[vIdx]!, "hex");
      const eq = provided.length === expected.length && timingSafeEqual(provided, expected);
      if (eq && matched === 0) {
        matched = 1;
        matchedIndex = vIdx;
        matchedSecretIndex = sIdx;
      }
    }
  }

  if (!candidateSecrets.allValid) {
    return Object.freeze({
      valid: false,
      reason: "signature_mismatch",
      message: "Webhook signature verification failed.",
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message: "Webhook signature timestamp is outside the allowed tolerance window.",
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  if (matched === 1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

const FORBIDDEN_WEBHOOK_IDENTIFIERS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function isValidWebhookIdentifier(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_IDENTIFIER_LENGTH) {
    return false;
  }
  if (Buffer.byteLength(value, "utf8") > MAX_IDENTIFIER_LENGTH) return false;
  if (!isWellFormedUtf8String(value) || containsControlChar(value)) return false;
  if (value.trim() !== value || UNICODE_FORMAT_OR_SPACE_RE.test(value)) return false;
  if (FORBIDDEN_WEBHOOK_IDENTIFIERS.has(value)) return false;
  return true;
}

/**
 * Strictly parses a Paymos webhook JSON envelope.
 * Rejects `payment_url` / `hosted_checkout_url` on non-invoice events.
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options?: {
    readonly maxBodyBytes?: number | undefined;
    readonly strictEventType?: boolean | undefined;
  } | null,
): ParseWebhookEventResult<TData> {
  if (!isStringOrBytes(rawBody)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: "Webhook payload body is invalid.",
    });
  }

  const opts = options && typeof options === "object" ? options : {};
  const maxBodyBytes = opts.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  const parsed = parseStrictJsonObject(rawBody, maxBodyBytes);
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      reason: parsed.reason === "root_not_object" ? "validation_error" : parsed.reason,
      message: "Webhook payload is not valid JSON.",
    });
  }

  const rec = parsed.value;
  if (
    !isValidWebhookIdentifier(rec.event_id) ||
    rec.event_id.includes("/") ||
    rec.event_id.includes("\\")
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid event_id.",
    });
  }

  if (!isValidWebhookIdentifier(rec.event_type) || !PRINTABLE_ASCII_RE.test(rec.event_type)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid event_type.",
    });
  }

  const knownEventType = isPaymosWebhookEventType(rec.event_type);
  if (opts.strictEventType === true && !knownEventType) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook event_type is not in the canonical Paymos webhook event catalog.",
    });
  }

  if (
    typeof rec.version !== "number" ||
    !Number.isSafeInteger(rec.version) ||
    rec.version < 1 ||
    rec.version > MAX_VERSION_INT
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive integer field version.",
    });
  }

  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at <= 0 ||
    rec.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive Unix timestamp field occurred_at.",
    });
  }

  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required object field data.",
    });
  }

  // Reject `payment_url` / `hosted_checkout_url` on non-invoice webhook events.
  if (!rec.event_type.startsWith("invoice.")) {
    const dataObj = rec.data as Record<string, unknown>;
    if (
      (Object.prototype.hasOwnProperty.call(dataObj, "payment_url") &&
        dataObj.payment_url !== undefined) ||
      (Object.prototype.hasOwnProperty.call(dataObj, "hosted_checkout_url") &&
        dataObj.hosted_checkout_url !== undefined)
    ) {
      return Object.freeze({
        ok: false,
        reason: "validation_error",
        message: "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.",
      });
    }
  }

  const payloadSha256 = computeWebhookPayloadSha256(rawBody);
  return Object.freeze({
    ok: true,
    payloadSha256,
    event: Object.freeze({
      event_id: rec.event_id,
      event_type: rec.event_type,
      known_event_type: knownEventType,
      version: rec.version,
      occurred_at: rec.occurred_at,
      data: rec.data as TData,
    }),
  });
}

export function verifyPaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): VerifyPaymosWebhookResult<TData> {
  const verification = verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: "Webhook signature verification failed.",
    });
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: parsed.reason,
      message: parsed.message,
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    event: parsed.event,
    payloadSha256: parsed.payloadSha256,
  });
}

function buildMethodNotAllowedResponse(
  detail: string,
  instance?: string,
): ProblemDetailsHttpResponse {
  return buildProblemDetailsHttpResponse({
    status: 405,
    code: "method_not_allowed",
    title: "Method Not Allowed",
    detail,
    instance,
    extraHeaders: { Allow: "POST", Connection: "close" },
  });
}

/**
 * Validates HTTP method (`POST` only), method-override headers (`X-HTTP-Method*` /
 * `X-Method-Override`), `_method` query overrides, and URL query syntax BEFORE
 * streaming any request body bytes.
 */
export function checkWebhookMethodPreflight(input: {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly instance?: string | undefined;
}): ProblemDetailsHttpResponse | null {
  if (input.method !== undefined && input.method !== "POST") {
    return buildMethodNotAllowedResponse(
      "Paymos webhook endpoints accept HTTP POST requests only.",
      input.instance,
    );
  }

  if (typeof input.url === "string" && hasMethodOverrideQueryParam(input.url)) {
    return buildMethodNotAllowedResponse(
      "HTTP method override query parameter is not permitted.",
      input.instance,
    );
  }

  const rawEntriesRes = collectRawHeaderEntries(input.headers);
  if (rawEntriesRes.ok) {
    for (const [name] of rawEntriesRes.entries) {
      if (METHOD_OVERRIDE_HEADERS.has(toAsciiLowerCase(name))) {
        return buildMethodNotAllowedResponse(
          "HTTP method override headers are not permitted.",
          input.instance,
        );
      }
    }
  }

  return null;
}

/**
 * Checks pre-body framing headers & URL in exact canonical security order BEFORE reading body bytes:
 * 1. `413` declared `Content-Length > maxBodyBytes` (when no `Transfer-Encoding`)
 * 2. `415` non-identity `Content-Encoding` OR missing/duplicate/non-JSON `Content-Type`
 * 3. `400` invalid URL syntax (path/query `%ZZ` & `%00`..`%1f`/`%7f`), malformed header name/value,
 *    `CL+TE`, invalid `TE`, duplicate/invalid `CL`, forbidden legacy signature alias, duplicate `X-Webhook-Signature`
 *
 * Every pre-body rejection includes `Connection: close`.
 */
function checkWebhookPreBodyHeaderPreflight(input: {
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null | undefined;
  readonly maxBodyBytes: number;
  readonly requireJsonContentType: boolean;
  readonly instance?: string | undefined;
}): ProblemDetailsHttpResponse | null {
  const rawEntriesRes = collectRawHeaderEntries(input.headers);
  if (rawEntriesRes.ok) {
    const clPeek: string[] = [];
    const cePeek: string[] = [];
    const ctPeek: string[] = [];
    let hasTePeek = false;
    for (const [name, value] of rawEntriesRes.entries) {
      const lower = toAsciiLowerCase(name);
      if (lower === "content-length") clPeek.push(value);
      else if (lower === "transfer-encoding") hasTePeek = true;
      else if (lower === "content-encoding") cePeek.push(value);
      else if (lower === "content-type") ctPeek.push(value);
    }

    // Step 2 (413): declared Content-Length > maxBodyBytes BEFORE 415 and 400
    if (!hasTePeek && clPeek.length === 1) {
      const clCheck = parseValidatedContentLength(clPeek, input.maxBodyBytes);
      if (!clCheck.ok && clCheck.status === 413) {
        return buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: "Webhook payload exceeds maximum allowed size.",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        });
      }
    }

    // Step 3a (415): non-identity Content-Encoding BEFORE 400
    if (cePeek.length > 0 && !isIdentityContentEncoding(cePeek)) {
      return buildProblemDetailsHttpResponse({
        status: 415,
        code: "unsupported_content_encoding",
        title: "Unsupported Media Type",
        detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }

    // Step 3b (415): missing/duplicate/non-JSON Content-Type BEFORE 400
    if (ctPeek.length > 0 || input.requireJsonContentType) {
      if (ctPeek.length !== 1 || !isJsonWebhookContentType(ctPeek[0])) {
        return buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook requests must send a single application/json Content-Type header.",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        });
      }
    }
  }

  // Step 4a (400): URL path & query syntax (malformed % / percent-encoded C0 & DEL)
  if (!isValidWebhookUrlSyntax(input.url)) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "invalid_url",
      title: "Bad Request",
      detail: "Webhook request URL contains invalid encoding or disallowed characters.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  // Step 4b (400): header syntax & framing checks
  const norm = normalizeAndValidateHeaders(input.headers);
  if (!norm.ok) {
    return buildProblemDetailsHttpResponse({
      status: norm.reason === "missing_signature" ? 401 : 400,
      code: norm.reason === "missing_signature" ? "invalid_signature" : norm.reason,
      title: norm.reason === "missing_signature" ? "Unauthorized" : "Bad Request",
      detail:
        norm.reason === "missing_signature"
          ? "Webhook signature verification failed."
          : "Webhook request headers are malformed.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  if (norm.data.contentLengths.length > 0 && norm.data.transferEncodings.length > 0) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "conflicting_framing_headers",
      title: "Bad Request",
      detail: "Content-Length and Transfer-Encoding headers must not coexist.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  if (
    norm.data.transferEncodings.length > 0 &&
    !isValidTransferEncodingHeader(norm.data.transferEncodings)
  ) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "invalid_transfer_encoding",
      title: "Bad Request",
      detail: "Unsupported or malformed Transfer-Encoding header.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  if (norm.data.contentLengths.length > 0) {
    const parsedCl = parseValidatedContentLength(norm.data.contentLengths, input.maxBodyBytes);
    if (!parsedCl.ok) {
      return buildProblemDetailsHttpResponse({
        status: parsedCl.status,
        code: parsedCl.reason,
        title: parsedCl.status === 413 ? "Payload Too Large" : "Bad Request",
        detail: parsedCl.message,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }
  }

  if (norm.data.hasForbiddenAlias) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "forbidden_legacy_header",
      title: "Bad Request",
      detail: "Non-canonical webhook signature header is forbidden.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  if (
    norm.data.signatures.length > 1 ||
    (norm.data.signatures.length === 1 &&
      (trimAsciiOws(norm.data.signatures[0]!).includes(", ") ||
        hasDuplicateTimestampInSignatureHeader(trimAsciiOws(norm.data.signatures[0]!))))
  ) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "duplicate_header",
      title: "Bad Request",
      detail: "Duplicate webhook signature header is forbidden.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  return null;
}

/**
 * Full deterministic HTTP webhook verifier enforcing canonical RFC 9457 framing order:
 * 1. `405` + `Allow: POST`
 * 2. `413` `1 MiB` payload cap
 * 3. `415` single `"identity"` `Content-Encoding` & strict UTF-8 `application/json` `Content-Type`
 * 4. `400` URL syntax (path/query `%ZZ` & controls), header syntax, `CL+TE`, invalid `TE`,
 *    `CL` mismatch, forbidden aliases, duplicate signatures
 * 5. `401` uniform constant-work signature auth
 * 6. `400` strict RFC 8259 JSON envelope validation
 */
export function verifyWebhookHttpRequest<TData = Record<string, unknown>>(
  input: VerifyWebhookHttpRequestInput,
): VerifyWebhookHttpRequestResult<TData> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_request",
        title: "Bad Request",
        detail: "Webhook request input must be a plain object.",
      }),
    });
  }

  const methodErr = checkWebhookMethodPreflight({
    method: input.method,
    url: input.url,
    headers: input.headers,
    instance: input.instance,
  });
  if (methodErr !== null) {
    return Object.freeze({ ok: false, response: methodErr });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: "Invalid maximum webhook payload size configuration.",
        instance: input.instance,
      }),
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: "Webhook payload body is invalid.",
        instance: input.instance,
      }),
    });
  }

  const rawBodyIsWellFormedString =
    typeof input.rawBody === "string" ? isWellFormedUtf8String(input.rawBody) : true;

  if (typeof input.rawBody === "string" && input.rawBody.length > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: "Webhook payload exceeds maximum allowed size.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  const actualByteLen = rawBodyIsWellFormedString
    ? getRawBodyByteLength(input.rawBody, maxBodyBytes)
    : (input.rawBody as string).length;
  if (actualByteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: "Webhook payload exceeds maximum allowed size.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  const preBodyErr = checkWebhookPreBodyHeaderPreflight({
    url: input.url,
    headers: input.headers,
    maxBodyBytes,
    requireJsonContentType: input.requireJsonContentType !== false,
    instance: input.instance,
  });
  if (preBodyErr !== null) {
    return Object.freeze({ ok: false, response: preBodyErr });
  }

  if (!rawBodyIsWellFormedString) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_utf8",
        title: "Bad Request",
        detail: "Webhook payload contains invalid UTF-8 surrogate code units.",
        instance: input.instance,
      }),
    });
  }

  const norm = normalizeAndValidateHeaders(input.headers);
  if (norm.ok && norm.data.contentLengths.length > 0) {
    const parsedCl = parseValidatedContentLength(norm.data.contentLengths, maxBodyBytes);
    if (parsedCl.ok && parsedCl.declared !== null && parsedCl.declared !== actualByteLen) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 400,
          code: "content_length_mismatch",
          title: "Bad Request",
          detail: "Webhook request body byte length does not match Content-Length header.",
          instance: input.instance,
        }),
      });
    }
  }

  const verified = verifyPaymosWebhook<TData>({
    secret: input.secret,
    previousSecret: input.previousSecret,
    secondarySecret: input.secondarySecret,
    headers: input.headers,
    rawBody: input.rawBody,
    nowSeconds: input.nowSeconds,
    toleranceSeconds: input.toleranceSeconds,
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });

  if (verified.ok) return verified;

  if (verified.stage === "signature") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 401,
        code: "invalid_signature",
        title: "Unauthorized",
        detail: "Webhook signature verification failed.",
        instance: input.instance,
      }),
    });
  }

  return Object.freeze({
    ok: false,
    response: buildProblemDetailsHttpResponse({
      status: 400,
      code: verified.reason,
      title: "Bad Request",
      detail: verified.message,
      instance: input.instance,
    }),
  });
}

// ---------------------------------------------------------------------------
// Bounded Min-Heap TTL Two-Stage Replay Store (`<live|test>:<event_id>`)
// ---------------------------------------------------------------------------

const DEFAULT_MAX_DEDUP_ENTRIES = 10_000;
const DEFAULT_PROCESSED_TTL_MS = 24 * 60 * 60 * 1_000;
const DEFAULT_IN_FLIGHT_TTL_MS = 60_000;

/** Formats the canonical environment-partitioned replay key `<live|test>:<event_id>`. */
export function formatReplayKey(isTest: boolean, eventId: string): string {
  if (typeof isTest !== "boolean") {
    throw new RangeError("isTest must be a strict boolean.");
  }
  if (!isValidWebhookIdentifier(eventId)) {
    throw new RangeError("eventId must be a valid non-empty webhook identifier.");
  }
  return `${isTest ? "test" : "live"}:${eventId}`;
}

export type PaymosWebhookDedupStartResult =
  | "acquired"
  | "in_flight"
  | "processed"
  | "overloaded";

export type PaymosWebhookDedupAcquireResult =
  | { readonly status: "acquired"; readonly leaseToken: string }
  | { readonly status: "in_flight" | "processed" | "overloaded" };

export type PaymosWebhookReplayBeginResult =
  | { readonly accepted: true; readonly status: "acquired"; readonly leaseToken: string }
  | { readonly accepted: false; readonly status: "in_flight" | "processed" | "saturated" };

export interface PaymosWebhookDedupStore {
  tryStart(
    replayKey: string,
    nowSeconds?: number,
  ): PaymosWebhookDedupStartResult | Promise<PaymosWebhookDedupStartResult>;
  tryAcquire?(
    replayKey: string,
    nowSeconds?: number,
  ): PaymosWebhookDedupAcquireResult | Promise<PaymosWebhookDedupAcquireResult>;
  markProcessed(
    replayKey: string,
    leaseToken?: string,
    nowSeconds?: number,
  ): boolean | void | Promise<boolean | void>;
  complete?(
    replayKey: string,
    leaseToken?: string,
    nowSeconds?: number,
  ): boolean | void | Promise<boolean | void>;
  release(
    replayKey: string,
    leaseToken?: string,
    nowSeconds?: number,
  ): boolean | void | Promise<boolean | void>;
}

export interface InMemoryWebhookDedupStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly ttlMs?: number | undefined;
  readonly ttlSeconds?: number | undefined;
  readonly inFlightTtlMs?: number | undefined;
  readonly leaseTtlSeconds?: number | undefined;
  readonly clock?: (() => number) | undefined;
}

interface ReplayHeapEntry {
  readonly key: string;
  state: "in_flight" | "processed";
  tokenBuf: Buffer | null;
  expiresAtMs: number;
  heapIdx: number;
}

/**
 * Bounded, two-stage, min-heap TTL webhook replay store keyed on `<live|test>:<event_id>`:
 * - Evicts ALL expired entries via an `O(log n)` binary min-heap BEFORE any lookup or
 *   capacity check (handles differing in-flight vs processed TTLs and arbitrary clock advances).
 * - NEVER evicts unexpired entries (neither in-flight nor processed) to make room; when
 *   capacity is saturated by unexpired entries, fails closed with `"overloaded"` / `"saturated"`
 *   so handlers return HTTP `503 Service Unavailable` rather than weakening replay protection.
 * - Verifies 128-bit random `leaseToken` ownership in constant time (`timingSafeEqual`) and
 *   promotes in-flight leases to processed in place (`heapFix`, never failing on capacity).
 */
export class InMemoryWebhookReplayStore implements PaymosWebhookDedupStore {
  readonly #entries = new Map<string, ReplayHeapEntry>();
  readonly #heap: ReplayHeapEntry[] = [];
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;

  constructor(options: InMemoryWebhookDedupStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new RangeError("InMemoryWebhookReplayStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new RangeError("InMemoryWebhookReplayStore clock must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
    this.#ttlMs =
      options.ttlMs ??
      (options.ttlSeconds !== undefined ? options.ttlSeconds * 1_000 : DEFAULT_PROCESSED_TTL_MS);
    this.#inFlightTtlMs =
      options.inFlightTtlMs ??
      (options.leaseTtlSeconds !== undefined
        ? options.leaseTtlSeconds * 1_000
        : DEFAULT_IN_FLIGHT_TTL_MS);
    this.#clock = options.clock ?? Date.now;

    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new RangeError("ttlMs must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new RangeError("inFlightTtlMs must be a positive safe integer.");
    }
  }

  #heapLess(i: number, j: number): boolean {
    const a = this.#heap[i]!;
    const b = this.#heap[j]!;
    if (a.expiresAtMs !== b.expiresAtMs) return a.expiresAtMs < b.expiresAtMs;
    return a.key < b.key;
  }

  #heapSwap(i: number, j: number): void {
    const a = this.#heap[i]!;
    const b = this.#heap[j]!;
    this.#heap[i] = b;
    this.#heap[j] = a;
    b.heapIdx = i;
    a.heapIdx = j;
  }

  #siftUp(idx: number): void {
    let i = idx;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (!this.#heapLess(i, parent)) break;
      this.#heapSwap(i, parent);
      i = parent;
    }
  }

  #siftDown(idx: number): void {
    const n = this.#heap.length;
    let i = idx;
    while (true) {
      const left = (i << 1) + 1;
      if (left >= n) break;
      const right = left + 1;
      let smallest = left;
      if (right < n && this.#heapLess(right, left)) {
        smallest = right;
      }
      if (!this.#heapLess(smallest, i)) break;
      this.#heapSwap(i, smallest);
      i = smallest;
    }
  }

  #heapPush(entry: ReplayHeapEntry): void {
    entry.heapIdx = this.#heap.length;
    this.#heap.push(entry);
    this.#siftUp(entry.heapIdx);
  }

  #heapRemove(idx: number): ReplayHeapEntry {
    const lastIdx = this.#heap.length - 1;
    const removed = this.#heap[idx]!;
    if (idx !== lastIdx) {
      this.#heapSwap(idx, lastIdx);
    }
    this.#heap.pop();
    removed.heapIdx = -1;
    if (idx < this.#heap.length) {
      this.#siftDown(idx);
      this.#siftUp(idx);
    }
    return removed;
  }

  #heapFix(idx: number): void {
    if (idx < 0 || idx >= this.#heap.length) return;
    this.#siftDown(idx);
    this.#siftUp(idx);
  }

  #evictExpired(nowMs: number): void {
    while (this.#heap.length > 0) {
      const top = this.#heap[0]!;
      if (top.expiresAtMs > nowMs) break;
      this.#heapRemove(0);
      if (top.tokenBuf !== null) {
        top.tokenBuf.fill(0);
        top.tokenBuf = null;
      }
      this.#entries.delete(top.key);
    }
  }

  #verifyToken(entry: ReplayHeapEntry, leaseToken: string | undefined): boolean {
    if (leaseToken === undefined) return true;
    if (
      typeof leaseToken !== "string" ||
      !LOWER_HEX_32_RE.test(leaseToken) ||
      entry.tokenBuf === null ||
      entry.tokenBuf.byteLength !== 16
    ) {
      return false;
    }
    const candidate = Buffer.from(leaseToken, "hex");
    try {
      return candidate.byteLength === 16 && timingSafeEqual(entry.tokenBuf, candidate);
    } finally {
      candidate.fill(0);
    }
  }

  #resolveNowMs(nowSeconds?: number): number {
    return typeof nowSeconds === "number" && Number.isFinite(nowSeconds)
      ? Math.trunc(nowSeconds * 1_000)
      : this.#clock();
  }

  tryAcquire(replayKey: string, nowSeconds?: number): PaymosWebhookDedupAcquireResult {
    const nowMs = this.#resolveNowMs(nowSeconds);
    this.#evictExpired(nowMs);

    const existing = this.#entries.get(replayKey);
    if (existing !== undefined) {
      return Object.freeze({
        status: existing.state === "processed" ? ("processed" as const) : ("in_flight" as const),
      });
    }

    // Fail closed if saturated with unexpired entries (NEVER evict unexpired entries)
    if (this.#entries.size >= this.#maxEntries) {
      return Object.freeze({ status: "overloaded" as const });
    }

    const tokenBuf = randomBytes(16);
    const leaseToken = tokenBuf.toString("hex");
    const entry: ReplayHeapEntry = {
      key: replayKey,
      state: "in_flight",
      tokenBuf,
      expiresAtMs: nowMs + this.#inFlightTtlMs,
      heapIdx: -1,
    };
    this.#entries.set(replayKey, entry);
    this.#heapPush(entry);
    return Object.freeze({ status: "acquired" as const, leaseToken });
  }

  begin(replayKey: string, nowSeconds?: number): PaymosWebhookReplayBeginResult {
    const res = this.tryAcquire(replayKey, nowSeconds);
    if (res.status === "acquired") {
      return Object.freeze({
        accepted: true as const,
        status: "acquired" as const,
        leaseToken: res.leaseToken,
      });
    }
    return Object.freeze({
      accepted: false as const,
      status: res.status === "overloaded" ? ("saturated" as const) : res.status,
    });
  }

  tryStart(replayKey: string, nowSeconds?: number): PaymosWebhookDedupStartResult {
    return this.tryAcquire(replayKey, nowSeconds).status;
  }

  markProcessed(replayKey: string, leaseToken?: string, nowSeconds?: number): boolean {
    const nowMs = this.#resolveNowMs(nowSeconds);
    this.#evictExpired(nowMs);

    const active = this.#entries.get(replayKey);
    if (active === undefined) {
      // Allow direct markProcessed only when called without leaseToken and capacity permits
      if (leaseToken !== undefined || this.#entries.size >= this.#maxEntries) {
        return false;
      }
      const created: ReplayHeapEntry = {
        key: replayKey,
        state: "processed",
        tokenBuf: null,
        expiresAtMs: nowMs + this.#ttlMs,
        heapIdx: -1,
      };
      this.#entries.set(replayKey, created);
      this.#heapPush(created);
      return true;
    }

    if (active.state !== "in_flight") {
      return false;
    }
    if (!this.#verifyToken(active, leaseToken)) {
      return false;
    }

    if (active.tokenBuf !== null) {
      active.tokenBuf.fill(0);
      active.tokenBuf = null;
    }
    active.state = "processed";
    active.expiresAtMs = nowMs + this.#ttlMs;
    this.#heapFix(active.heapIdx);
    return true;
  }

  complete(replayKey: string, leaseToken?: string, nowSeconds?: number): boolean {
    return this.markProcessed(replayKey, leaseToken, nowSeconds);
  }

  release(replayKey: string, leaseToken?: string, nowSeconds?: number): boolean {
    const nowMs = this.#resolveNowMs(nowSeconds);
    this.#evictExpired(nowMs);

    const active = this.#entries.get(replayKey);
    if (active === undefined || active.state !== "in_flight") {
      return false;
    }
    if (!this.#verifyToken(active, leaseToken)) {
      return false;
    }
    if (active.heapIdx >= 0) {
      this.#heapRemove(active.heapIdx);
    }
    if (active.tokenBuf !== null) {
      active.tokenBuf.fill(0);
      active.tokenBuf = null;
    }
    this.#entries.delete(replayKey);
    return true;
  }

  clear(): void {
    for (const entry of this.#entries.values()) {
      if (entry.tokenBuf !== null) {
        entry.tokenBuf.fill(0);
        entry.tokenBuf = null;
      }
      entry.heapIdx = -1;
    }
    this.#entries.clear();
    this.#heap.length = 0;
  }

  get size(): number {
    this.#evictExpired(this.#clock());
    return this.#entries.size;
  }

  get inFlightCount(): number {
    this.#evictExpired(this.#clock());
    let count = 0;
    for (const e of this.#entries.values()) {
      if (e.state === "in_flight") count += 1;
    }
    return count;
  }

  get processedCount(): number {
    this.#evictExpired(this.#clock());
    let count = 0;
    for (const e of this.#entries.values()) {
      if (e.state === "processed") count += 1;
    }
    return count;
  }
}

export const InMemoryWebhookDedupStore = InMemoryWebhookReplayStore;
export const verifyWebhookSignature = verifyPaymosWebhookSignature;

// ---------------------------------------------------------------------------
// Hardened Node `http` & Web Fetch Webhook Handler
// ---------------------------------------------------------------------------

export interface WebhookMiddlewareRequestInput {
  readonly method: string;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface WebhookMiddlewareResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface WebhookEventDispatchContext {
  readonly replayKey: string;
  readonly payloadSha256: string;
  readonly matchedSecretIndex: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
  readonly commit: () => void;
}

export interface PaymosWebhookHandlerOptions {
  readonly environment: PaymosEnvironmentInput;
  readonly webhookSecret: string | readonly string[] | null | undefined;
  readonly previousWebhookSecret?: string | null | undefined;
  readonly secondaryWebhookSecret?: string | null | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly bodyTimeoutMs?: number | undefined;
  readonly bodyReadTimeoutMs?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly replayStore?: PaymosWebhookDedupStore | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  readonly onWebhookEvent?:
    | ((event: PaymosWebhookEvent, context: WebhookEventDispatchContext) => void | Promise<void>)
    | undefined;
}

export interface PaymosWebhookHandler {
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly replayStore: PaymosWebhookDedupStore;
  handleRequest: (input: WebhookMiddlewareRequestInput) => Promise<WebhookMiddlewareResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): WebhookMiddlewareResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function collectNodeRawHeaders(req: IncomingMessage): WebhookHeadersInput {
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    const pairs: [string, string][] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      pairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }
    return pairs;
  }
  return req.headers;
}

function readNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    let ended = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const finish = (
      result:
        | { readonly ok: true; readonly bytes: Buffer }
        | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" },
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(result);
    };

    const timer = setTimeout(() => {
      req.pause();
      finish({ ok: false, reason: "timeout" });
    }, timeoutMs);

    const onData = (chunk: Buffer | string): void => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: Buffer.concat(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

async function readWebRequestBody(
  request: Request,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  try {
    if (request.body && typeof request.body.getReader === "function") {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      const timeoutPromise = new Promise<never>((_, rejectPromise) => {
        timer = setTimeout(() => {
          timedOut = true;
          rejectPromise(new Error("body_timeout"));
          void reader.cancel().catch(() => {});
        }, timeoutMs);
      });
      timeoutPromise.catch(() => {});

      try {
        while (true) {
          const readPromise = reader.read();
          readPromise.catch(() => {});
          const next = await Promise.race([readPromise, timeoutPromise]);
          if (timedOut) return { ok: false, reason: "timeout" };
          if (next.done) break;
          const val = next.value;
          if (!(val instanceof Uint8Array)) continue;
          total += val.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(val);
        }
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        reader.releaseLock();
      }
      if (timedOut) return { ok: false, reason: "timeout" };
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    if (timer !== undefined) clearTimeout(timer);
    return { ok: false, reason: timedOut ? "timeout" : "stream_error" };
  }
}

/**
 * Writes a hardened Node `http` response. When `closeAndDestroyReq` is passed (for ALL
 * pre-body errors `405`/`400`/`413`/`415`, streaming `413`, and Slowloris `408`), emits
 * `Connection: close` and destroys `req` ONLY inside the `res.end(body, cb)` flush callback.
 */
function writeSafeNodeResponse(
  res: ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string,
  closeAndDestroyReq?: IncomingMessage,
): void {
  if (res.writableEnded || res.destroyed) return;
  const shouldClose = closeAndDestroyReq !== undefined;
  const finalHeaders = shouldClose
    ? mergeProtectedHttpHeaders(headers, { Connection: "close" })
    : headers;
  res.writeHead(status, finalHeaders);
  if (shouldClose && closeAndDestroyReq) {
    res.end(body, () => {
      if (!closeAndDestroyReq.destroyed) {
        closeAndDestroyReq.destroy();
      }
      if (res.socket && !res.socket.destroyed) {
        res.socket.end();
      }
    });
  } else {
    res.end(body);
  }
}

/**
 * Creates a hardened Paymos webhook handler for Node `http` and Web Fetch runtimes:
 * - `405` + `Allow: POST` BEFORE `413` BEFORE `415` BEFORE body read
 * - Pre-body errors (`405`/`400`/`413`/`415`), streaming `413`, and Slowloris `408` emit
 *   `Connection: close` and destroy `req` ONLY inside `res.end(body, cb)` callback
 * - Dual-secret constant-time HMAC-SHA256 verification (`X-Webhook-Signature`)
 * - `403` `is_test` environment isolation (`live` -> `false`, `test`/`sandbox` -> `true`)
 * - 1-to-1 `event_type <-> data.status` across `invoice.*`, `withdrawal.*`, `payment_channel.deposit.*`
 * - Bounded min-heap TTL two-stage replay store (`409` replay/in-flight, `503` saturated)
 * - Canonical RFC 9457 `application/problem+json` error responses with static safe `detail:` strings
 */
export function createPaymosWebhookHandler(
  options: PaymosWebhookHandlerOptions,
): PaymosWebhookHandler {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosWebhookHandler options must be a plain object.");
  }

  const environment: PaymosKeyEnvironment = normalizePaymosEnvironment(options.environment);
  const expectedIsTest = environment === "test";
  const secretSnapshot: string | readonly string[] | null | undefined = Array.isArray(
    options.webhookSecret,
  )
    ? Object.freeze([...options.webhookSecret])
    : options.webhookSecret;
  const previousSecretSnapshot = options.previousWebhookSecret;
  const secondarySecretSnapshot = options.secondaryWebhookSecret;
  const nowSecondsFn = options.nowSeconds;
  const replayStore =
    options.replayStore ??
    new InMemoryWebhookReplayStore(
      nowSecondsFn !== undefined ? { clock: () => nowSecondsFn() * 1_000 } : {},
    );
  const toleranceSeconds = options.toleranceSeconds;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_PAYLOAD_BYTES;
  const bodyReadTimeoutMs =
    options.bodyTimeoutMs ?? options.bodyReadTimeoutMs ?? DEFAULT_BODY_READ_TIMEOUT_MS;
  const strictEventType = options.strictEventType ?? false;
  const onWebhookEvent = options.onWebhookEvent;

  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxBodyBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }
  if (
    !Number.isSafeInteger(bodyReadTimeoutMs) ||
    bodyReadTimeoutMs < MIN_BODY_READ_TIMEOUT_MS ||
    bodyReadTimeoutMs > MAX_BODY_READ_TIMEOUT_MS
  ) {
    throw new RangeError(
      `bodyReadTimeoutMs must be an integer between ${MIN_BODY_READ_TIMEOUT_MS} and ${MAX_BODY_READ_TIMEOUT_MS}.`,
    );
  }

  async function handleRequest(
    input: WebhookMiddlewareRequestInput,
  ): Promise<WebhookMiddlewareResponseOutput> {
    const rawBody = input.body ?? Buffer.alloc(0);
    const nowSec = nowSecondsFn ? nowSecondsFn() : Math.floor(Date.now() / 1_000);
    const verified = verifyWebhookHttpRequest({
      method: input.method,
      url: input.url,
      headers: input.headers,
      rawBody,
      secret: secretSnapshot,
      previousSecret: previousSecretSnapshot,
      secondarySecret: secondarySecretSnapshot,
      toleranceSeconds,
      maxBodyBytes,
      strictEventType,
      nowSeconds: nowSec,
      instance: input.url,
    });

    if (!verified.ok) {
      return toProblemOutput(verified.response);
    }

    const event = verified.event;
    const data = event.data;

    if (typeof data.is_test !== "boolean" || data.is_test !== expectedIsTest) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "environment_mismatch",
          title: "Forbidden",
          detail: "Webhook payload environment (is_test) does not match endpoint environment.",
          instance: input.url,
        }),
      );
    }

    // Enforce zero numeric financial floats & zero credential leaks on ALL webhook event types pre-lock.
    try {
      assertNoNumericFinancialFields(data);
      assertNoCredentialLeak(data, {
        allowWidgetExternalOrderId: true,
        allowWidgetExternalId: true,
      });
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: event.event_type.startsWith("invoice.")
            ? "invalid_invoice_payload"
            : "invalid_webhook_payload",
          title: "Bad Request",
          detail: "Webhook payload contains a numeric financial field or disallowed credential value.",
          instance: input.url,
        }),
      );
    }

    if (event.event_type.startsWith("invoice.")) {
      let validInvoiceId: string;
      try {
        validInvoiceId = assertValidInvoiceId(data.invoice_id);
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook payload contains an invalid identifier.",
            instance: input.url,
          }),
        );
      }

      if (data.payment_url !== undefined && data.payment_url !== null) {
        try {
          assertPaymosCheckoutUrl(data.payment_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail:
                "Invoice webhook payment_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }
      if (data.hosted_checkout_url !== undefined && data.hosted_checkout_url !== null) {
        try {
          assertPaymosCheckoutUrl(data.hosted_checkout_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail:
                "Invoice webhook hosted_checkout_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }

      if (
        data.payment !== undefined &&
        data.payment !== null &&
        typeof data.payment === "object" &&
        !Array.isArray(data.payment)
      ) {
        const payRec = data.payment as Record<string, unknown>;
        if (typeof payRec.chain_id === "number" && !isValidPaymosChainId(payRec.chain_id, expectedIsTest)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_chain_id",
              title: "Bad Request",
              detail: "Invoice webhook payment.chain_id is not valid for this environment.",
              instance: input.url,
            }),
          );
        }
      }

      if (data.expires_at !== undefined && data.expires_at !== null && !isValidUnixSeconds(data.expires_at)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook expires_at must be a positive integer Unix timestamp in seconds.",
            instance: input.url,
          }),
        );
      }

      if (event.event_type === "invoice.paid_late") {
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== "expired" &&
          data.status !== "underpaid"
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_status",
              title: "Bad Request",
              detail:
                'invoice.paid_late payload must preserve terminal status "expired" or "underpaid".',
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== true) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_invoice_payload",
              title: "Bad Request",
              detail: "invoice.paid_late payload requires explicit is_final === true.",
              instance: input.url,
            }),
          );
        }
        if (data.paid_late_at !== undefined && !isValidUnixSeconds(data.paid_late_at)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_timestamp",
              title: "Bad Request",
              detail:
                "invoice.paid_late paid_late_at must be a positive integer Unix timestamp in seconds.",
              instance: input.url,
            }),
          );
        }
        const effectivePaidLateAt = isValidUnixSeconds(data.paid_late_at)
          ? data.paid_late_at
          : event.occurred_at;
        if (isValidUnixSeconds(data.expires_at) && effectivePaidLateAt < data.expires_at) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_timestamp",
              title: "Bad Request",
              detail:
                "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
              instance: input.url,
            }),
          );
        }
      } else if (
        Object.prototype.hasOwnProperty.call(INVOICE_WEBHOOK_EVENT_STATUS_MAP, event.event_type)
      ) {
        const expectedStatus = INVOICE_WEBHOOK_EVENT_STATUS_MAP[event.event_type]!;
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== expectedStatus
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "event_status_mismatch",
              title: "Bad Request",
              detail: "Invoice webhook data.status contradicts event_type.",
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== undefined) {
          const expectedFinal = isPaymosTerminalInvoiceStatus(expectedStatus);
          if (typeof data.is_final !== "boolean" || data.is_final !== expectedFinal) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_invoice_payload",
                title: "Bad Request",
                detail: "Invoice webhook data.is_final contradicts invoice status.",
                instance: input.url,
              }),
            );
          }
        }
        if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
          if (
            !isValidUnixSeconds(data.paid_late_at) ||
            (expectedStatus !== "expired" && expectedStatus !== "underpaid") ||
            (isValidUnixSeconds(data.expires_at) && data.paid_late_at < data.expires_at)
          ) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_paid_late_timestamp",
                title: "Bad Request",
                detail: "Invoice webhook paid_late_at is invalid for this status or timestamp.",
                instance: input.url,
              }),
            );
          }
        }
      }
    } else if (
      Object.prototype.hasOwnProperty.call(WITHDRAWAL_WEBHOOK_EVENT_STATUS_MAP, event.event_type)
    ) {
      const allowedStatuses = WITHDRAWAL_WEBHOOK_EVENT_STATUS_MAP[event.event_type]!;
      const expectedWithdrawalFinal = WITHDRAWAL_WEBHOOK_EVENT_FINAL_MAP[event.event_type]!;
      if (
        data.status !== undefined &&
        data.status !== null &&
        (typeof data.status !== "string" || !allowedStatuses.has(data.status))
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "event_status_mismatch",
            title: "Bad Request",
            detail: "Withdrawal webhook data.status contradicts event_type.",
            instance: input.url,
          }),
        );
      }
      if (
        data.is_final !== undefined &&
        (typeof data.is_final !== "boolean" || data.is_final !== expectedWithdrawalFinal)
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_webhook_payload",
            title: "Bad Request",
            detail: "Withdrawal webhook data.is_final contradicts event_type.",
            instance: input.url,
          }),
        );
      }
    } else if (
      Object.prototype.hasOwnProperty.call(
        PAYMENT_CHANNEL_DEPOSIT_EVENT_STATUS_MAP,
        event.event_type,
      )
    ) {
      const expectedStatus = PAYMENT_CHANNEL_DEPOSIT_EVENT_STATUS_MAP[event.event_type]!;
      const expectedDepositFinal = PAYMENT_CHANNEL_DEPOSIT_EVENT_FINAL_MAP[event.event_type]!;
      if (data.status !== undefined && data.status !== null && data.status !== expectedStatus) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "event_status_mismatch",
            title: "Bad Request",
            detail: "Payment channel deposit webhook data.status contradicts event_type.",
            instance: input.url,
          }),
        );
      }
      if (
        data.is_final !== undefined &&
        (typeof data.is_final !== "boolean" || data.is_final !== expectedDepositFinal)
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_webhook_payload",
            title: "Bad Request",
            detail: "Payment channel deposit webhook data.is_final contradicts event_type.",
            instance: input.url,
          }),
        );
      }
      if (typeof data.chain_id === "number" && !isValidPaymosChainId(data.chain_id, expectedIsTest)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_chain_id",
            title: "Bad Request",
            detail: "Payment channel deposit webhook chain_id is not valid for this environment.",
            instance: input.url,
          }),
        );
      }
    }

    const replayKey = formatReplayKey(expectedIsTest, event.event_id);
    let leaseToken: string | undefined;
    let acquireStatus: PaymosWebhookDedupStartResult;

    try {
      if (typeof replayStore.tryAcquire === "function") {
        const acq = await replayStore.tryAcquire(replayKey, nowSec);
        acquireStatus = acq.status;
        if (acq.status === "acquired") {
          leaseToken = acq.leaseToken;
        }
      } else {
        acquireStatus = await replayStore.tryStart(replayKey, nowSec);
      }
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store is temporarily unavailable.",
          instance: input.url,
        }),
      );
    }

    if (acquireStatus === "processed" || acquireStatus === "in_flight") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 409,
          code: acquireStatus === "in_flight" ? "webhook_in_flight" : "webhook_replay",
          title: "Conflict",
          detail:
            acquireStatus === "in_flight"
              ? "Webhook event is currently being processed."
              : "Webhook event has already been processed.",
          instance: input.url,
        }),
      );
    }

    if (acquireStatus === "overloaded") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_overloaded",
          title: "Service Unavailable",
          detail: "Webhook deduplication capacity is temporarily exhausted.",
          instance: input.url,
        }),
      );
    }

    const completeReplay = async (): Promise<boolean | void> => {
      if (typeof replayStore.complete === "function") {
        return replayStore.complete(replayKey, leaseToken, nowSec);
      }
      return replayStore.markProcessed(replayKey, leaseToken, nowSec);
    };

    let committed = false;
    const context: WebhookEventDispatchContext = Object.freeze({
      replayKey,
      payloadSha256: verified.payloadSha256,
      matchedSecretIndex: verified.verification.matchedSecretIndex,
      timestamp: verified.verification.timestamp,
      skewSeconds: verified.verification.skewSeconds,
      commit: () => {
        committed = true;
      },
    });

    try {
      if (onWebhookEvent) {
        await onWebhookEvent(event, context);
      }
      committed = true;
    } catch {
      try {
        if (committed) {
          await completeReplay();
        } else {
          await replayStore.release(replayKey, leaseToken, nowSec);
        }
      } catch {
        // Swallow secondary replay-store error so response completes cleanly.
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "webhook_handler_failed",
          title: "Service Unavailable",
          detail: "Webhook event processing failed; retry delivery.",
          instance: input.url,
          extraHeaders: { "Retry-After": "5" },
        }),
      );
    }

    try {
      const marked = await completeReplay();
      if (marked === false) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 503,
            code: "replay_store_unavailable",
            title: "Service Unavailable",
            detail: "Webhook deduplication store failed to record completion.",
            instance: input.url,
          }),
        );
      }
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store failed to record completion.",
          instance: input.url,
        }),
      );
    }

    const body = JSON.stringify({
      received: true,
      event_id: event.event_id,
      event_type: event.event_type,
      replay_key: replayKey,
    });

    return Object.freeze({
      status: 200,
      headers: HARDENED_JSON_HEADERS,
      body,
    });
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    const methodErr = checkWebhookMethodPreflight({
      method: request.method,
      url: request.url,
      headers: request.headers,
      instance: request.url,
    });
    if (methodErr !== null) {
      void request.body?.cancel().catch(() => {});
      return new Response(methodErr.body, {
        status: methodErr.status,
        headers: methodErr.headers,
      });
    }

    const preBodyErr = checkWebhookPreBodyHeaderPreflight({
      url: request.url,
      headers: request.headers,
      maxBodyBytes,
      requireJsonContentType: true,
      instance: request.url,
    });
    if (preBodyErr !== null) {
      void request.body?.cancel().catch(() => {});
      return new Response(preBodyErr.body, {
        status: preBodyErr.status,
        headers: preBodyErr.headers,
      });
    }

    const readRes = await readWebRequestBody(request, maxBodyBytes, bodyReadTimeoutMs);
    if (!readRes.ok) {
      const p =
        readRes.reason === "payload_too_large"
          ? buildProblemDetailsHttpResponse({
              status: 413,
              code: "payload_too_large",
              title: "Payload Too Large",
              detail: "Webhook payload exceeds maximum allowed size.",
              instance: request.url,
              extraHeaders: { Connection: "close" },
            })
          : readRes.reason === "timeout"
            ? buildProblemDetailsHttpResponse({
                status: 408,
                code: "request_timeout",
                title: "Request Timeout",
                detail: "Webhook request body read timed out.",
                instance: request.url,
                extraHeaders: { Connection: "close" },
              })
            : buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_body",
                title: "Bad Request",
                detail: "Failed to read webhook request body.",
                instance: request.url,
                extraHeaders: { Connection: "close" },
              });
      return new Response(p.body, { status: p.status, headers: p.headers });
    }

    const out = await handleRequest({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: readRes.bytes,
    });
    return new Response(out.body, { status: out.status, headers: out.headers });
  }

  async function handleNodeRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const noopErr = (): void => {};
    req.on("error", noopErr);
    const detachErr = (): void => {
      req.off("error", noopErr);
      req.off("close", detachErr);
    };
    req.on("close", detachErr);

    try {
      const method = req.method ?? "";
      const rawHeaders = collectNodeRawHeaders(req);

      // Step 1: 405 Method Not Allowed BEFORE body read -> Connection: close & destroy req in res.end cb
      const methodErr = checkWebhookMethodPreflight({
        method,
        url: req.url,
        headers: rawHeaders,
        instance: req.url,
      });
      if (methodErr !== null) {
        req.pause();
        writeSafeNodeResponse(
          res,
          methodErr.status,
          methodErr.headers,
          methodErr.body,
          req,
        );
        return;
      }

      // Step 2: 413 declared CL -> 415 CE/CT -> 400 URL/headers BEFORE body read -> Connection: close & destroy req in res.end cb
      const preBodyErr = checkWebhookPreBodyHeaderPreflight({
        url: req.url,
        headers: rawHeaders,
        maxBodyBytes,
        requireJsonContentType: true,
        instance: req.url,
      });
      if (preBodyErr !== null) {
        req.pause();
        writeSafeNodeResponse(res, preBodyErr.status, preBodyErr.headers, preBodyErr.body, req);
        return;
      }

      // Step 3: Bounded streaming body read with Slowloris timeout -> 413 / 408 / 400 emit Connection: close & destroy req in res.end cb
      const bodyRes = await readNodeRequestBody(req, maxBodyBytes, bodyReadTimeoutMs);
      if (!bodyRes.ok) {
        req.pause();
        const p =
          bodyRes.reason === "payload_too_large"
            ? buildProblemDetailsHttpResponse({
                status: 413,
                code: "payload_too_large",
                title: "Payload Too Large",
                detail: "Webhook payload exceeds maximum allowed size.",
                instance: req.url,
                extraHeaders: { Connection: "close" },
              })
            : bodyRes.reason === "timeout"
              ? buildProblemDetailsHttpResponse({
                  status: 408,
                  code: "request_timeout",
                  title: "Request Timeout",
                  detail: "Webhook request body read timed out.",
                  instance: req.url,
                  extraHeaders: { Connection: "close" },
                })
              : buildProblemDetailsHttpResponse({
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Failed to read webhook request body.",
                  instance: req.url,
                  extraHeaders: { Connection: "close" },
                });
        writeSafeNodeResponse(res, p.status, p.headers, p.body, req);
        return;
      }

      const out = await handleRequest({
        method,
        url: req.url,
        headers: rawHeaders,
        body: bodyRes.bytes,
      });
      writeSafeNodeResponse(res, out.status, out.headers, out.body);
    } catch {
      const p = buildProblemDetailsHttpResponse({
        status: 503,
        code: "webhook_handler_failed",
        title: "Service Unavailable",
        detail: "Webhook request processing failed; retry delivery.",
        instance: req.url,
        extraHeaders: { "Retry-After": "5" },
      });
      writeSafeNodeResponse(res, p.status, p.headers, p.body);
    }
  }

  return Object.freeze({
    environment,
    isTest: expectedIsTest,
    replayStore,
    handleRequest,
    handleWebRequest,
    handleNodeRequest,
  });
}

export const createPaymosWebhookMiddleware = createPaymosWebhookHandler;

export interface CreateSignedTestWebhookInput {
  readonly secret: string;
  readonly previousSecret?: string | undefined;
  readonly eventType?: PaymosWebhookEventType | undefined;
  readonly eventId?: string | undefined;
  readonly timestamp?: number | undefined;
  readonly webhookPath?: string | undefined;
  readonly data?: Readonly<Record<string, unknown>> | undefined;
}

export interface SignedTestWebhookFixture {
  readonly method: "POST";
  readonly path: string;
  readonly timestamp: number;
  readonly signatureHeader: string;
  readonly headers: Readonly<{
    "Content-Type": "application/json; charset=utf-8";
    [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: string;
  }>;
  readonly rawBody: string;
  readonly payloadSha256: string;
  readonly event: PaymosWebhookEvent;
}

const TEST_WEBHOOK_EVENT_DEFAULT_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "invoice.awaiting_payment": "awaiting_payment",
  "invoice.confirming": "confirming",
  "invoice.underpaid_waiting": "underpaid_waiting",
  "invoice.paid": "paid",
  "invoice.paid_over": "paid_over",
  "invoice.underpaid": "underpaid",
  "invoice.expired": "expired",
  "invoice.cancelled": "cancelled",
  "invoice.paid_late": "expired",
});

const TEST_WITHDRAWAL_EVENT_DEFAULT_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "withdrawal.created": "created",
  "withdrawal.processing": "signed",
  "withdrawal.completed": "completed",
  "withdrawal.failed": "failed",
  "withdrawal.cancelled": "cancelled",
  "withdrawal.completion_rewound": "signed",
});

/** Sandbox-only test webhook generator (`is_test: true` enforced). */
export function createSignedTestWebhook(
  input: CreateSignedTestWebhookInput,
): SignedTestWebhookFixture {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("createSignedTestWebhook input must be a plain object.");
  }
  if (!isPaymosWebhookSecretFormat(input.secret)) {
    throw new RangeError("createSignedTestWebhook requires a valid whsec_* webhook secret.");
  }
  if (
    input.previousSecret !== undefined &&
    !isPaymosWebhookSecretFormat(input.previousSecret)
  ) {
    throw new RangeError("previousSecret must be a valid whsec_* webhook secret.");
  }

  const timestamp =
    input.timestamp === undefined ? Math.floor(Date.now() / 1_000) : input.timestamp;
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(
      `timestamp must be a positive safe integer Unix timestamp <= ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
    );
  }

  const eventType = input.eventType ?? "invoice.paid";
  if (!isPaymosWebhookEventType(eventType)) {
    throw new RangeError(
      "eventType must be a canonical Paymos webhook event type from PAYMOS_WEBHOOK_EVENTS.",
    );
  }

  const eventId = input.eventId ?? `evt_test_${timestamp}`;
  if (!isValidWebhookIdentifier(eventId) || eventId.includes("/") || eventId.includes("\\")) {
    throw new RangeError("eventId must be a valid non-empty webhook identifier (<= 256 chars).");
  }

  const webhookPath = input.webhookPath ?? "/webhooks/paymos";
  if (
    typeof webhookPath !== "string" ||
    !webhookPath.startsWith("/") ||
    webhookPath.includes("..") ||
    containsControlChar(webhookPath)
  ) {
    throw new RangeError('webhookPath must be a clean path starting with "/".');
  }

  const customData: Record<string, unknown> = {};
  if (input.data !== undefined) {
    if (input.data === null || typeof input.data !== "object" || Array.isArray(input.data)) {
      throw new RangeError("data must be a plain object when provided.");
    }
    if (input.data.is_test !== undefined && input.data.is_test !== true) {
      throw new RangeError(
        "createSignedTestWebhook is strictly for sandbox fixtures (is_test: true).",
      );
    }
    if (
      eventType === "invoice.paid_late" &&
      input.data.status !== undefined &&
      input.data.status !== "expired" &&
      input.data.status !== "underpaid"
    ) {
      throw new RangeError(
        'createSignedTestWebhook requires invoice.paid_late data.status to be "expired", "underpaid", or omitted.',
      );
    }
    for (const [k, v] of Object.entries(input.data)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        throw new RangeError(`Forbidden prototype key "${k}" in test webhook data.`);
      }
      customData[k] = v;
    }
  }

  const defaultData: Record<string, unknown> = eventType.startsWith("invoice.")
    ? {
        invoice_id: "inv_test_fixture_1",
        status: TEST_WEBHOOK_EVENT_DEFAULT_STATUS[eventType] ?? "paid",
        is_final: isPaymosTerminalInvoiceStatus(
          (TEST_WEBHOOK_EVENT_DEFAULT_STATUS[eventType] ?? "paid") as PaymosInvoiceStatus,
        ),
        is_test: true,
        ...(eventType === "invoice.paid_late" ? { paid_late_at: timestamp } : {}),
        payment: {
          network: "TRC20",
          currency: "USDT",
          chain_id: 728126428,
          expected: "10.00",
        },
      }
    : eventType.startsWith("withdrawal.")
      ? {
          withdrawal_id: "wdr_test_fixture_1",
          status: TEST_WITHDRAWAL_EVENT_DEFAULT_STATUS[eventType] ?? "signed",
          is_final: WITHDRAWAL_WEBHOOK_EVENT_FINAL_MAP[eventType] ?? false,
          is_test: true,
          network: "TRC20",
          currency: "USDT",
          amount: "10.00",
        }
      : {
          id: "pcd_test_fixture_1",
          status: eventType.replace("payment_channel.deposit.", ""),
          is_final: PAYMENT_CHANNEL_DEPOSIT_EVENT_FINAL_MAP[eventType] ?? false,
          is_test: true,
          network: "TRC20",
          currency: "USDT",
          gross: "10.00",
        };

  const mergedData: Record<string, unknown> = {
    ...defaultData,
    ...customData,
    is_test: true,
  };

  const envelope = {
    event_id: eventId,
    event_type: eventType,
    version: 1,
    occurred_at: timestamp,
    data: mergedData,
  };

  const rawBody = JSON.stringify(envelope);
  if (containsSecretOrCredential(rawBody)) {
    throw new RangeError(
      "createSignedTestWebhook payload must not contain Paymos credentials, secrets, or authorization tokens.",
    );
  }
  const signatureHeader = buildPaymosWebhookSignatureHeader({
    secret: input.secret,
    timestamp,
    rawBody,
    ...(input.previousSecret !== undefined ? { previousSecret: input.previousSecret } : {}),
  });

  const parsed = parsePaymosWebhookEvent(rawBody, { strictEventType: true });
  if (!parsed.ok) {
    throw new RangeError("Generated test webhook fixture failed validation.");
  }

  return Object.freeze({
    method: "POST" as const,
    path: webhookPath,
    timestamp,
    signatureHeader,
    headers: Object.freeze({
      "Content-Type": "application/json; charset=utf-8" as const,
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signatureHeader,
    }),
    rawBody,
    payloadSha256: parsed.payloadSha256,
    event: parsed.event,
  });
}
