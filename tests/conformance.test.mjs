import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import {
  addDecimalStrings,
  formatMinorAmount,
  getPaymosAssetClass,
  getPaymosCurrencyDecimals,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
  isValidPaymosChainId,
  isValidTronAddress,
  parseProblemDetails,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CURRENCY_DECIMALS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_STABLECOINS,
  PAYMOS_TESTNET_CHAIN_IDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  validateCreateInvoiceInput,
  validateCreateRefundInput,
  validateDestinationAddress,
} from "../dist/esm/index.js";

import {
  buildCanonicalQuery,
  computePaymosWebhookSignatureHex,
  PaymosMerchantSigner,
  signPaymosRequest,
  verifyPaymosWebhook,
} from "../dist/esm/server.js";

const CONTRACT_PATH = resolve(import.meta.dirname, "fixtures", "contract.json");
const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractText = readFileSync(CONTRACT_PATH, "utf8");
const contractNormalizedBytes = Buffer.from(contractText.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractText);

function getPathValue(obj, pathSegments) {
  let cur = obj;
  for (const seg of pathSegments) {
    assert.ok(cur !== null && typeof cur === "object", `Missing object at ${seg}`);
    cur = cur[seg];
  }
  return cur;
}

test("contract.json SHA-256 matches canonical Paymos fixture byte-for-byte", () => {
  const actualSha = createHash("sha256").update(contractNormalizedBytes).digest("hex");
  assert.equal(actualSha, EXPECTED_CONTRACT_SHA256);
});

test("canonical POST signing vector with JSON body matches contract.json", () => {
  const v = contract.vectors.post_signing;
  const signer = new PaymosMerchantSigner({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
  });
  const signed = signer.sign({
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
    timestamp: Number(v.timestamp),
  });
  assert.equal(signed.bodyHash, v.body_sha256);
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
  assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
  assert.equal(signed.headers.Authorization, v.authorization);
});

test("canonical POST signing vector with EMPTY body uses empty bodyHash (never sha256(''))", () => {
  const v = contract.vectors.post_empty_body_signing;
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
    timestamp: Number(v.timestamp),
  });
  assert.equal(signed.bodyHash, "");
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
});

test("canonical GET signing vector with RFC 3986 sorted query matches contract.json", () => {
  const v = contract.vectors.get_query_signing;
  const builtQuery = buildCanonicalQuery({
    status: ["paid_over", "paid"],
    project_id: "prj/a",
    limit: 50,
  });
  assert.equal(builtQuery, v.query);

  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: builtQuery,
    timestamp: Number(v.timestamp),
  });
  assert.equal(signed.signature, v.signature);
});

test("canonical webhook verification vector (multi-v1 header) matches contract.json", () => {
  const v = contract.vectors.webhook;
  assert.equal(computePaymosWebhookSignatureHex(v.secret, v.timestamp, v.raw_body), v.signature);
  const res = verifyPaymosWebhook({
    secret: v.secret,
    signatureHeader: v.header,
    rawBody: v.raw_body,
    nowSeconds: v.now,
    toleranceSeconds: v.tolerance_seconds,
  });
  assert.equal(res.ok, true);
  assert.equal(res.event.event_id, "evt_123");
  assert.equal(res.event.event_type, "invoice.paid");
  assert.equal(res.event.version, 1);
  assert.equal(res.verification.matchedIndex, 1);
});

test("all 16 TON raw/friendly/v1/v2 webhook vectors verify and preserve exact payloads", () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const res = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
    });
    assert.equal(res.ok, true, `TON vector ${vec.name} failed verification`);
    assert.equal(res.event.event_id, vec.event_id);
    assert.equal(res.event.event_type, vec.event_type);
    assert.equal(res.event.version, vec.version);

    for (const check of vec.expect) {
      const actual = getPathValue(res.event.data, check.path);
      assert.deepEqual(
        actual,
        check.value,
        `TON vector ${vec.name} mismatch at ${check.path.join(".")}`,
      );
    }
  }
});

test("RFC 9457 ProblemDetails vectors (flat and multi-error) parse canonically", () => {
  const flatRaw = contract.vectors.problem_details.flat;
  const flatParsed = parseProblemDetails(JSON.stringify(flatRaw));
  assert.ok(flatParsed !== null);
  assert.equal(flatParsed.status, 409);
  assert.equal(flatParsed.code, "conflict");
  assert.equal(flatParsed.field, "client_request_id");
  assert.equal(flatParsed.title, "Conflict");
  assert.equal(flatParsed.detail, "Conflict.");

  const multiRaw = contract.vectors.problem_details.multi;
  const multiParsed = parseProblemDetails(JSON.stringify(multiRaw));
  assert.ok(multiParsed !== null);
  assert.equal(multiParsed.status, 400);
  assert.equal(multiParsed.code, "validation_failed");
  assert.equal(multiParsed.errors?.length, 1);
  assert.equal(multiParsed.errors?.at(0)?.code, "field_required");
  assert.equal(multiParsed.errors?.at(0)?.field, "address");
  assert.equal(multiParsed.errors?.at(0)?.message, "Required.");
});

test("invoice products & refunds vectors match contract.json validation rules", () => {
  const single = validateCreateInvoiceInput(contract.vectors.invoices.create_single_product.body);
  assert.equal(single.amount, "47.00");
  assert.equal(single.products?.length, 1);
  assert.equal(single.products?.at(0)?.title, "Studio Pro");

  const multi = validateCreateInvoiceInput(contract.vectors.invoices.create_multi_product.body);
  assert.equal(multi.products?.length, 2);
  assert.equal(multi.products?.at(1)?.description, undefined);

  const legacy = validateCreateInvoiceInput(contract.vectors.invoices.legacy_without_products.body);
  assert.equal(legacy.products, undefined);

  const nullProducts = validateCreateInvoiceInput(contract.vectors.invoices.null_products.body);
  assert.equal(nullProducts.products, null);

  const fullRefund = validateCreateRefundInput(contract.vectors.refunds.create.body);
  assert.equal(fullRefund.mode, "full");
  const overRefund = validateCreateRefundInput(contract.vectors.refunds.overpayment.body);
  assert.equal(overRefund.mode, "overpayment");

  for (const forbidden of contract.vectors.refunds.create.rejected_fields) {
    assert.throws(
      () =>
        validateCreateRefundInput({
          ...contract.vectors.refunds.create.body,
          [forbidden]: "10.00",
        }),
      RangeError,
    );
  }
});

test("canonical Paymos catalog: 4 stablecoins vs gold-backed XAUT, 13 deposit vs 11 withdrawal networks, 45 fiats, 9 statuses", () => {
  // 4 stablecoins (2dp) vs gold-backed XAUT (6dp, ERC20 only — NEVER a stablecoin!)
  assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
  for (const s of PAYMOS_STABLECOINS) {
    assert.equal(isPaymosStablecoin(s), true);
    assert.equal(isPaymosGoldBackedAsset(s), false);
    assert.equal(getPaymosAssetClass(s), "stablecoin");
    assert.equal(PAYMOS_ASSET_DECIMALS[s], 2);
    assert.equal(getPaymosCurrencyDecimals(s), 2);
  }
  const goldAsset = PAYMOS_GOLD_BACKED_ASSETS[0];
  assert.equal(goldAsset, "XAUT");
  assert.equal(isPaymosStablecoin(goldAsset), false);
  assert.equal(isPaymosGoldBackedAsset(goldAsset), true);
  assert.equal(isPaymosCryptoAsset(goldAsset), true);
  assert.equal(getPaymosAssetClass(goldAsset), "gold_backed");
  assert.equal(PAYMOS_ASSET_DECIMALS.XAUT, 6);
  assert.equal(isAssetCompatibleWithNetwork("XAUT", "ERC20", "deposit"), true);
  assert.equal(isAssetCompatibleWithNetwork("XAUT", "ERC20", "withdrawal"), true);
  assert.equal(isAssetCompatibleWithNetwork("XAUT", "TRC20", "deposit"), false);
  assert.equal(isAssetCompatibleWithNetwork("XAUT", "SOL", "withdrawal"), false);

  // 13 deposit networks vs 11 withdrawal/payment-channel networks
  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(PAYMOS_PAYMENT_CHANNEL_NETWORKS.length, 11);
  assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);

  assert.equal(isPaymosDepositNetwork("NEAR"), true);
  assert.equal(isPaymosDepositNetwork("SUI"), true);
  assert.equal(isPaymosDepositOnlyNetwork("NEAR"), true);
  assert.equal(isPaymosDepositOnlyNetwork("SUI"), true);
  assert.equal(isPaymosWithdrawalNetwork("NEAR"), false);
  assert.equal(isPaymosWithdrawalNetwork("SUI"), false);
  assert.equal(isPaymosPaymentChannelNetwork("NEAR"), false);
  assert.equal(isPaymosPaymentChannelNetwork("SUI"), false);

  // Exact chain IDs (incl. TON_TESTNET=-3 rejected on live)
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SOL, -2);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.TON, -239);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.NEAR, -15);
  assert.equal(PAYMOS_NETWORK_CHAIN_IDS.SUI, -21);
  assert.equal(PAYMOS_TESTNET_CHAIN_IDS.TON_TESTNET, -3);
  assert.equal(isValidPaymosChainId(728126428, false), true);
  assert.equal(isValidPaymosChainId(-239, false), true);
  assert.equal(isValidPaymosChainId(-3, false), false);
  assert.equal(isValidPaymosChainId(-3, true), true);

  // 45 fiats with 0/2/3 decimals (4 zero-decimal, 2 three-decimal, 39 two-decimal)
  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  assert.equal(isPaymosFiatCurrency("USD"), true);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.JPY, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.KRW, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.VND, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.CLP, 0);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.USD, 2);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.EUR, 2);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.BHD, 3);
  assert.equal(PAYMOS_FIAT_MINOR_UNITS.KWD, 3);
  assert.equal(PAYMOS_CURRENCY_DECIMALS.XAUT, 6);

  // 9 canonical invoice statuses, 7 withdrawal statuses, 18 webhook events
  assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
  assert.equal(isPaymosInvoiceStatus("paid"), true);
  assert.equal(isPaymosInvoiceStatus("PAID"), false);
  assert.equal(PAYMOS_WITHDRAWAL_STATUSES.length, 7);
  assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);

  // Exact BigInt decimal helpers
  assert.equal(formatMinorAmount(123456n, "USDT"), "1234.56");
  assert.equal(formatMinorAmount(1000000n, "XAUT"), "1.000000");
  assert.equal(addDecimalStrings("0.10", "0.20", 2), "0.30");
  assert.equal(addDecimalStrings("1.234567", "0.000001", 6), "1.234568");
});

test("pure-JS TRON Base58Check, EVM, TON, and SOL destination address validators", () => {
  // Valid mainnet TRON address (double-SHA256 Base58Check + 0x41 prefix)
  assert.equal(isValidTronAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"), true);
  assert.equal(validateDestinationAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", "TRC20").valid, true);
  // Corrupted last checksum char must fail
  assert.equal(isValidTronAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeK"), false);
  assert.equal(validateDestinationAddress("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeK", "TRC20").valid, false);
  // Non-TRON prefix must fail
  assert.equal(isValidTronAddress("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"), false);

  // EVM
  assert.equal(
    validateDestinationAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "ERC20").valid,
    true,
  );
  assert.equal(validateDestinationAddress("0x1234", "ERC20").valid, false);

  // TON raw + friendly from contract.json
  assert.equal(
    validateDestinationAddress(
      "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
      "TON",
    ).valid,
    true,
  );
  assert.equal(
    validateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", "TON").valid,
    true,
  );
  // Corrupted TON friendly CRC16 must fail
  assert.equal(
    validateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwB", "TON").valid,
    false,
  );

  // SOL (32-byte Base58)
  assert.equal(
    validateDestinationAddress("11111111111111111111111111111111", "SOL").valid,
    true,
  );
  assert.equal(validateDestinationAddress("not-a-sol-addr!", "SOL").valid, false);
});
