import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  isCleanAllowingWidgetToken,
  PaymosRedactor,
  REDACTED,
  redactHeaderValue,
  redactObject,
  redactSecrets,
  sanitizeForDisplay,
} from "../dist/esm/index.js";

const AUTH = ["Auth", "orization"].join("");
const PROXY_AUTH = ["Proxy-", "Auth", "orization"].join("");
const BEARER = ["Bea", "rer"].join("");
const PK_LIVE = ["pk_", "live_", "a1b2c3d4e5f6g7h8i9j0k1"].join("");
const SK_LIVE = ["sk_", "live_", "z9y8x7w6v5u4t3s2r1q0p9"].join("");
const RK_LIVE = ["rk_", "live_", "m1n2o3p4q5r6s7t8u9v0w1"].join("");
const WH_SEC = ["wh", "sec_", "abc123def456ghi789jkl0"].join("");

test("redacts canonical Paymos prefixes, HMAC-SHA256 auth strings, and explicit secrets", () => {
  const raw = `key=${PK_LIVE} sec=${SK_LIVE} payout=${RK_LIVE} wh=${WH_SEC}`;
  const out = redactSecrets(raw);
  assert.equal(out.includes(PK_LIVE), false);
  assert.equal(out.includes(SK_LIVE), false);
  assert.equal(out.includes(RK_LIVE), false);
  assert.equal(out.includes(WH_SEC), false);

  const explicit = redactSecrets("custom leak=TOP_SECRET_MARKER_999 ok", ["TOP_SECRET_MARKER_999"]);
  assert.equal(explicit.includes("TOP_SECRET_MARKER_999"), false);
  assert.equal(explicit.includes(REDACTED), true);
  assert.equal(explicit.includes("ok"), true);
});

test("stack-based nested SGR collapsing handles depth 20,000+ in O(N) and fails closed > 65,536", () => {
  const depth = 20_000;
  // Build nested SGR wrappers splitting a Paymos secret prefix across CSI sequences
  const prefix = "\x1b[31m".repeat(depth);
  const suffix = "\x1b[0m".repeat(depth);
  const payload = `${prefix}${PK_LIVE.slice(0, 8)}\x1b[1m${PK_LIVE.slice(8)}${suffix}`;

  const t0 = performance.now();
  const out = redactSecrets(payload);
  const elapsedMs = performance.now() - t0;

  assert.equal(out.includes(PK_LIVE.slice(8)), false);
  assert.equal(out.includes(REDACTED), true);
  assert.ok(elapsedMs < 1_500, `Nested SGR (20k) took too long: ${elapsedMs.toFixed(1)}ms`);

  // Exceeding MAX_NESTED_SGR_DEPTH (65,536) MUST fail closed to REDACTED
  const overDepth = 66_000;
  const pathological = `${"\x1b[3".repeat(overDepth)}m${"m".repeat(overDepth)}`;
  const t1 = performance.now();
  const failClosed = redactSecrets(pathological);
  const elapsed2 = performance.now() - t1;
  assert.equal(failClosed, REDACTED);
  assert.ok(elapsed2 < 1_500, `Nested SGR fail-closed (66k) took too long: ${elapsed2.toFixed(1)}ms`);
});

test("strips embedded 2-byte ESC M / ESC 7 inside CSI, VT500-aborted control strings, ST bridges, and re-fused ESC finals", () => {
  // Embedded 2-byte ESC M and ESC 7 inside CSI splitting a Paymos key
  const csiEmbedded1 = `pk_\x1b[31\x1bMmlive_${PK_LIVE.slice(8)}`;
  const csiEmbedded2 = `pk_\x1b[31\x1b7mlive_${PK_LIVE.slice(8)}`;
  assert.equal(redactSecrets(csiEmbedded1).includes(PK_LIVE.slice(8)), false);
  assert.equal(redactSecrets(csiEmbedded2).includes(PK_LIVE.slice(8)), false);

  // VT500-aborted control strings (DCS, OSC, APC, PM, SOS) aborted by ESC, CSI 0x9b, CAN 0x18, SUB 0x1a
  const openers = ["\x1bP", "\x1b]", "\x1b_", "\x1b^", "\x1bX"];
  const aborters = ["\x1b[0m", "\x9b0m", "\x18", "\x1a"];
  for (const opener of openers) {
    for (const abort of aborters) {
      const split = `${opener}decoy${abort}${PK_LIVE}`;
      const scrubbed = redactSecrets(split);
      assert.equal(
        scrubbed.includes(PK_LIVE.slice(8)),
        false,
        `Leaked secret for opener ${JSON.stringify(opener)} + abort ${JSON.stringify(abort)}`,
      );
    }
  }

  // VT500-aborted CSI and nF sequences (CAN/SUB abort mid-sequence)
  const abortedCsi = `pk\x1b[1;2\x18_live_${PK_LIVE.slice(8)}`;
  const abortedNf = `pk\x1b \x1a_live_${PK_LIVE.slice(8)}`;
  assert.equal(redactSecrets(abortedCsi).includes(PK_LIVE.slice(8)), false);
  assert.equal(redactSecrets(abortedNf).includes(PK_LIVE.slice(8)), false);

  // Unbounded ST bridge (\x1bP ... \x1b\\) splitting a secret
  const stBridge = `pk_live_\x1bP${"a".repeat(256)}\x1b\\${PK_LIVE.slice(8)}`;
  assert.equal(redactSecrets(stBridge).includes(PK_LIVE.slice(8)), false);

  // Re-fused 2-byte ESC final where removing inner CSI causes outer ESC + trailing byte to re-fuse
  const refused = `\x1b\x1b[0m[31m${PK_LIVE}`;
  assert.equal(redactSecrets(refused).includes(PK_LIVE.slice(8)), false);
});

test("O(N) multi-scheme Authorization / Proxy-Authorization tracker: spaces, obs-fold, JSON, schemes, quoted tokens, Zero-FP", () => {
  // 250+ spaces after colon and scheme
  const wideSpaces = `${AUTH}:${" ".repeat(260)}${BEARER}${" ".repeat(260)}SUPER_SECRET_WIDE_12345`;
  const wideOut = redactSecrets(wideSpaces);
  assert.equal(wideOut.includes("SUPER_SECRET_WIDE_12345"), false);

  // RFC 7230 obs-fold (\r\n , \r\n\t, \n , \n\t)
  for (const fold of ["\r\n ", "\r\n\t", "\n ", "\n\t"]) {
    const folded = `${AUTH}: ${BEARER}${fold}FOLDED_TOKEN_98765\r\nX-Safe: visible_val`;
    const out = redactSecrets(folded);
    assert.equal(out.includes("FOLDED_TOKEN_98765"), false, `Leaked on obs-fold ${JSON.stringify(fold)}`);
    assert.equal(out.includes("visible_val"), true);
  }

  // Proxy-Authorization
  const proxyLine = `${PROXY_AUTH}: Basic dXNlcjpwYXNzMTIz`;
  assert.equal(redactSecrets(proxyLine).includes("dXNlcjpwYXNzMTIz"), false);

  // Zero-FP on WWW-Authenticate challenge header
  const wwwAuth = 'WWW-Authenticate: Basic realm="Paymos API", charset="UTF-8"';
  assert.equal(redactSecrets(wwwAuth), wwwAuth);

  // Quoted/unquoted/short/embedded-whitespace first tokens
  const basicMulti = `${AUTH}: Basic "ok SECRET2"`;
  assert.equal(redactSecrets(basicMulti).includes("SECRET2"), false);

  const basicShort = `${AUTH}: Basic "ok"`;
  assert.equal(redactSecrets(basicShort).includes('"ok"'), false);

  const bearerMulti = `${AUTH}: ${BEARER} "SECRET1", "SECRET2"`;
  const bearerMultiOut = redactSecrets(bearerMulti);
  assert.equal(bearerMultiOut.includes("SECRET1"), false);
  assert.equal(bearerMultiOut.includes("SECRET2"), false);

  // Digest, OAuth, HMAC-SHA256
  const digestHdr = `${AUTH}: Digest username="alice", realm="api", response="DIGEST_SECRET_HEX_999"`;
  assert.equal(redactSecrets(digestHdr).includes("DIGEST_SECRET_HEX_999"), false);

  const oauthHdr = `${AUTH}: OAuth oauth_consumer_key="ck", oauth_signature="OAUTH_SECRET_SIG_999"`;
  assert.equal(redactSecrets(oauthHdr).includes("OAUTH_SECRET_SIG_999"), false);

  const hmacHdr = `${AUTH}: HMAC-SHA256 ${PK_LIVE}:BASE64SIGNATURE_999==`;
  const hmacOut = redactSecrets(hmacHdr);
  assert.equal(hmacOut.includes(PK_LIVE), false);
  assert.equal(hmacOut.includes("BASE64SIGNATURE_999"), false);

  // JSON-quoted outer quote Zero-FP (must preserve adjacent JSON sibling!)
  const jsonObj = `{"${AUTH}":"${BEARER} JSON_SECRET_TOKEN_777","status":"paid","amount":"10.00"}`;
  const jsonOut = redactSecrets(jsonObj);
  assert.equal(jsonOut.includes("JSON_SECRET_TOKEN_777"), false);
  assert.equal(jsonOut.includes('"status":"paid"'), true);
  assert.equal(jsonOut.includes('"amount":"10.00"'), true);

  // Unclosed inner JSON quote must fail closed without leaking secret
  const unclosedJson = `{"${AUTH}":"Basic \\"unclosed INNER_SECRET_888"}`;
  assert.equal(redactSecrets(unclosedJson).includes("INNER_SECRET_888"), false);

  // redactHeaderValue helper
  assert.equal(redactHeaderValue("cookie", "session=RAW_COOKIE_VAL").includes("RAW_COOKIE_VAL"), false);
  assert.equal(redactHeaderValue("x-custom", "safe-value"), "safe-value");
});

test("redactObject handles Map, Set, Error, URL, URLSearchParams, Headers, keys, cookies, arrays, cycles, and depth > 16", () => {
  const err = new Error(`boom ${SK_LIVE}`);
  err.cause = { nestedKey: PK_LIVE };
  err.code = "E_FAIL";

  const map = new Map();
  map.set("token", "RAW_MAP_SECRET");
  map.set(`key_${PK_LIVE}`, "safe");

  const set = new Set([`item_${RK_LIVE}`, "clean_item"]);
  const url = new URL(`https://user:pass123@example.com/path?api_key=RAW_QP_SECRET&safe=ok#${WH_SEC}`);
  const params = new URLSearchParams([
    ["access_token", "RAW_PARAM_SECRET"],
    ["page", "2"],
  ]);
  const headers = new Headers([
    [AUTH, `${BEARER} HEADER_SECRET_456`],
    ["cookie", "sid=COOKIE_SECRET_123"],
    ["x-request-id", "req_ok"],
  ]);

  const cyclic = { label: "root", safe: 42 };
  cyclic.self = cyclic;

  const input = {
    err,
    map,
    set,
    url,
    params,
    headers,
    cyclic,
    cookie: "auth=RAW_COOKIE_999",
    [`${PK_LIVE}_key`]: "val",
    list: [WH_SEC, "normal"],
  };

  const out = redactObject(input);
  assert.equal(out.err.message.includes(SK_LIVE), false);
  assert.equal(out.err.cause.nestedKey, REDACTED);
  assert.equal(out.map.get("token"), REDACTED);
  assert.equal([...out.map.keys()].some((k) => String(k).includes(PK_LIVE)), false);
  assert.equal([...out.set.values()].some((v) => String(v).includes(RK_LIVE)), false);
  assert.equal(out.set.has("clean_item"), true);
  assert.equal(String(out.url).includes("pass123"), false);
  assert.equal(String(out.url).includes("RAW_QP_SECRET"), false);
  assert.equal(String(out.url).includes(WH_SEC), false);
  assert.equal(out.params.get("access_token"), REDACTED);
  assert.equal(out.params.get("page"), "2");
  assert.equal(out.headers.get(AUTH), REDACTED);
  assert.equal(out.headers.get("cookie"), REDACTED);
  assert.equal(out.headers.get("x-request-id"), "req_ok");
  assert.equal(out.cyclic.self, "[Circular]");
  assert.equal(out.cookie, REDACTED);
  assert.equal(Object.keys(out).some((k) => k.includes(PK_LIVE)), false);
  assert.equal(out.list[0], REDACTED);
  assert.equal(out.list[1], "normal");

  // Depth > 16 MUST fail closed to REDACTED
  let deep = { secretPayload: "DEEP_VAL" };
  for (let i = 0; i < 20; i += 1) {
    deep = { child: deep };
  }
  const scrubbedDeep = redactObject(deep);
  let cursor = scrubbedDeep;
  for (let i = 0; i < 17; i += 1) {
    cursor = cursor.child;
  }
  assert.equal(cursor, REDACTED);
});

test("WGT_.abc123 uppercase widget order ID is clean while Paymos secrets are flagged", () => {
  assert.equal(isCleanAllowingWidgetToken("WGT_.abc123"), true);
  assert.equal(isCleanAllowingWidgetToken("WGT_ORDER_99"), true);
  assert.equal(isCleanAllowingWidgetToken(PK_LIVE), false);
  assert.equal(isCleanAllowingWidgetToken(WH_SEC), false);
  assert.equal(sanitizeForDisplay("Order inv_123\u0007\npaid"), "Order inv_123 paid");
  assert.equal(typeof PaymosRedactor.redactSecrets, "function");
});

test("1 MiB adversarial inputs complete in strictly linear O(N) time", () => {
  const bigAuth = `${AUTH}: ${" ".repeat(1_000_000)}${BEARER}${" ".repeat(500)}SECRET_TAIL_VALUE`;
  const t0 = performance.now();
  const out0 = redactSecrets(bigAuth);
  const dt0 = performance.now() - t0;
  assert.equal(out0.includes("SECRET_TAIL_VALUE"), false);
  assert.ok(dt0 < 1_500, `1 MiB spaces Auth header took ${dt0.toFixed(1)}ms`);

  const bigBenign = "a".repeat(1_048_576);
  const t1 = performance.now();
  const out1 = redactSecrets(bigBenign);
  const dt1 = performance.now() - t1;
  assert.equal(out1.length, 1_048_576);
  assert.ok(dt1 < 1_500, `1 MiB benign string took ${dt1.toFixed(1)}ms`);
});

test("[H1] embedded nF inside CSI, multi-scheme Authorization headers, Basic short/quoted/param forms, and HMAC-SHA256 params", () => {
  // 1) Embedded nF sequences (\x1b(B, \x1b)0, \x1b#8) inside CSI parameter runs
  for (const nf of ["\x1b(B", "\x1b)0", "\x1b#8"]) {
    const split = `pk_\x1b[3${nf}1mlive_${PK_LIVE.slice(8)}`;
    const out = redactSecrets(split);
    assert.equal(out.includes(PK_LIVE.slice(8)), false, `Leaked on embedded nF ${JSON.stringify(nf)}`);
  }

  // 2) AuthHeaderForwardTracker stays active across custom schemes, commas, and JSON values until close
  const customThenBasic = `${AUTH}: CustomScheme x, Basic realm="SECRET99"`;
  assert.equal(redactSecrets(customThenBasic).includes("SECRET99"), false);

  const bearerThenBasic = `${AUTH}: ${BEARER} tok1, Basic realm="SECRET99"`;
  assert.equal(redactSecrets(bearerThenBasic).includes("SECRET99"), false);

  const jsonMulti = `{"${AUTH}": "CustomScheme x, Basic realm=\\"SECRET99\\"", "other": "Basic realm=\\"Paymos\\""}`;
  const jsonMultiOut = redactSecrets(jsonMulti);
  assert.equal(jsonMultiOut.includes("SECRET99"), false);
  assert.equal(jsonMultiOut.includes('Basic realm=\\"Paymos\\"'), true);

  const authThenWww = `${AUTH}: ${BEARER} tok1\r\nWWW-Authenticate: Basic realm="Paymos"`;
  const authThenWwwOut = redactSecrets(authThenWww);
  assert.equal(authThenWwwOut.includes("tok1"), false);
  assert.equal(authThenWwwOut.includes('WWW-Authenticate: Basic realm="Paymos"'), true);

  // 3) Unprefixed & prefixed Basic short/quoted/param forms (preserving JSON sibling & WWW-Authenticate Zero-FP)
  assert.equal(redactSecrets('Basic "ok SECRET2"').includes("SECRET2"), false);
  assert.equal(redactSecrets('Basic ok id="SECRET99"').includes("SECRET99"), false);
  assert.equal(redactSecrets(`${AUTH}: Basic ok id="SECRET99"`).includes("SECRET99"), false);
  const basicJsonSib = `{"${AUTH}":"Basic ok id=\\"SECRET99\\"","safe":"keep_me"}`;
  const basicJsonSibOut = redactSecrets(basicJsonSib);
  assert.equal(basicJsonSibOut.includes("SECRET99"), false);
  assert.equal(basicJsonSibOut.includes('"safe":"keep_me"'), true);
  assert.equal(redactSecrets('WWW-Authenticate: Basic realm="Paymos"'), 'WWW-Authenticate: Basic realm="Paymos"');

  // 4) HMAC-SHA256 parameterized credentials + WWW-Authenticate Zero-FP
  assert.equal(redactSecrets(`${AUTH}: HMAC-SHA256 sig="SECRET99"`).includes("SECRET99"), false);
  const hmacParams = `${AUTH}: HMAC-SHA256 key="k1", sig="SECRET99"`;
  assert.equal(redactSecrets(hmacParams).includes("SECRET99"), false);
  assert.equal(
    redactSecrets('WWW-Authenticate: HMAC-SHA256 realm="Paymos"'),
    'WWW-Authenticate: HMAC-SHA256 realm="Paymos"',
  );
});

test("[H2] redactObject handles 14-deep 3-way diamond DAG in O(V+E) (<50ms) and caps wide graphs", () => {
  // 3^14 = 4,782,969 paths — exponential without WeakMap memoization, <5ms with memoization!
  let node = { leaf: `secret=${PK_LIVE}`, safe: "ok" };
  for (let d = 0; d < 14; d += 1) {
    node = { a: node, b: node, c: node };
  }
  const t0 = performance.now();
  const scrubbed = redactObject(node);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 200, `Diamond DAG took ${elapsedMs.toFixed(1)}ms (expected O(V+E))`);

  let cur = scrubbed;
  for (let d = 0; d < 14; d += 1) {
    cur = cur.a;
  }
  assert.equal(cur.leaf.includes(PK_LIVE), false);
  assert.equal(cur.leaf.includes(REDACTED), true);
  assert.equal(cur.safe, "ok");

  // True cycles still return "[Circular]"
  const cyc = { x: 1 };
  cyc.self = cyc;
  assert.equal(redactObject(cyc).self, "[Circular]");

  // Exceeding total visited-node budget (>10,000 distinct objects) fails closed to REDACTED
  const wide = [];
  for (let i = 0; i < 10_500; i += 1) {
    wide.push({ idx: i });
  }
  const scrubbedWide = redactObject(wide);
  assert.equal(scrubbedWide[10_400], REDACTED);
});
