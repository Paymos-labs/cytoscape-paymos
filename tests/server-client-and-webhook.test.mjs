import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import test from "node:test";

import {
  buildCanonicalQuery,
  canonicalizeQuery,
  createPaymosWebhookHandler,
  createSignedTestWebhook,
  InMemoryWebhookReplayStore,
  isPrivateOrDisallowedIp,
  normalizeApiBaseUrl,
  PaymosHttpError,
  PaymosServerClient,
  resolveAndPinHost,
} from "../dist/esm/server.js";

const PK_TEST = ["pk_", "test_", "11112222333344445555"].join("");
const SK_TEST = ["sk_", "test_", "aaaaabbbbbcccccddddd"].join("");
const RK_TEST = ["rk_", "test_", "66667777888899990000"].join("");
const SK_PAYOUT_TEST = ["sk_", "test_", "eeeeefffffggggghhhhh"].join("");
const WH_SECRET_1 = ["wh", "sec_", "primary_test_key_001"].join("");
const WH_SECRET_2 = ["wh", "sec_", "previous_test_key_002"].join("");

async function startHttpServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    port: addr.port,
    baseUrl,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

function sendRawTcpRequest(port, rawHttp, { waitMs = 150 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port });
    const chunks = [];
    let closed = false;
    socket.on("data", (d) => chunks.push(d));
    socket.on("close", () => {
      closed = true;
      resolve({ response: Buffer.concat(chunks).toString("utf8"), closed });
    });
    socket.on("error", (err) => {
      if (chunks.length > 0) {
        resolve({ response: Buffer.concat(chunks).toString("utf8"), closed: true });
      } else {
        reject(err);
      }
    });
    socket.on("connect", () => {
      socket.write(rawHttp);
      setTimeout(() => {
        if (!closed) {
          const out = Buffer.concat(chunks).toString("utf8");
          socket.destroy();
          resolve({ response: out, closed });
        }
      }, waitMs);
    });
  });
}

test("SSRF guard: IPv6 2000::/3 allowlist minus all 9 special ranges, full IPv4 denylist, zone-ID, bracketed IPv4, DNS pinning", async () => {
  // Public IPs allowed
  assert.equal(isPrivateOrDisallowedIp("1.1.1.1"), false);
  assert.equal(isPrivateOrDisallowedIp("8.8.8.8"), false);
  assert.equal(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
  assert.equal(isPrivateOrDisallowedIp("2001:4860:4860::8888"), false);

  // Disallowed IPv4
  const badIpv4 = [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "169.254.169.254",
    "192.88.99.1",
    "224.0.0.1",
    "240.0.0.1",
    "0.0.0.0",
    "192.0.2.1",
    "198.18.0.1",
  ];
  for (const ip of badIpv4) {
    assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected IPv4 ${ip} to be blocked`);
  }

  // Disallowed IPv6 (outside 2000::/3 AND all 9 special-purpose subranges inside 2000::/3)
  const badIpv6 = [
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "64:ff9b::1.1.1.1",
    "2001::1", // 2001::/32 Teredo
    "2001:2::1", // 2001:2::/48 Benchmarking
    "2001:3::1", // 2001:3::/32 AMT
    "2001:10::1", // 2001:10::/28 ORCHID
    "2001:20::1", // 2001:20::/28 ORCHIDv2
    "2001:30::1", // 2001:30::/28 Drone RID
    "2001:db8::1", // 2001:db8::/32 Documentation
    "2002::1", // 2002::/16 6to4
    "3fff::1", // 3fff::/20 Documentation
    "fe80::1%eth0", // Zone ID
    "[1.1.1.1]", // Bracketed IPv4
  ];
  for (const ip of badIpv6) {
    assert.equal(isPrivateOrDisallowedIp(ip), true, `Expected IPv6 ${ip} to be blocked`);
  }

  // Base URL validation rejects zone-ID, bracketed IPv4, private IPv4/IPv6, http non-loopback
  assert.throws(() => normalizeApiBaseUrl("https://[fe80::1%25eth0]"), RangeError);
  assert.throws(() => normalizeApiBaseUrl("https://[1.1.1.1]"), RangeError);
  assert.throws(() => normalizeApiBaseUrl("https://169.254.169.254"), RangeError);
  assert.throws(() => normalizeApiBaseUrl("http://api.paymos.io"), RangeError);

  // DNS pinning blocks DNS rebinding to private IP
  await assert.rejects(
    () =>
      resolveAndPinHost("rebind.example", {
        allowLoopbackHttp: false,
        resolveAll: async () => [{ address: "127.0.0.1", family: 4 }],
      }),
    /SSRF guard/i,
  );
  const pinned = await resolveAndPinHost("public.example", {
    allowLoopbackHttp: false,
    resolveAll: async () => [{ address: "1.1.1.1", family: 4 }],
  });
  assert.equal(pinned.address, "1.1.1.1");
  assert.equal(pinned.family, 4);
});

test("PaymosServerClient: combined pk_* + rk_* client, Merchant API v1 routes, validations, and fetchGraphSnapshot()", async () => {
  const seenRequests = [];

  const srv = await startHttpServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const urlObj = new URL(req.url, "http://127.0.0.1");
      seenRequests.push({
        method: req.method,
        path: urlObj.pathname,
        search: urlObj.search,
        auth: req.headers.authorization,
        ts: req.headers["x-request-timestamp"],
        body: bodyStr,
      });

      const send = (status, obj) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "GET" && urlObj.pathname === "/v1/time") {
        return send(200, { server_time: 1700000000 });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/balances") {
        return send(200, [
          { currency: "USDT", available: "500.00", pending: "10.00" },
          { currency: "XAUT", available: "0.500000", pending: "0.000000" },
        ]);
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/invoices") {
        return send(201, {
          invoice_id: "inv_srv_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_srv_1",
          order: {
            external_id: "WGT_.abc123",
            amount: "10.00",
            currency: "USD",
          },
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/invoices") {
        return send(200, {
          items: [
            {
              invoice_id: "inv_srv_1",
              project_id: "prj_1",
              client_id: "cli_1",
              network: "TRC20",
              status: "paid",
              is_final: true,
              is_test: true,
              amount: "50.00",
              currency: "USDT",
              created_at: 1700000000,
              updated_at: 1700000100,
            },
          ],
          next_cursor: null,
        });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/payment-channels") {
        return send(201, {
          id: "pch_prov_1",
          project_id: "prj_1",
          external_id: "ext_prov",
          status: "provisioning",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: true,
          applied_fee_percent: 0.5,
          customer_fee_percent: 0,
          networks: [{ network: "TRC20", status: "provisioning", tokens: [{ symbol: "USDT" }] }],
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/payment-channels") {
        return send(200, {
          items: [
            {
              id: "pch_prov_1",
              project_id: "prj_1",
              external_id: "ext_prov",
              status: "provisioning",
              is_accepting_payments: false,
              is_fully_provisioned: false,
              is_test: true,
              applied_fee_percent: 0.5,
              customer_fee_percent: 0,
              networks: [],
              created_at: 1700000000,
              updated_at: 1700000000,
            },
          ],
          next_cursor: null,
        });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/payment-channel-deposits") {
        return send(200, {
          items: [
            {
              id: "pcd_1",
              payment_channel_id: "pch_prov_1",
              project_id: "prj_1",
              status: "confirmed",
              is_test: true,
              currency: "USDT",
              network: "TRC20",
              gross: "12.50",
            },
          ],
          next_cursor: "cur_page_2",
          blocked: { deposit_id: "pcd_blk_1", reason: "aml_review" },
        });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/refunds") {
        return send(200, {
          items: [
            {
              withdrawal_id: "wdr_ref_1",
              invoice_id: "inv_srv_1",
              project_id: "prj_1",
              mode: "full",
              external_order_id: "ref_order_1",
              status: "completed",
              is_final: true,
              is_test: true,
              amount: "50.00",
              currency: "USDT",
              network: "TRC20",
              first_sender: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
              type: "refund",
              created_at: 1700000200,
            },
          ],
          next_cursor: null,
        });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/withdrawals") {
        return send(200, {
          items: [
            {
              withdrawal_id: "wdr_1",
              external_order_id: "out_1",
              status: "completed",
              is_final: true,
              is_test: true,
              amount: "10.00",
              currency: "USDT",
              network: "TRC20",
              destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
              created_at: 1700000300,
            },
          ],
          next_cursor: null,
        });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/withdrawals") {
        return send(201, {
          withdrawal_id: "wdr_new",
          external_order_id: "wdr_ord_1",
          status: "created",
          is_final: false,
          is_test: true,
          amount: "15.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
          created_at: 1700000400,
        });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/sandbox/payment-channels/pch_prov_1/simulate-deposit") {
        return send(200, {
          id: "pcd_sim_1",
          payment_channel_id: "pch_prov_1",
          project_id: "prj_1",
          status: "confirmed",
          is_test: true,
          currency: "USDT",
          network: "TRC20",
          gross: "5.00",
        });
      }
      return send(404, { type: "about:blank", title: "Not Found", status: 404, code: "not_found" });
    });
  });

  try {
    const client = new PaymosServerClient({
      apiKey: PK_TEST,
      apiSecret: SK_TEST,
      payoutApiKey: RK_TEST,
      payoutApiSecret: SK_PAYOUT_TEST,
      baseUrl: srv.baseUrl,
      allowLoopbackHttp: true,
      defaultProjectId: "prj_1",
      nowSeconds: () => 1700000000,
    });

    // 1. GET /v1/time is UNSIGNED
    const timeRes = await client.getTime();
    assert.equal(timeRes.server_time, 1700000000);
    assert.equal(seenRequests.at(-1).auth, undefined);

    // 2. GET /v1/balances uses Payout (rk_*) key ONLY & returns top-level array
    const balances = await client.getBalances();
    assert.equal(balances.length, 2);
    assert.ok(seenRequests.at(-1).auth.includes(RK_TEST));

    // Payment-only client MUST refuse getBalances
    const paymentOnly = new PaymosServerClient({
      apiKey: PK_TEST,
      apiSecret: SK_TEST,
      baseUrl: srv.baseUrl,
      allowLoopbackHttp: true,
    });
    await assert.rejects(() => paymentOnly.getBalances(), RangeError);

    // 3. POST /v1/invoices: WGT_.abc123 valid, lowercase wgt_ banned, fiat+network banned, "0.00" unit_amount valid
    const inv = await client.createInvoice({
      amount: "10.00",
      currency: "USD",
      external_order_id: "WGT_.abc123",
      customer_fee_percent: 50,
      products: [{ title: "Promo", unit_amount: "0.00", quantity: 2_147_483_647 }],
    });
    assert.equal(inv.invoice_id, "inv_srv_1");

    await assert.rejects(
      () =>
        client.createInvoice({
          amount: "10.00",
          currency: "USD",
          external_order_id: "wgt_lowercase_forbidden",
        }),
      RangeError,
    );
    await assert.rejects(
      () =>
        client.createInvoice({
          amount: "10.00",
          currency: "USD",
          network: "TRC20",
          external_order_id: "ord_fiat_net",
        }),
      RangeError,
    );

    // 4. GET /v1/invoices preserves optional top-level client_id & network
    const listInv = await client.listInvoices({ created_from: 0, created_to: 253_402_300_799 });
    assert.equal(listInv.items[0].client_id, "cli_1");
    assert.equal(listInv.items[0].network, "TRC20");

    // 5. POST /v1/payment-channels provisioning preserves omitted address/minimum_deposit
    const provCh = await client.createPaymentChannel({ external_id: "ext_prov" });
    assert.equal(provCh.status, "provisioning");
    assert.equal(provCh.networks[0].address, undefined);

    // 6. GET /v1/payment-channel-deposits re-sends confirmed_from on page 2+ & rejects mismatch
    const depPage1 = await client.listPaymentChannelDeposits({ confirmed_from: 1700000000, limit: 10 });
    assert.equal(depPage1.next_cursor, "cur_page_2");
    assert.equal(depPage1.blocked?.deposit_id, "pcd_blk_1");
    await client.listPaymentChannelDeposits({ cursor: depPage1.next_cursor });
    assert.ok(seenRequests.at(-1).search.includes("confirmed_from=1700000000"));
    await assert.rejects(
      () =>
        client.listPaymentChannelDeposits({
          cursor: depPage1.next_cursor,
          confirmed_from: 1700009999,
        }),
      RangeError,
    );

    // 7. POST /v1/withdrawals validates TRON Base58Check & rejects NEAR/SUI
    const wdr = await client.createWithdrawal({
      external_order_id: "wdr_ord_1",
      currency: "USDT",
      network: "TRC20",
      amount: "15.00",
      destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
    });
    assert.equal(wdr.withdrawal_id, "wdr_new");
    await assert.rejects(
      () =>
        client.createWithdrawal({
          external_order_id: "wdr_bad_tron",
          currency: "USDT",
          network: "TRC20",
          amount: "15.00",
          destination_address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeK",
        }),
      RangeError,
    );

    // 8. Sandbox simulate deposit (pk_test_*)
    const simDep = await client.simulateSandboxPaymentChannelDeposit("pch_prov_1", {
      amount: "5.00",
      currency: "USDT",
      network: "TRC20",
      stage: "confirmed",
    });
    assert.equal(simDep.id, "pcd_sim_1");

    // 9. fetchGraphSnapshot aggregates all 5 entity collections cleanly
    const snap = await client.fetchGraphSnapshot({ projectId: "prj_1", limit: 25 });
    assert.equal(snap.invoices.length, 1);
    assert.equal(snap.paymentChannels.length, 1);
    assert.equal(snap.channelDeposits.length, 1);
    assert.equal(snap.refunds.length, 1);
    assert.equal(snap.withdrawals.length, 1);
  } finally {
    await srv.close();
  }
});

test("PaymosServerClient rejects 3xx redirects, enforces >1 MiB cap, and enforces Slowloris wall-clock deadline", async () => {
  const srv = await startHttpServer((req, res) => {
    if (req.url === "/v1/time") {
      res.writeHead(302, { Location: "https://evil.example/steal" });
      res.end();
      return;
    }
    if (req.url === "/v1/invoices/inv_big") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("x".repeat(2048));
      return;
    }
    if (req.url === "/v1/invoices/inv_slow") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write('{"partial":');
      // Never finishes -> triggers wall-clock Slowloris deadline
    }
  });

  try {
    const client = new PaymosServerClient({
      apiKey: PK_TEST,
      apiSecret: SK_TEST,
      baseUrl: srv.baseUrl,
      allowLoopbackHttp: true,
      timeoutMs: 120,
      maxResponseBytes: 1024,
    });

    await assert.rejects(
      () => client.getTime(),
      (err) => err instanceof PaymosHttpError && err.code === "upstream_redirect_forbidden",
    );
    await assert.rejects(
      () => client.getInvoice("inv_big"),
      (err) => err instanceof PaymosHttpError && err.code === "response_too_large",
    );
    await assert.rejects(
      () => client.getInvoice("inv_slow"),
      (err) => err instanceof PaymosHttpError && err.code === "upstream_timeout",
    );
  } finally {
    await srv.close();
  }
});

test("InMemoryWebhookReplayStore min-heap evicts expired entries before capacity check and fails closed (overloaded/saturated) on unexpired capacity", () => {
  let now = 1_000_000;
  const store = new InMemoryWebhookReplayStore({
    maxEntries: 2,
    ttlMs: 10_000,
    inFlightTtlMs: 2_000,
    clock: () => now,
  });

  const a1 = store.tryAcquire("test:evt_1");
  assert.equal(a1.status, "acquired");
  assert.equal(store.markProcessed("test:evt_1", a1.leaseToken), true);

  const a2 = store.tryAcquire("test:evt_2");
  assert.equal(a2.status, "acquired");
  // Wrong leaseToken must NOT mark processed
  assert.equal(store.markProcessed("test:evt_2", "0".repeat(32)), false);

  // Full of unexpired entries -> MUST fail closed (overloaded), NEVER evict unexpired entries!
  assert.equal(store.tryAcquire("test:evt_3").status, "overloaded");
  assert.equal(store.begin("test:evt_3").status, "saturated");
  // Existing entries still protected
  assert.equal(store.tryAcquire("test:evt_1").status, "processed");
  assert.equal(store.tryAcquire("test:evt_2").status, "in_flight");

  // Advance clock past inFlightTtlMs (2_000ms): evt_2 expires while evt_1 (10_000ms) remains!
  now += 2_500;
  const a3 = store.tryAcquire("test:evt_3");
  assert.equal(a3.status, "acquired");
  assert.equal(store.tryAcquire("test:evt_1").status, "processed");
});

test("createPaymosWebhookHandler: Node http + Web Fetch, 405->413->415 before body, Connection: close + req destroy in res.end cb, Slowloris 408, dual-secret, 503 saturated", async () => {
  const receivedEvents = [];
  const replayStore = new InMemoryWebhookReplayStore({ maxEntries: 2 });

  const handler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: WH_SECRET_1,
    previousWebhookSecret: WH_SECRET_2,
    replayStore,
    maxBodyBytes: 4096,
    bodyReadTimeoutMs: 120,
    nowSeconds: () => 1700000000,
    onWebhookEvent: async (ev) => {
      receivedEvents.push(ev);
    },
  });

  const srv = await startHttpServer((req, res) => {
    void handler.handleNodeRequest(req, res);
  });

  try {
    // 1. 405 before 413 before 415 before body read + Connection: close
    const r405 = await sendRawTcpRequest(
      srv.port,
      "GET /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\nContent-Type: text/plain\r\n\r\n",
    );
    assert.ok(r405.response.startsWith("HTTP/1.1 405"));
    assert.match(r405.response, /connection:\s*close/i);
    assert.match(r405.response, /allow:\s*POST/i);
    assert.equal(r405.closed, true);

    // 2. 413 declared Content-Length BEFORE 415 Content-Type + Connection: close
    const r413 = await sendRawTcpRequest(
      srv.port,
      "POST /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\nContent-Type: text/plain\r\n\r\n",
    );
    assert.ok(r413.response.startsWith("HTTP/1.1 413"));
    assert.match(r413.response, /connection:\s*close/i);
    assert.equal(r413.closed, true);

    // 3. 415 unsupported Content-Type before body read + Connection: close
    const r415 = await sendRawTcpRequest(
      srv.port,
      'POST /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\n{}',
    );
    assert.ok(r415.response.startsWith("HTTP/1.1 415"));
    assert.match(r415.response, /connection:\s*close/i);
    assert.equal(r415.closed, true);

    // 4. Slowloris 408 timeout emits Connection: close and cleanly closes socket
    const r408 = await sendRawTcpRequest(
      srv.port,
      "POST /webhooks/paymos HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\nContent-Type: application/json\r\n\r\n{",
      { waitMs: 350 },
    );
    assert.ok(r408.response.startsWith("HTTP/1.1 408"));
    assert.match(r408.response, /connection:\s*close/i);
    assert.equal(r408.closed, true);

    // 5. Valid signed webhook (primary secret) via Node http -> 200
    const fix1 = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_node_1",
      eventType: "invoice.paid",
      timestamp: 1700000000,
    });
    const res1 = await fetch(`${srv.baseUrl}/webhooks/paymos`, {
      method: "POST",
      headers: fix1.headers,
      body: fix1.rawBody,
    });
    assert.equal(res1.status, 200);
    assert.equal(receivedEvents.length, 1);

    // 6. Replay of same event_id -> 409 application/problem+json
    const resReplay = await fetch(`${srv.baseUrl}/webhooks/paymos`, {
      method: "POST",
      headers: fix1.headers,
      body: fix1.rawBody,
    });
    assert.equal(resReplay.status, 409);
    assert.match(resReplay.headers.get("content-type") ?? "", /application\/problem\+json/i);

    // 7. Dual-secret rotation via Web Fetch Request/Response using previousWebhookSecret -> 200
    const fix2 = createSignedTestWebhook({
      secret: WH_SECRET_2,
      eventId: "evt_web_2",
      eventType: "invoice.paid_late",
      timestamp: 1700000000,
      data: {
        invoice_id: "inv_late_web",
        status: "expired",
        is_final: true,
        expires_at: 1699999000,
        paid_late_at: 1700000000,
      },
    });
    const webRes2 = await handler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: fix2.headers,
        body: fix2.rawBody,
      }),
    );
    assert.equal(webRes2.status, 200);
    assert.equal(receivedEvents.length, 2);

    // 8. 3rd distinct unexpired event overflows maxEntries=2 -> 503 Service Unavailable
    const fix3 = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_web_3",
      eventType: "invoice.confirming",
      timestamp: 1700000000,
    });
    const webRes3 = await handler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: fix3.headers,
        body: fix3.rawBody,
      }),
    );
    assert.equal(webRes3.status, 503);

    // 9. Contradictory event_type vs data.status -> 400
    const badStatusBody = JSON.stringify({
      event_id: "evt_bad_status",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_x", status: "expired", is_test: true },
    });
    const badFixture = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_bad_helper",
      timestamp: 1700000000,
    });
    // Sign badStatusBody properly via Node crypto so signature passes and status-mismatch triggers 400
    const { createHmac } = await import("node:crypto");
    const mac = createHmac("sha256", WH_SECRET_1)
      .update(`1700000000.${badStatusBody}`, "utf8")
      .digest("hex");
    const badStatusRes = await handler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Webhook-Signature": `t=1700000000,v1=${mac}`,
        },
        body: badStatusBody,
      }),
    );
    assert.equal(badStatusRes.status, 400);
    const badProblem = await badStatusRes.json();
    assert.equal(badProblem.code, "event_status_mismatch");
    assert.ok(badFixture.signatureHeader.includes("t=1700000000"));
  } finally {
    await srv.close();
  }
});

test("[H5][H6][H7][M3][M4] Round-1 server regressions: preflight 405->413->415->400, path %ZZ/%00, is_final, 503 throwing hook, nowSeconds clock, canonical withdrawal.processing, and widget query filters", async () => {
  const { createHmac } = await import("node:crypto");
  const signBody = (body, ts = 1700000000) => {
    const mac = createHmac("sha256", WH_SECRET_1).update(`${ts}.${body}`, "utf8").digest("hex");
    return { "Content-Type": "application/json", "X-Webhook-Signature": `t=${ts},v1=${mac}` };
  };

  // [H7] Query signer permits clean widget IDs on external_order_id & external_id, blocks smuggling!
  for (const cleanId of ["WGT_.abc123", "order-wgt_123", "wgt_123"]) {
    const q1 = buildCanonicalQuery({ external_order_id: cleanId });
    assert.ok(q1.startsWith("?external_order_id="));
    assert.equal(canonicalizeQuery(q1), q1);

    const q2 = buildCanonicalQuery({ external_id: cleanId });
    assert.ok(q2.startsWith("?external_id="));
    assert.equal(canonicalizeQuery(q2), q2);
  }
  const smuggled = `wgt_foo%20${["sk_", "live_", "SECRET99"].join("")}`;
  assert.throws(() => canonicalizeQuery(`?external_order_id=${smuggled}`), RangeError);
  assert.throws(
    () => buildCanonicalQuery({ external_order_id: `wgt_foo ${["sk_", "live_", "SECRET99"].join("")}` }),
    RangeError,
  );
  // Non-external-ID query keys still reject wgt_* prefixes
  assert.throws(() => buildCanonicalQuery({ cursor: "wgt_123" }), RangeError);

  // [H6] Forward nowSeconds to default InMemoryWebhookReplayStore + pass nowSec to complete + 503 on throwing hook
  let fakeNow = 1700000000;
  let shouldThrow = true;
  const completeTimestamps = [];
  const baseStore = new InMemoryWebhookReplayStore({ maxEntries: 16, clock: () => fakeNow * 1_000 });
  const spyStore = {
    tryStart: (k, nowSec) => baseStore.tryStart(k, nowSec),
    tryAcquire: (k, nowSec) => baseStore.tryAcquire(k, nowSec),
    markProcessed: (k, tok, nowSec) => baseStore.markProcessed(k, tok, nowSec),
    complete: (k, tok, nowSec) => {
      completeTimestamps.push(nowSec);
      return baseStore.complete(k, tok, nowSec);
    },
    release: (k, tok, nowSec) => baseStore.release(k, tok, nowSec),
  };

  const handler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: WH_SECRET_1,
    replayStore: spyStore,
    maxBodyBytes: 4096,
    nowSeconds: () => fakeNow,
    onWebhookEvent: async () => {
      if (shouldThrow) throw new Error(`internal db error ${PK_TEST}`);
    },
  });

  // Also test default replayStore inherits nowSeconds clock (expiry advances with fakeNow!)
  const defaultStoreHandler = createPaymosWebhookHandler({
    environment: "test",
    webhookSecret: WH_SECRET_1,
    nowSeconds: () => fakeNow,
  });

  const srv = await startHttpServer((req, res) => {
    void handler.handleNodeRequest(req, res);
  });

  try {
    // [H5] Exact order: 405 -> 413 -> 415 -> 400 (with %ZZ & %00..%1f/%7f on path & query) + immediate TCP close
    const t405 = performance.now();
    const r405 = await sendRawTcpRequest(
      srv.port,
      "GET /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\nContent-Type: text/plain\r\n\r\n",
    );
    assert.ok(r405.response.startsWith("HTTP/1.1 405"));
    assert.equal(r405.closed, true);
    assert.ok(performance.now() - t405 < 100);

    const r413 = await sendRawTcpRequest(
      srv.port,
      "POST /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\nContent-Type: text/plain\r\n\r\n",
    );
    assert.ok(r413.response.startsWith("HTTP/1.1 413"));
    assert.equal(r413.closed, true);

    const r415 = await sendRawTcpRequest(
      srv.port,
      "POST /webhooks/paymos%ZZ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\n{}",
    );
    assert.ok(r415.response.startsWith("HTTP/1.1 415"));
    assert.equal(r415.closed, true);

    for (const badPath of [
      "/webhooks/paymos%ZZ",
      "/webhooks/paymos%00",
      "/webhooks/paymos%0a",
      "/webhooks/paymos%7f",
      "/webhooks/paymos?x=%1f",
    ]) {
      const r400 = await sendRawTcpRequest(
        srv.port,
        `POST ${badPath} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}`,
      );
      assert.ok(r400.response.startsWith("HTTP/1.1 400"), `Expected 400 for ${badPath}`);
      assert.match(r400.response, /connection:\s*close/i);
      assert.equal(r400.closed, true);
    }

    // [H6] Throwing onWebhookEvent returns 503 + Retry-After: 5, never leaks error message, and releases lease!
    const validFix = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_throw_retry_1",
      eventType: "invoice.paid",
      timestamp: fakeNow,
    });
    const res503 = await handler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: validFix.headers,
        body: validFix.rawBody,
      }),
    );
    assert.equal(res503.status, 503);
    assert.equal(res503.headers.get("retry-after"), "5");
    const errText = await res503.text();
    assert.equal(errText.includes(PK_TEST), false);
    assert.equal(errText.includes("internal db error"), false);

    // Retry after hook recovers succeeds (200) and passes nowSec to replayStore.complete!
    shouldThrow = false;
    const res200 = await handler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: validFix.headers,
        body: validFix.rawBody,
      }),
    );
    assert.equal(res200.status, 200);
    assert.deepEqual(completeTimestamps, [1700000000]);

    // [H6] Default replayStore uses forwarded nowSeconds clock: after >24h advance, same event_id expires & is accepted again
    const clockFix = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_clock_1",
      eventType: "invoice.paid",
      timestamp: fakeNow,
    });
    const c1 = await defaultStoreHandler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: clockFix.headers,
        body: clockFix.rawBody,
      }),
    );
    assert.equal(c1.status, 200);
    const cDup = await defaultStoreHandler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: clockFix.headers,
        body: clockFix.rawBody,
      }),
    );
    assert.equal(cDup.status, 409);
    fakeNow += 86_405; // > 24h TTL
    const clockFixLater = createSignedTestWebhook({
      secret: WH_SECRET_1,
      eventId: "evt_clock_1",
      eventType: "invoice.paid",
      timestamp: fakeNow,
    });
    const cExpired = await defaultStoreHandler.handleWebRequest(
      new Request("https://merchant.example/webhooks/paymos", {
        method: "POST",
        headers: clockFixLater.headers,
        body: clockFixLater.rawBody,
      }),
    );
    assert.equal(cExpired.status, 200);

    // [M3][M4][H6] Strict is_final on invoice.paid_late, withdrawal.*, payment_channel.deposit.* & canonical withdrawal.processing
    const invalidPayloads = [
      // M3: omitted is_final on invoice.paid_late
      {
        event_id: "evt_m3_omit",
        event_type: "invoice.paid_late",
        version: 1,
        occurred_at: fakeNow,
        data: { invoice_id: "inv_1", status: "expired", is_test: true, paid_late_at: fakeNow },
      },
      // M4: non-canonical withdrawal.processing status "processing"
      {
        event_id: "evt_m4_proc",
        event_type: "withdrawal.processing",
        version: 1,
        occurred_at: fakeNow,
        data: { withdrawal_id: "wdr_1", status: "processing", is_final: false, is_test: true },
      },
      // H6: withdrawal.completed with is_final: false
      {
        event_id: "evt_h6_wdr_done",
        event_type: "withdrawal.completed",
        version: 1,
        occurred_at: fakeNow,
        data: { withdrawal_id: "wdr_1", status: "completed", is_final: false, is_test: true },
      },
      // H6: withdrawal.created with is_final: true
      {
        event_id: "evt_h6_wdr_cr",
        event_type: "withdrawal.created",
        version: 1,
        occurred_at: fakeNow,
        data: { withdrawal_id: "wdr_1", status: "created", is_final: true, is_test: true },
      },
      // H6: payment_channel.deposit.confirmed with is_final: false
      {
        event_id: "evt_h6_dep_ok",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        occurred_at: fakeNow,
        data: { id: "pcd_1", status: "confirmed", is_final: false, is_test: true },
      },
      // H6: payment_channel.deposit.confirming with is_final: true
      {
        event_id: "evt_h6_dep_cf",
        event_type: "payment_channel.deposit.confirming",
        version: 1,
        occurred_at: fakeNow,
        data: { id: "pcd_1", status: "confirming", is_final: true, is_test: true },
      },
    ];
    for (const payload of invalidPayloads) {
      const body = JSON.stringify(payload);
      const res = await defaultStoreHandler.handleWebRequest(
        new Request("https://merchant.example/webhooks/paymos", {
          method: "POST",
          headers: signBody(body, fakeNow),
          body,
        }),
      );
      assert.equal(res.status, 400, `Expected 400 for ${payload.event_id}`);
    }

    // Valid canonical withdrawal.processing statuses (pending_review, signed, cancelling) succeed
    for (const st of ["pending_review", "signed", "cancelling"]) {
      const body = JSON.stringify({
        event_id: `evt_m4_ok_${st}`,
        event_type: "withdrawal.processing",
        version: 1,
        occurred_at: fakeNow,
        data: { withdrawal_id: "wdr_1", status: st, is_final: false, is_test: true },
      });
      const res = await defaultStoreHandler.handleWebRequest(
        new Request("https://merchant.example/webhooks/paymos", {
          method: "POST",
          headers: signBody(body, fakeNow),
          body,
        }),
      );
      assert.equal(res.status, 200, `Expected 200 for canonical withdrawal.processing status ${st}`);
    }
  } finally {
    await srv.close();
  }
});
