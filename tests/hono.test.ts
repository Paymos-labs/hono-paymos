import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  buildWebhookSignatureHeader,
  canonicalizeQuery,
  computeBodyHash,
  constantTimeEqual,
  encodePathSegment,
  isAcceptedCryptoAsset,
  isValidBaseUrl,
  isValidDecimalAmount,
  isValidNonNegativeDecimalAmount,
  parseWebhookSignatureHeader,
  paymosClient,
  paymosWebhook,
  sha256Hex,
  signRequest,
  signWebhookPayload,
  verifyWebhookSignature,
} from "../src/index.js";

// Canonical vectors from plugins/sdk-conformance/contract.json
const VECTOR_POST_SIGNING = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "POST",
  path: "/v1/invoices",
  query: "",
  body: '{"amount":"10.00"}',
  bodySha256: "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
  signature: "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
};

const VECTOR_POST_EMPTY_BODY = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "POST",
  path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
  query: "",
  body: "",
  bodySha256: "",
  signature: "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
  authorization: "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
};

const VECTOR_GET_QUERY = {
  apiKey: "pk_test_key",
  apiSecret: "sk_test_secret",
  timestamp: "1700000000",
  method: "GET",
  path: "/v1/invoices",
  query: "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
  body: "",
  signature: "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
};

const VECTOR_WEBHOOK = {
  secret: "whsec_test_secret",
  timestamp: 1700000000,
  now: 1700000000,
  toleranceSeconds: 300,
  rawBody:
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
  signature: "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  header:
    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
};

const TON_WEBHOOK_FIXTURES = [
  {
    name: "invoice_raw",
    secret: "whsec_sdk_fixture",
    now: 1700000000,
    header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
    rawBody:
      '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    expectedEventId: "evt_invoice_raw",
    expectedEventType: "invoice.paid",
  },
  {
    name: "refund_friendly",
    secret: "whsec_sdk_fixture",
    now: 1700000000,
    header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
    rawBody:
      '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    expectedEventId: "evt_refund_friendly",
    expectedEventType: "withdrawal.completed",
  },
  {
    name: "channel_deposit_friendly",
    secret: "whsec_sdk_fixture",
    now: 1700000000,
    header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
    rawBody:
      '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    expectedEventId: "evt_channel_deposit_friendly",
    expectedEventType: "payment_channel.deposit.confirmed",
  },
];

async function expectProblemResponse(
  res: Response,
  expectedStatus: 400 | 401,
  expectedCode: string,
  expectedDetail: string,
  options?: { forbiddenSubstrings?: string[] },
): Promise<Record<string, unknown>> {
  expect(res.status).toBe(expectedStatus);
  expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("cache-control")).toBe("no-store");

  const rawText = await res.text();
  for (const forbidden of options?.forbiddenSubstrings ?? []) {
    expect(rawText, `response must not leak ${JSON.stringify(forbidden)}`).not.toContain(forbidden);
  }

  const body = JSON.parse(rawText) as Record<string, unknown>;
  expect("error" in body, "must not include legacy 'error' envelope key").toBe(false);
  expect(body).toEqual({
    type: `https://paymos.io/docs/errors/codes#${expectedCode}`,
    title: expectedStatus === 401 ? "Unauthorized" : "Bad Request",
    status: expectedStatus,
    detail: expectedDetail,
    code: expectedCode,
  });
  return body;
}

describe("Paymos product catalog constants", () => {
  it("lists 4 stablecoins, 1 gold-backed asset (XAUT), 13 deposit networks, and 11 withdrawal networks", () => {
    expect(PAYMOS_API_BASE_URL).toBe("https://api.paymos.io");
    expect(PAYMOS_USER_AGENT).toMatch(/^paymos-hono\/\d+\.\d+\.\d+$/);
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_ACCEPTED_ASSETS).toHaveLength(5);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("NEAR");
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("SUI");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("NEAR");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("SUI");

    expect(isAcceptedCryptoAsset("usdt")).toBe(true);
    expect(isAcceptedCryptoAsset("XAUT")).toBe(true);
    expect(isAcceptedCryptoAsset("USD")).toBe(false);
    expect(isAcceptedCryptoAsset("EUR")).toBe(false);
  });
});

describe("Web Crypto HMAC-SHA256 request signing conformance vectors", () => {
  it("matches contract.json post_signing vector verbatim", async () => {
    const hash = await sha256Hex(VECTOR_POST_SIGNING.body);
    expect(hash).toBe(VECTOR_POST_SIGNING.bodySha256);

    const signed = await signRequest({
      apiKey: VECTOR_POST_SIGNING.apiKey,
      apiSecret: VECTOR_POST_SIGNING.apiSecret,
      timestamp: VECTOR_POST_SIGNING.timestamp,
      method: VECTOR_POST_SIGNING.method,
      path: VECTOR_POST_SIGNING.path,
      query: VECTOR_POST_SIGNING.query,
      body: VECTOR_POST_SIGNING.body,
    });

    expect(signed.bodyHash).toBe(VECTOR_POST_SIGNING.bodySha256);
    expect(signed.signature).toBe(VECTOR_POST_SIGNING.signature);
    expect(signed.authorization).toBe(VECTOR_POST_SIGNING.authorization);
    expect(signed.headers.Authorization).toBe(VECTOR_POST_SIGNING.authorization);
    expect(signed.headers[PAYMOS_TIMESTAMP_HEADER]).toBe(VECTOR_POST_SIGNING.timestamp);
  });

  it("matches contract.json post_empty_body_signing vector (empty body hash is '' never sha256(''))", async () => {
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");

    const signed = await signRequest({
      apiKey: VECTOR_POST_EMPTY_BODY.apiKey,
      apiSecret: VECTOR_POST_EMPTY_BODY.apiSecret,
      timestamp: VECTOR_POST_EMPTY_BODY.timestamp,
      method: VECTOR_POST_EMPTY_BODY.method,
      path: VECTOR_POST_EMPTY_BODY.path,
      query: VECTOR_POST_EMPTY_BODY.query,
      body: VECTOR_POST_EMPTY_BODY.body,
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe(VECTOR_POST_EMPTY_BODY.signature);
    expect(signed.authorization).toBe(VECTOR_POST_EMPTY_BODY.authorization);
  });

  it("matches contract.json get_query_signing vector with sorted RFC 3986 query", async () => {
    const canonical = canonicalizeQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonical).toBe(VECTOR_GET_QUERY.query);

    const fromSearchParams = canonicalizeQuery(
      new URLSearchParams([
        ["status", "paid_over"],
        ["project_id", "prj/a"],
        ["limit", "50"],
        ["status", "paid"],
      ]),
    );
    expect(fromSearchParams).toBe(VECTOR_GET_QUERY.query);

    const signed = await signRequest({
      apiKey: VECTOR_GET_QUERY.apiKey,
      apiSecret: VECTOR_GET_QUERY.apiSecret,
      timestamp: VECTOR_GET_QUERY.timestamp,
      method: VECTOR_GET_QUERY.method,
      path: VECTOR_GET_QUERY.path,
      query: canonical,
      body: VECTOR_GET_QUERY.body,
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe(VECTOR_GET_QUERY.signature);
    expect(signed.authorization).toBe(`HMAC-SHA256 pk_test_key:${VECTOR_GET_QUERY.signature}`);
  });
});

describe("Web Crypto webhook signature verification", () => {
  it("matches contract.json dual-v1 webhook vector verbatim", async () => {
    const computed = await signWebhookPayload(
      VECTOR_WEBHOOK.secret,
      VECTOR_WEBHOOK.timestamp,
      VECTOR_WEBHOOK.rawBody,
    );
    expect(computed).toBe(VECTOR_WEBHOOK.signature);

    const result = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
      toleranceSeconds: VECTOR_WEBHOOK.toleranceSeconds,
    });

    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.timestamp).toBe(VECTOR_WEBHOOK.timestamp);
      expect(result.matchedSignature).toBe(VECTOR_WEBHOOK.signature);
      expect(result.matchedIndex).toBe(1);
      expect(result.signatureCount).toBe(2);
      expect(result.skewSeconds).toBe(0);
    }
  });

  it("supports uppercase hex v1 signatures and binary Uint8Array raw bodies", async () => {
    const rawBytes = new TextEncoder().encode(VECTOR_WEBHOOK.rawBody);
    const header = `t=${VECTOR_WEBHOOK.timestamp},v1=${VECTOR_WEBHOOK.signature.toUpperCase()}`;
    const result = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: header,
      rawBody: rawBytes,
      nowSeconds: VECTOR_WEBHOOK.now + 300,
      toleranceSeconds: 300,
    });
    expect(result.valid).toBe(true);
  });

  it("verifies dual-v1 rotation headers created with buildWebhookSignatureHeader", async () => {
    const header = await buildWebhookSignatureHeader({
      secret: "whsec_old_secret",
      secondarySecret: "whsec_new_secret",
      timestamp: 1700000000,
      rawBody: VECTOR_WEBHOOK.rawBody,
    });

    const oldCheck = await verifyWebhookSignature({
      secret: "whsec_old_secret",
      signatureHeader: header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: 1700000000,
    });
    const newCheck = await verifyWebhookSignature({
      secret: "whsec_new_secret",
      signatureHeader: header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: 1700000000,
    });
    expect(oldCheck.valid).toBe(true);
    expect(newCheck.valid).toBe(true);
  });

  it("fails closed on empty secret, out-of-range tolerance, invalid nowSeconds, and malformed/duplicate t=", async () => {
    const emptySecret = await verifyWebhookSignature({
      secret: "   ",
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
    });
    expect(emptySecret).toMatchObject({ valid: false, reason: "empty_secret" });

    const negTolerance = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
      toleranceSeconds: -1,
    });
    expect(negTolerance).toMatchObject({ valid: false, reason: "invalid_tolerance" });

    const hugeTolerance = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
      toleranceSeconds: 86_401,
    });
    expect(hugeTolerance).toMatchObject({ valid: false, reason: "invalid_tolerance" });

    const nanNow = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: Number.NaN,
    });
    expect(nanNow).toMatchObject({ valid: false, reason: "invalid_timestamp" });

    expect(parseWebhookSignatureHeader("t=1700000000,t=1700000000,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,t=abc,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=-1700000000,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000.5,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=abc,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000")).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,v1=")).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,garbage,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    // Strict 64-hex enforcement on every v1= entry (mixed malformed + valid MUST fail closed)
    expect(parseWebhookSignatureHeader("t=1700000000,v1=nothex,v1=" + VECTOR_WEBHOOK.signature)).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,v1=" + "a".repeat(63))).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,v1=" + "a".repeat(65))).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000,v1=" + "g".repeat(64))).toBeNull();

    const mixedMalformedV1 = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: `t=${VECTOR_WEBHOOK.timestamp},v1=nothex,v1=${VECTOR_WEBHOOK.signature}`,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now,
    });
    expect(mixedMalformedV1).toMatchObject({ valid: false, reason: "malformed_header" });

    const expired = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now + 301,
      toleranceSeconds: 300,
    });
    expect(expired).toMatchObject({ valid: false, reason: "timestamp_skew" });

    const futureSkew = await verifyWebhookSignature({
      secret: VECTOR_WEBHOOK.secret,
      signatureHeader: VECTOR_WEBHOOK.header,
      rawBody: VECTOR_WEBHOOK.rawBody,
      nowSeconds: VECTOR_WEBHOOK.now - 301,
      toleranceSeconds: 300,
    });
    expect(futureSkew).toMatchObject({ valid: false, reason: "timestamp_skew" });

    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });

  it("rejects control chars, whitespace, and ':' in apiKey and CR/LF/NUL in method or path", async () => {
    for (const badKey of ["pk_test\r\nX: 1", "pk_test\nfoo", "pk_test\0foo", "pk_test:evil", "pk test", " pk_test"]) {
      await expect(
        signRequest({
          apiKey: badKey,
          apiSecret: "sk_test_secret",
          timestamp: "1700000000",
          method: "GET",
          path: "/v1/invoices",
        }),
      ).rejects.toThrow(TypeError);
    }

    for (const badMethod of ["GET\r\nX: 1", "GET\n", "GET\0", "GET POST", ""]) {
      await expect(
        signRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          timestamp: "1700000000",
          method: badMethod,
          path: "/v1/invoices",
        }),
      ).rejects.toThrow(TypeError);
    }

    for (const badPath of ["/v1/invoices\r\n", "/v1/invoices\0", "/v1/invoices?a=1", "/v1/invoices#frag", "/v1/in voices"]) {
      await expect(
        signRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          timestamp: "1700000000",
          method: "GET",
          path: badPath,
        }),
      ).rejects.toThrow(TypeError);
    }

    // Bare "?" query normalizes to empty string ""
    const signedBareQ = await signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query: "?",
    });
    const signedEmptyQ = await signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query: "",
    });
    expect(signedBareQ.signature).toBe(signedEmptyQ.signature);
  });
});

describe("Hono paymosWebhook middleware end-to-end", () => {
  it("accepts valid single-v1 and dual-v1 webhooks and populates context variables", async () => {
    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: VECTOR_WEBHOOK.secret,
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
      (c) => {
        const event = c.get("paymosWebhookEvent");
        const rawBody = c.get("paymosWebhookRawBody");
        return c.json({
          ok: true,
          event_id: event.event_id,
          event_type: event.event_type,
          raw_length: rawBody.length,
        });
      },
    );

    // Dual-v1 rotation header for sandbox whsec_test_* secret with explicit boolean data.is_test
    const sandboxBody = JSON.stringify({
      event_id: "evt_123",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: VECTOR_WEBHOOK.timestamp,
      data: { invoice_id: "inv_123", is_test: true },
    });
    const dualHeader = await buildWebhookSignatureHeader({
      secret: "whsec_test_old_secret",
      secondarySecret: VECTOR_WEBHOOK.secret,
      timestamp: VECTOR_WEBHOOK.timestamp,
      rawBody: sandboxBody,
    });
    const singleHeader = await buildWebhookSignatureHeader({
      secret: VECTOR_WEBHOOK.secret,
      timestamp: VECTOR_WEBHOOK.timestamp,
      rawBody: sandboxBody,
    });

    const dualRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: dualHeader,
      },
      body: sandboxBody,
    });
    expect(dualRes.status).toBe(200);
    expect(await dualRes.json()).toEqual({
      ok: true,
      event_id: "evt_123",
      event_type: "invoice.paid",
      raw_length: sandboxBody.length,
    });

    // Single-v1 header
    const singleRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: singleHeader,
      },
      body: sandboxBody,
    });
    expect(singleRes.status).toBe(200);
  });

  it("verifies official contract.json TON webhook fixtures end-to-end", async () => {
    const app = new Hono();
    app.post(
      "/webhooks/ton",
      paymosWebhook({
        secret: "whsec_sdk_fixture",
        nowSeconds: 1700000000,
      }),
      (c) => {
        const event = c.get("paymosWebhookEvent");
        return c.json({ event_id: event.event_id, event_type: event.event_type, data: event.data });
      },
    );

    for (const fixture of TON_WEBHOOK_FIXTURES) {
      const res = await app.request("/webhooks/ton", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: fixture.header,
        },
        body: fixture.rawBody,
      });
      expect(res.status, `TON fixture ${fixture.name} should return 200`).toBe(200);
      const body = (await res.json()) as { event_id: string; event_type: string };
      expect(body.event_id).toBe(fixture.expectedEventId);
      expect(body.event_type).toBe(fixture.expectedEventType);
    }
  });

  it("supports Cloudflare Workers style dynamic secret resolver via c.env", async () => {
    type WorkerBindings = { PAYMOS_WEBHOOK_SECRET?: string };
    const app = new Hono<{ Bindings: WorkerBindings }>();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: (c) => c.env.PAYMOS_WEBHOOK_SECRET,
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
      (c) => c.json({ received: c.get("paymosWebhookEvent").event_id }),
    );

    const workerBody = JSON.stringify({
      event_id: "evt_123",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: VECTOR_WEBHOOK.timestamp,
      data: { invoice_id: "inv_123", is_test: true },
    });
    const workerHeader = await buildWebhookSignatureHeader({
      secret: VECTOR_WEBHOOK.secret,
      timestamp: VECTOR_WEBHOOK.timestamp,
      rawBody: workerBody,
    });
    const okRes = await app.request(
      "/webhooks/paymos",
      {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: workerHeader },
        body: workerBody,
      },
      { PAYMOS_WEBHOOK_SECRET: VECTOR_WEBHOOK.secret },
    );
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual({ received: "evt_123" });

    // Missing binding fails closed with HTTP 401 RFC 9457 ProblemDetails masked as invalid_signature
    const missingSecretRes = await app.request(
      "/webhooks/paymos",
      {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
        body: VECTOR_WEBHOOK.rawBody,
      },
      {},
    );
    await expectProblemResponse(
      missingSecretRes,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: ["empty_secret", "not configured", VECTOR_WEBHOOK.secret] },
    );
  });

  it("returns RFC 9457 401 ProblemDetails on missing signature, tampered body, expired timestamp, missing secret, invalid tolerance, and duplicate/malformed t=", async () => {
    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: VECTOR_WEBHOOK.secret,
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
      (c) => c.json({ ok: true }),
    );

    // Missing header
    const missingHeader = await app.request("/webhooks/paymos", {
      method: "POST",
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      missingHeader,
      401,
      "missing_signature",
      "Missing webhook signature header.",
    );

    // Tampered body
    const tampered = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody.replace("inv_123", "inv_999"),
    });
    await expectProblemResponse(
      tampered,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: [VECTOR_WEBHOOK.secret, "signature_mismatch"] },
    );

    // Duplicate t=
    const dupT = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=1700000000,t=1700000000,v1=${VECTOR_WEBHOOK.signature}`,
      },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      dupT,
      401,
      "malformed_header",
      "Webhook signature header is malformed.",
    );

    // Malformed t=
    const badT = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=notanumber,v1=${VECTOR_WEBHOOK.signature}`,
      },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      badT,
      401,
      "malformed_header",
      "Webhook signature header is malformed.",
    );

    // Expired timestamp (must NOT leak server toleranceSeconds or skewSeconds)
    const expiredApp = new Hono();
    expiredApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: VECTOR_WEBHOOK.secret,
        nowSeconds: VECTOR_WEBHOOK.now + 301,
        toleranceSeconds: 300,
      }),
      (c) => c.json({ ok: true }),
    );
    const expired = await expiredApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      expired,
      401,
      "timestamp_skew",
      "Webhook timestamp is outside the allowed replay window.",
      { forbiddenSubstrings: ["301", "300"] },
    );

    // Empty secret (masked as invalid_signature)
    const unconfiguredApp = new Hono();
    unconfiguredApp.post(
      "/webhooks/paymos",
      paymosWebhook({ secret: "", nowSeconds: VECTOR_WEBHOOK.now }),
      (c) => c.json({ ok: true }),
    );
    const noSecret = await unconfiguredApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      noSecret,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: ["empty_secret", "not configured"] },
    );

    // Invalid tolerance (masked as invalid_signature so internal config never leaks)
    const badToleranceApp = new Hono();
    badToleranceApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: VECTOR_WEBHOOK.secret,
        nowSeconds: VECTOR_WEBHOOK.now,
        toleranceSeconds: 999_999,
      }),
      (c) => c.json({ ok: true }),
    );
    const badTolerance = await badToleranceApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      badTolerance,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: ["invalid_tolerance", "86400", "999999", "Replay tolerance"] },
    );

    // Throwing secret resolver (masked as invalid_signature without leaking exception message)
    const throwingSecretApp = new Hono();
    throwingSecretApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: () => {
          throw new Error("VAULT_SECRET_CANARY_9876");
        },
        nowSeconds: VECTOR_WEBHOOK.now,
      }),
      (c) => c.json({ ok: true }),
    );
    const throwingSecret = await throwingSecretApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      throwingSecret,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: ["VAULT_SECRET_CANARY_9876", "empty_secret"] },
    );
  });

  it("returns RFC 9457 400 ProblemDetails by default and preserves custom onError for all error codes", async () => {
    const secret = "whsec_test_secret";
    const ts = 1700000000;

    // 1. Default RFC 9457 400 responses (no custom onError)
    const defaultApp = new Hono();
    defaultApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret,
        nowSeconds: ts,
      }),
      (c) => c.json({ ok: true }),
    );

    const invalidJsonBody = "{invalid-json";
    const invalidJsonHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: ts,
      rawBody: invalidJsonBody,
    });
    const invalidJsonRes = await defaultApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: invalidJsonHeader },
      body: invalidJsonBody,
    });
    await expectProblemResponse(
      invalidJsonRes,
      400,
      "invalid_json",
      "Webhook body is not valid JSON.",
      { forbiddenSubstrings: ["Expected property name", "Unexpected token", "JSON at position"] },
    );

    for (const nonObjectBody of ["null", "[1,2]", '"string"', "42", "true"]) {
      const header = await buildWebhookSignatureHeader({
        secret,
        timestamp: ts,
        rawBody: nonObjectBody,
      });
      const res = await defaultApp.request("/webhooks/paymos", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: header },
        body: nonObjectBody,
      });
      await expectProblemResponse(
        res,
        400,
        "invalid_payload",
        "Webhook payload must be a valid JSON object.",
      );
    }

    // 2. Custom onError still receives the full PaymosWebhookErrorContext and custom response works cleanly
    const errorsSeen: string[] = [];
    const customApp = new Hono();
    customApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret,
        nowSeconds: ts,
        onError: (err, c) => {
          errorsSeen.push(`${err.status}:${err.code}`);
          return c.json({ rejected: err.code }, err.status);
        },
      }),
      (c) => c.json({ ok: true }),
    );

    for (const badBody of ["{invalid-json", "null", "[1,2]", '"string"', "42", "true"]) {
      const header = await buildWebhookSignatureHeader({ secret, timestamp: ts, rawBody: badBody });
      const res = await customApp.request("/webhooks/paymos", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: header },
        body: badBody,
      });
      expect(res.status, `body=${badBody} must return 400`).toBe(400);
    }

    expect(errorsSeen).toEqual([
      "400:invalid_json",
      "400:invalid_payload",
      "400:invalid_payload",
      "400:invalid_payload",
      "400:invalid_payload",
      "400:invalid_payload",
    ]);

    // Custom onError also receives internal config codes when explicitly opted in
    const customConfigErrors: string[] = [];
    const customEmptySecretApp = new Hono();
    customEmptySecretApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: "",
        nowSeconds: ts,
        onError: (err, c) => {
          customConfigErrors.push(`${err.status}:${err.code}:${err.reason ?? ""}`);
          return c.json({ custom: err.code }, err.status);
        },
      }),
      (c) => c.json({ ok: true }),
    );
    const customNoSecretRes = await customEmptySecretApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    expect(customNoSecretRes.status).toBe(401);
    expect(await customNoSecretRes.json()).toEqual({ custom: "empty_secret" });
    expect(customConfigErrors).toEqual(["401:empty_secret:empty_secret"]);
  });

  it("verifies exact raw bytes before UTF-8 decode: rejects BOM-prepended (401), accepts BOM-signed (200), blocks 0x80/U+FFFD collisions, and rejects legacy header", async () => {
    const secret = VECTOR_WEBHOOK.secret;
    const ts = VECTOR_WEBHOOK.timestamp;
    const encoder = new TextEncoder();

    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret,
        nowSeconds: ts,
      }),
      (c) =>
        c.json({
          event_id: c.get("paymosWebhookEvent").event_id,
          starts_with_bom: c.get("paymosWebhookRawBody").startsWith("\uFEFF"),
        }),
    );

    const bomPayload = JSON.stringify({
      event_id: "evt_123",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: ts,
      data: { invoice_id: "inv_123", is_test: true },
    });
    const jsonBytes = encoder.encode(bomPayload);
    const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...jsonBytes]);
    const noBomSigHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: ts,
      rawBody: jsonBytes,
    });

    // 1. BOM-prepended body using signature computed WITHOUT BOM -> MUST fail 401 ProblemDetails
    const bomPrependedRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: noBomSigHeader,
      },
      body: bomBytes,
    });
    await expectProblemResponse(
      bomPrependedRes,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
    );

    // 2. BOM-signed body (signature computed over exact BOM + JSON bytes) -> MUST succeed 200
    const bomSigHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: ts,
      rawBody: bomBytes,
    });
    const bomSignedRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: bomSigHeader,
      },
      body: bomBytes,
    });
    expect(bomSignedRes.status).toBe(200);
    expect(await bomSignedRes.json()).toEqual({
      event_id: "evt_123",
      starts_with_bom: true,
    });

    // 3. Invalid UTF-8 byte 0x80 MUST NOT collide with U+FFFD (0xEF 0xBF 0xBD)
    const replacementJson = '{"event_id":"evt_fffd","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"\uFFFD"}}';
    const replacementSig = await buildWebhookSignatureHeader({
      secret,
      timestamp: ts,
      rawBody: replacementJson,
    });
    const prefix = encoder.encode('{"event_id":"evt_fffd","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"');
    const suffix = encoder.encode('"}}');
    const invalidUtf8Bytes = new Uint8Array([...prefix, 0x80, ...suffix]);

    const collisionRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: replacementSig },
      body: invalidUtf8Bytes,
    });
    await expectProblemResponse(
      collisionRes,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
    );

    // 4. Validly signed invalid UTF-8 bytes fail closed at strict UTF-8 decode with 400 ProblemDetails
    const invalidUtf8SignedHeader = await buildWebhookSignatureHeader({
      secret,
      timestamp: ts,
      rawBody: invalidUtf8Bytes,
    });
    const invalidUtf8Res = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: invalidUtf8SignedHeader },
      body: invalidUtf8Bytes,
    });
    await expectProblemResponse(
      invalidUtf8Res,
      400,
      "invalid_utf8",
      "Webhook body is not valid UTF-8.",
    );

    // 5. Mixed malformed v1= with valid v1= fails closed 401 ProblemDetails
    const malformedV1Res = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=${ts},v1=nothex,v1=${VECTOR_WEBHOOK.signature}`,
      },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      malformedV1Res,
      401,
      "malformed_header",
      "Webhook signature header is malformed.",
    );

    // 6. Paymos never accepts x-paymos-signature header -> 401 missing_signature ProblemDetails
    const wrongHeaderRes = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        ["x-paymos-signature"]: `t=${ts},v1=${VECTOR_WEBHOOK.signature}`, // never accepted
      },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      wrongHeaderRes,
      401,
      "missing_signature",
      "Missing webhook signature header.",
    );

    // 7. Throwing nowSeconds() fails closed 401 masked as invalid_signature without leaking exception message
    const throwingClockApp = new Hono();
    throwingClockApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret,
        nowSeconds: () => {
          throw new Error("clock unavailable");
        },
      }),
      (c) => c.json({ ok: true }),
    );
    const throwingClockRes = await throwingClockApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    await expectProblemResponse(
      throwingClockRes,
      401,
      "invalid_signature",
      "Webhook signature verification failed.",
      { forbiddenSubstrings: ["clock unavailable", "invalid_timestamp", "Reference Unix timestamp"] },
    );

    // 8. Throwing nowSeconds() still passes code=invalid_timestamp to custom onError without leaking exception message
    let seenClockError: { status: number; code: string; message: string } | undefined;
    const throwingClockCustomApp = new Hono();
    throwingClockCustomApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret,
        nowSeconds: () => {
          throw new Error("SENSITIVE_CLOCK_ERROR_CANARY");
        },
        onError: (err, c) => {
          seenClockError = { status: err.status, code: err.code, message: err.message };
          return c.json({ custom_code: err.code }, err.status);
        },
      }),
      (c) => c.json({ ok: true }),
    );
    const throwingClockCustomRes = await throwingClockCustomApp.request("/webhooks/paymos", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VECTOR_WEBHOOK.header },
      body: VECTOR_WEBHOOK.rawBody,
    });
    expect(throwingClockCustomRes.status).toBe(401);
    expect(await throwingClockCustomRes.json()).toEqual({ custom_code: "invalid_timestamp" });
    expect(seenClockError?.code).toBe("invalid_timestamp");
    expect(seenClockError?.message).not.toContain("SENSITIVE_CLOCK_ERROR_CANARY");
  });

  it("enforces whsec_live_/whsec_test_ parity against PaymosClient/apiKey/environment and strict boolean data.is_test (R10-A5-02)", async () => {
    const ts = 1700000000;

    // Safe PaymosClient.environment getter
    const liveClient = new PaymosClient({ apiKey: "pk_live_hono_1", apiSecret: "sk_live_hono_1" });
    const testClient = new PaymosClient({ apiKey: "pk_test_hono_1", apiSecret: "sk_test_hono_1" });
    const customClient = new PaymosClient({ apiKey: "custom_key_1", apiSecret: "custom_secret_1" });
    expect(liveClient.environment).toBe("live");
    expect(testClient.environment).toBe("test");
    expect(customClient.environment).toBeNull();

    // Static configuration mismatch throws PaymosConfigurationError immediately
    expect(() =>
      paymosWebhook({ secret: "whsec_test_1", apiKey: "pk_live_1" }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      paymosWebhook({ secret: "whsec_live_1", environment: "sandbox" }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      paymosWebhook({ secret: "whsec_live_1", environment: "staging" }),
    ).toThrow(PaymosConfigurationError);

    // Runtime check against context paymosClient (pk_live_*) + whsec_test_* secret -> HTTP 403 environment_mismatch before handler
    const handlerSpy = vi.fn();
    const mismatchApp = new Hono();
    mismatchApp.use("/webhooks/*", paymosClient(liveClient));
    mismatchApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: () => "whsec_test_mismatch_1",
        nowSeconds: ts,
      }),
      (c) => {
        handlerSpy();
        return c.json({ ok: true });
      },
    );
    const liveBody = JSON.stringify({
      event_id: "evt_hono_env_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: ts,
      data: { invoice_id: "inv_1", is_test: false },
    });
    const mismatchRes = await mismatchApp.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: await buildWebhookSignatureHeader({
          secret: "whsec_test_mismatch_1",
          timestamp: ts,
          rawBody: liveBody,
        }),
      },
      body: liveBody,
    });
    expect(mismatchRes.status).toBe(403);
    expect(await mismatchRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#environment_mismatch",
      title: "Forbidden",
      status: 403,
      detail:
        "Webhook secret or event environment does not match the configured Paymos environment.",
      code: "environment_mismatch",
    });
    expect(handlerSpy).not.toHaveBeenCalled();

    // Live route rejects is_test: true, missing is_test, and non-boolean is_test with HTTP 403 before next()
    const liveSecret = "whsec_live_hono_1";
    const genericSecret = "whsec_generic_hono_1";
    const liveApp = new Hono();
    liveApp.use("/webhooks/*", paymosClient(liveClient));
    liveApp.post(
      "/webhooks/live",
      paymosWebhook({ secret: liveSecret, nowSeconds: ts }),
      (c) => {
        handlerSpy(c.get("paymosWebhookEvent").event_id);
        return c.json({ ok: true });
      },
    );
    liveApp.post(
      "/webhooks/generic",
      paymosWebhook({ secret: genericSecret, nowSeconds: ts }),
      (c) => {
        handlerSpy(c.get("paymosWebhookEvent").event_id);
        return c.json({ ok: true });
      },
    );

    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_1" },
      { invoice_id: "inv_1", is_test: "false" },
      { invoice_id: "inv_1", is_test: 0 },
      { invoice_id: "inv_1", is_test: null },
    ]) {
      const body = JSON.stringify({
        event_id: "evt_hono_bad",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: ts,
        data: badData,
      });
      const res = await liveApp.request("/webhooks/live", {
        method: "POST",
        headers: {
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: await buildWebhookSignatureHeader({
            secret: liveSecret,
            timestamp: ts,
            rawBody: body,
          }),
        },
        body,
      });
      expect(res.status).toBe(403);
      const problem = (await res.json()) as { code: string; status: number };
      expect(problem.code).toBe("environment_mismatch");
    }
    expect(handlerSpy).not.toHaveBeenCalled();

    // Valid live event (is_test: false) succeeds on both whsec_live_* and generic whsec_* with liveClient
    const okRes1 = await liveApp.request("/webhooks/live", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: await buildWebhookSignatureHeader({
          secret: liveSecret,
          timestamp: ts,
          rawBody: liveBody,
        }),
      },
      body: liveBody,
    });
    expect(okRes1.status).toBe(200);

    const okRes2 = await liveApp.request("/webhooks/generic", {
      method: "POST",
      headers: {
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: await buildWebhookSignatureHeader({
          secret: genericSecret,
          timestamp: ts,
          rawBody: liveBody,
        }),
      },
      body: liveBody,
    });
    expect(okRes2.status).toBe(200);
    expect(handlerSpy).toHaveBeenCalledTimes(2);
  });
});

describe("Hono paymosClient middleware and PaymosClient API contract", () => {
  it("injects PaymosClient into Hono context (static options and dynamic c.env factory)", async () => {
    let seenUrl = "";
    let seenAuth = "";
    let seenBody = "";

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      seenUrl = String(input);
      seenAuth = new Headers(init?.headers).get("Authorization") ?? "";
      seenBody = typeof init?.body === "string" ? init.body : "";
      return new Response(
        JSON.stringify({
          invoice_id: "inv_prod_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_prod_1",
          order: { external_id: "order-1", amount: "47.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    };

    const app = new Hono();
    app.use(
      "/checkout/*",
      paymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        fetch: mockFetch,
        clock: () => 1_700_000_000_000,
      }),
    );
    app.post("/checkout/create", async (c) => {
      const client = c.get("paymos");
      const invoice = await client.createInvoice({
        project_id: "prj_1",
        amount: "47.00",
        currency: "USD",
        external_order_id: "order-1",
        // Even if passed on a fiat invoice, network MUST be omitted on the wire.
        network: "TRC20",
      });
      return c.json(invoice, 201);
    });

    const res = await app.request("/checkout/create", { method: "POST" });
    expect(res.status).toBe(201);
    expect(seenUrl).toBe("https://api.paymos.io/v1/invoices");
    expect(seenAuth.startsWith("HMAC-SHA256 pk_test_key:")).toBe(true);
    const parsedSentBody = JSON.parse(seenBody) as Record<string, unknown>;
    expect(parsedSentBody).toEqual({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      external_order_id: "order-1",
    });
    expect("network" in parsedSentBody).toBe(false);

    // Dynamic factory form for Cloudflare Workers c.env
    type Env = { PAYMOS_API_KEY: string; PAYMOS_API_SECRET: string };
    const workerApp = new Hono<{ Bindings: Env }>();
    workerApp.use(
      "/api/*",
      paymosClient((c) => ({
        apiKey: c.env.PAYMOS_API_KEY,
        apiSecret: c.env.PAYMOS_API_SECRET,
        fetch: mockFetch,
        clock: () => 1_700_000_000_000,
      })),
    );
    workerApp.get("/api/invoices/:id", async (c) => {
      const inv = await c.get("paymos").getInvoice(c.req.param("id"));
      return c.json(inv);
    });

    const workerRes = await workerApp.request(
      "/api/invoices/inv_prod_1",
      { method: "GET" },
      { PAYMOS_API_KEY: "pk_test_key", PAYMOS_API_SECRET: "sk_test_secret" },
    );
    expect(workerRes.status).toBe(200);
    expect(seenUrl).toBe("https://api.paymos.io/v1/invoices/inv_prod_1");
  });

  it("includes network for crypto-priced invoices (USDT, XAUT) and omits null product description", async () => {
    const sentPayloads: Record<string, unknown>[] = [];
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      clock: () => 1_700_000_000_000,
      fetch: async (_input, init) => {
        sentPayloads.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(JSON.stringify({ invoice_id: "inv_1" }), { status: 201 });
      },
    });

    await client.createInvoice({
      project_id: "prj_1",
      amount: "25.00",
      currency: "USDT",
      network: "trc20",
      external_order_id: "ord-crypto-1",
      products: [
        { title: "Pro Plan", description: null, quantity: 1, unit_amount: "25.00" },
        { title: "Add-on", description: "Extra seats", quantity: 2, unit_amount: "10.00" },
        { title: "Bonus Pack", quantity: 1, unit_amount: "0.00" },
        { title: "Free Sticker", quantity: 1, unit_amount: "0" },
      ],
    });

    await client.createInvoice({
      project_id: "prj_1",
      amount: "0.05",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "😀".repeat(64), // 128 UTF-16 code units -> accepted
    });

    expect(sentPayloads[0]).toEqual({
      project_id: "prj_1",
      amount: "25.00",
      currency: "USDT",
      network: "TRC20",
      external_order_id: "ord-crypto-1",
      products: [
        { title: "Pro Plan", quantity: 1, unit_amount: "25.00" },
        { title: "Add-on", description: "Extra seats", quantity: 2, unit_amount: "10.00" },
        { title: "Bonus Pack", quantity: 1, unit_amount: "0.00" },
        { title: "Free Sticker", quantity: 1, unit_amount: "0" },
      ],
    });
    expect(sentPayloads[1]).toEqual({
      project_id: "prj_1",
      amount: "0.05",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "😀".repeat(64),
    });

    // Decimal integer digit cap (1..20 integer digits) and non-negative unit_amount helper
    expect(isValidDecimalAmount("1" + "0".repeat(19))).toBe(true);
    expect(isValidDecimalAmount("1" + "0".repeat(20))).toBe(false);
    expect(isValidDecimalAmount("0.00")).toBe(false);
    expect(isValidNonNegativeDecimalAmount("0")).toBe(true);
    expect(isValidNonNegativeDecimalAmount("0.00")).toBe(true);
    expect(isValidNonNegativeDecimalAmount("1" + "0".repeat(20))).toBe(false);

    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "1" + "0".repeat(20), // 21 integer digits -> rejected
        currency: "USD",
        external_order_id: "ord-overflow",
      }),
    ).toThrow(TypeError);

    // external_order_id > 128 UTF-16 code units -> rejected
    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "a".repeat(129),
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "😀".repeat(65), // 130 UTF-16 code units -> rejected
      }),
    ).toThrow(TypeError);
  });

  it("signs listInvoices with canonical sorted query matching contract.json get_query_signing", async () => {
    let capturedAuth = "";
    let capturedUrl = "";

    const client = new PaymosClient({
      apiKey: VECTOR_GET_QUERY.apiKey,
      apiSecret: VECTOR_GET_QUERY.apiSecret,
      clock: () => 1_700_000_000_000,
      fetch: async (input, init) => {
        capturedUrl = String(input);
        capturedAuth = new Headers(init?.headers).get("Authorization") ?? "";
        return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
      },
    });

    const page = await client.listInvoices({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(page.items).toEqual([]);
    expect(capturedUrl).toBe(`https://api.paymos.io/v1/invoices${VECTOR_GET_QUERY.query}`);
    expect(capturedAuth).toBe(`HMAC-SHA256 pk_test_key:${VECTOR_GET_QUERY.signature}`);
  });

  it("enforces required non-empty reason (1-500 UTF-16 code units) on cancelInvoice", async () => {
    let sentBody = "";
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      clock: () => 1_700_000_000_000,
      fetch: async (_input, init) => {
        sentBody = String(init?.body);
        return new Response(JSON.stringify({ invoice_id: "inv_1", status: "cancelled" }), { status: 200 });
      },
    });

    expect(() => client.cancelInvoice("inv_1", "")).toThrow(TypeError);
    expect(() => client.cancelInvoice("inv_1", "   ")).toThrow(TypeError);
    expect(() => client.cancelInvoice("inv_1", "a".repeat(501))).toThrow(TypeError);
    // 251 emoji surrogate pairs = 502 UTF-16 code units -> rejected
    expect(() => client.cancelInvoice("inv_1", "😀".repeat(251))).toThrow(TypeError);

    // 250 emoji surrogate pairs = 500 UTF-16 code units -> accepted
    const cancelled = await client.cancelInvoice("inv_1", "😀".repeat(250));
    expect(cancelled.status).toBe("cancelled");
    expect(JSON.parse(sentBody)).toEqual({ reason: "😀".repeat(250) });
  });

  it("enforces invoice_id, mode (full|overpayment), and required external_order_id (1-200 UTF-16 code units) on createRefund", async () => {
    const sentBodies: Record<string, unknown>[] = [];
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      clock: () => 1_700_000_000_000,
      fetch: async (_input, init) => {
        sentBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(
          JSON.stringify({
            withdrawal_id: "wdr_1",
            invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
            mode: "full",
            type: "refund",
          }),
          { status: 201 },
        );
      },
    });

    expect(() =>
      client.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "",
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "   ",
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "x".repeat(201),
      }),
    ).toThrow(TypeError);
    expect(() =>
      client.createRefund({
        invoice_id: "inv_1",
        mode: "partial" as "full",
        external_order_id: "refund-1",
      }),
    ).toThrow(TypeError);

    const extraRejected = {
      invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
      mode: "overpayment" as const,
      external_order_id: "refund-order-2",
      amount: "999.00",
      destination_address: "TAttacker",
    };
    await client.createRefund(extraRejected);
    expect(sentBodies[0]).toEqual({
      invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
      mode: "overpayment",
      external_order_id: "refund-order-2",
    });
  });

  it("parses RFC 7807 flat and multi-error responses into PaymosApiError and enforces safe retries", async () => {
    const flatClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: false,
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Conflict",
            status: 409,
            detail: "Conflict.",
            code: "conflict",
            field: "client_request_id",
          }),
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        ),
    });

    await expect(flatClient.getInvoice("inv_1")).rejects.toSatisfy((error: unknown) => {
      expect(error).toBeInstanceOf(PaymosApiError);
      const apiErr = error as PaymosApiError;
      expect(apiErr.status).toBe(409);
      expect(apiErr.code).toBe("conflict");
      expect(apiErr.field).toBe("client_request_id");
      return true;
    });

    const multiClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: false,
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Bad Request",
            status: 400,
            detail: "Validation failed.",
            code: "validation_failed",
            errors: [{ code: "field_required", field: "address", message: "Required." }],
          }),
          { status: 400, headers: { "Content-Type": "application/problem+json" } },
        ),
    });

    await expect(multiClient.getInvoice("inv_1")).rejects.toSatisfy((error: unknown) => {
      expect(error).toBeInstanceOf(PaymosApiError);
      const apiErr = error as PaymosApiError;
      expect(apiErr.status).toBe(400);
      expect(apiErr.code).toBe("validation_failed");
      expect(apiErr.errors).toEqual([{ code: "field_required", field: "address", message: "Required." }]);
      return true;
    });

    // Safe retries: GET retries 503, POST retries 429 but NEVER retries 503
    let getAttempts = 0;
    const retryGetClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 0 },
      fetch: async () => {
        getAttempts += 1;
        if (getAttempts === 1) {
          return new Response("busy", { status: 503 });
        }
        return new Response(JSON.stringify({ server_time: 1700000000 }), { status: 200 });
      },
    });
    expect(await retryGetClient.getTime()).toEqual({ server_time: 1700000000 });
    expect(getAttempts).toBe(2);

    let post503Attempts = 0;
    const postNoRetryClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 0 },
      fetch: async () => {
        post503Attempts += 1;
        return new Response("server down", { status: 503 });
      },
    });
    await expect(
      postNoRetryClient.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref-1",
      }),
    ).rejects.toBeInstanceOf(PaymosApiError);
    expect(post503Attempts).toBe(1);

    let post429Attempts = 0;
    const post429Client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 1, baseDelayMs: 0 },
      fetch: async () => {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return new Response("slow down", { status: 429, headers: { "Retry-After": "0" } });
        }
        return new Response(JSON.stringify({ withdrawal_id: "wdr_ok" }), { status: 201 });
      },
    });
    const refund = await post429Client.createRefund({
      invoice_id: "inv_1",
      mode: "full",
      external_order_id: "ref-429",
    });
    expect(refund.withdrawal_id).toBe("wdr_ok");
    expect(post429Attempts).toBe(2);

    // 429 MUST NOT be retried on DELETE (or PUT/PATCH)
    let delete429Attempts = 0;
    const delete429Client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 0 },
      fetch: async () => {
        delete429Attempts += 1;
        return new Response("slow down", { status: 429, headers: { "Retry-After": "0" } });
      },
    });
    await expect(delete429Client.request("DELETE", "/v1/invoices/inv_1")).rejects.toBeInstanceOf(
      PaymosApiError,
    );
    expect(delete429Attempts).toBe(1);

    // Non-object items inside RFC 7807 problem.errors are safely ignored without throwing
    const dirtyErrorsClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: false,
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Bad Request",
            status: 400,
            detail: "Validation failed.",
            code: "validation_failed",
            errors: [null, "bad", 42, { code: "field_required", field: "address", message: "Required." }],
          }),
          { status: 400, headers: { "Content-Type": "application/problem+json" } },
        ),
    });
    await expect(dirtyErrorsClient.getInvoice("inv_1")).rejects.toSatisfy((error: unknown) => {
      expect(error).toBeInstanceOf(PaymosApiError);
      const apiErr = error as PaymosApiError;
      expect(apiErr.errors).toEqual([{ code: "field_required", field: "address", message: "Required." }]);
      return true;
    });

    // request() normalizes query without leading "?" identically for fetch URL and signature, and rejects ?/# in path
    let seenReqUrl = "";
    let seenReqAuth = "";
    const queryNormClient = new PaymosClient({
      apiKey: VECTOR_GET_QUERY.apiKey,
      apiSecret: VECTOR_GET_QUERY.apiSecret,
      clock: () => 1_700_000_000_000,
      fetch: async (input, init) => {
        seenReqUrl = String(input);
        seenReqAuth = new Headers(init?.headers).get("Authorization") ?? "";
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      },
    });
    await queryNormClient.request("GET", "/v1/invoices", {
      query: "limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
    });
    expect(seenReqUrl).toBe(`https://api.paymos.io/v1/invoices${VECTOR_GET_QUERY.query}`);
    expect(seenReqAuth).toBe(`HMAC-SHA256 pk_test_key:${VECTOR_GET_QUERY.signature}`);

    await queryNormClient.request("GET", "/v1/invoices", { query: "?" });
    expect(seenReqUrl).toBe("https://api.paymos.io/v1/invoices");

    await expect(queryNormClient.request("GET", "/v1/invoices?limit=50")).rejects.toThrow(TypeError);
    await expect(queryNormClient.request("GET", "/v1/invoices#frag")).rejects.toThrow(TypeError);

    // PaymosClient constructor rejects CR/LF/NUL/whitespace/':' in apiKey
    for (const badApiKey of ["pk_test\r\nEvil: 1", "pk_test\n1", "pk_test\u00001", "pk_test:1", "pk test"]) {
      expect(
        () => new PaymosClient({ apiKey: badApiKey, apiSecret: "sk_test_secret" }),
        `apiKey must be rejected: ${JSON.stringify(badApiKey)}`,
      ).toThrow(PaymosConfigurationError);
    }
  });

  it('sets redirect:"manual" and fails closed on 3xx and opaqueredirect without retrying or reading body (R9-A4-04)', async () => {
    for (const status of [301, 302, 307, 308]) {
      let attempts = 0;
      let bodyRead = false;
      const client = new PaymosClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        retry: { maxRetries: 2, baseDelayMs: 0 },
        fetch: async (_input, init) => {
          attempts += 1;
          expect(init?.redirect).toBe("manual");
          return {
            type: "basic",
            status,
            ok: false,
            headers: new Headers({ location: "https://evil.example/steal" }),
            body: { cancel: async () => undefined },
            text: async () => {
              bodyRead = true;
              return "";
            },
          } as unknown as Response;
        },
      });
      await expect(client.getInvoice("inv_redir")).rejects.toThrow(PaymosError);
      expect(attempts).toBe(1);
      expect(bodyRead).toBe(false);
    }

    let opaqueAttempts = 0;
    let opaqueBodyRead = false;
    const opaqueClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      retry: { maxRetries: 2, baseDelayMs: 0 },
      fetch: async (_input, init) => {
        opaqueAttempts += 1;
        expect(init?.redirect).toBe("manual");
        return {
          type: "opaqueredirect",
          status: 0,
          ok: false,
          headers: new Headers(),
          body: { cancel: async () => undefined },
          text: async () => {
            opaqueBodyRead = true;
            return "";
          },
        } as unknown as Response;
      },
    });
    await expect(opaqueClient.getInvoice("inv_opaque")).rejects.toThrow(PaymosError);
    expect(opaqueAttempts).toBe(1);
    expect(opaqueBodyRead).toBe(false);
  });

  it('rejects "." and ".." dot-segments in resource IDs and paths while preserving encodePathSegment("a/b") === "a%2Fb" (R9-A4-05)', async () => {
    expect(encodePathSegment("a/b")).toBe("a%2Fb");

    let fetchCalls = 0;
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: async () => {
        fetchCalls += 1;
        return new Response("{}", { status: 200 });
      },
    });

    for (const dotId of [".", "..", " . ", " .. "]) {
      expect(() => client.getInvoice(dotId)).toThrow(TypeError);
      expect(() => client.cancelInvoice(dotId, "reason")).toThrow(TypeError);
      expect(() => client.getRefund(dotId)).toThrow(TypeError);
    }
    await expect(client.request("GET", "/v1/invoices/..")).rejects.toThrow(TypeError);
    await expect(client.request("GET", "/v1/./invoices")).rejects.toThrow(TypeError);
    expect(fetchCalls).toBe(0);
  });
});

describe("Strict anti-SSRF baseUrl validation", () => {
  it("accepts canonical https://api.paymos.io and public HTTPS root URLs", () => {
    expect(isValidBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidBaseUrl("https://api.paymos.io/")).toBe(true);
    expect(isValidBaseUrl("https://api.paymos.io:8443")).toBe(true);
    expect(isValidBaseUrl("https://gateway.example.com")).toBe(true);
    expect(isValidBaseUrl("https://8.8.8.8")).toBe(true);
  });

  it("rejects cleartext HTTP, userinfo, query/fragment, non-root paths, dot-segments, backslashes, port 0, non-canonical IPv4, localhost, and private/reserved IPs", () => {
    const blockedUrls = [
      "http://api.paymos.io",
      "http://localhost:8080",
      "ftp://api.paymos.io",
      "https://user:pass@api.paymos.io",
      "https://user@api.paymos.io",
      "https://@api.paymos.io",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io/?",
      "https://api.paymos.io#section",
      "https://api.paymos.io/#",
      "https://api.paymos.io/v1",
      "https://api.paymos.io/custom",
      "https://api.paymos.io//",
      "https://api.paymos.io/foo/..",
      "https://api.paymos.io/.",
      "https://api.paymos.io\\",
      "https://evil.com\\@api.paymos.io",
      "https://api.paymos.io:0",
      "https://api.paymos.io:0443",
      "https://api.paymos.io:65536",
      "https://[::1",
      "https://api.paymos.io]",
      "https://localhost",
      "https://localhost.",
      "https://sub.localhost",
      "https://api.local",
      "https://metadata.google.internal",
      "https://service.localdomain",
      "https://intranet",
      "https://127.0.0.1",
      "https://127.255.255.254",
      "https://10.0.0.1",
      "https://172.16.0.1",
      "https://172.31.255.255",
      "https://192.168.1.1",
      "https://169.254.169.254",
      "https://100.64.0.1",
      "https://0.0.0.0",
      "https://192.0.2.1",
      "https://198.18.0.1",
      "https://224.0.0.1",
      "https://240.0.0.1",
      "https://255.255.255.255",
      "https://2130706433",
      "https://0x7f000001",
      "https://0x08080808",
      "https://010.010.010.010",
      "https://8.8",
      "https://134744072",
      "https://8.8.8.8.",
      "https://[::1]",
      "https://[::]",
      "https://[::127.0.0.1]",
      "https://[64:ff9b::127.0.0.1]",
      "https://[2002:7f00:1::1]",
      "https://[2001::1]",
      "https://[fc00::1]",
      "https://[fd12:3456::1]",
      "https://[fe80::1]",
      "https://[ff02::1]",
      "https://[2001:db8::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[::ffff:169.254.169.254]",
      "https://[::ffff:10.0.0.1]",
      "https://[2001:4860:4860::8888%25eth0]",
      " https://api.paymos.io",
      "",
    ];

    for (const url of blockedUrls) {
      expect(isValidBaseUrl(url), `URL should be rejected: ${url}`).toBe(false);
      expect(
        () =>
          new PaymosClient({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_secret",
            baseUrl: url,
          }),
        `PaymosClient must reject baseUrl: ${url}`,
      ).toThrow(PaymosConfigurationError);
    }
  });
});
