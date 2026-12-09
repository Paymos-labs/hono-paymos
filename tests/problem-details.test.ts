import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { WebhookVerificationFailureReason, WebhookVerificationResult } from "../src/crypto.js";

const mockVerifyWebhookSignature = vi.fn<(...args: unknown[]) => Promise<WebhookVerificationResult>>();

vi.mock("../src/crypto.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/crypto.js")>();
  return {
    ...actual,
    verifyWebhookSignature: (...args: unknown[]) => mockVerifyWebhookSignature(...args),
  };
});

import { PAYMOS_WEBHOOK_SIGNATURE_HEADER } from "../src/crypto.js";
import { paymosWebhook } from "../src/middleware.js";

const WEBHOOK_SECRET = "whsec_test_secret";
const VALID_HEADER =
  "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
const VALID_RAW_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';

describe("RFC 9457 ProblemDetails error.message leak prevention", () => {
  afterEach(() => {
    mockVerifyWebhookSignature.mockReset();
  });

  it("never leaks verification.message or internal config/clock codes on default 401 responses", async () => {
    const cases: Array<{
      label: string;
      reason: WebhookVerificationFailureReason;
      expectedCode: string;
      expectedDetail: string;
      forbiddenSubstrings?: string[];
    }> = [
      {
        label: "empty_secret (masked)",
        reason: "empty_secret",
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["empty_secret"],
      },
      {
        label: "missing_secret (runtime masked)",
        reason: "missing_secret" as WebhookVerificationFailureReason,
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["missing_secret"],
      },
      {
        label: "invalid_tolerance (masked)",
        reason: "invalid_tolerance",
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["invalid_tolerance"],
      },
      {
        label: "invalid_timestamp (masked)",
        reason: "invalid_timestamp",
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["invalid_timestamp"],
      },
      {
        label: "signature_mismatch",
        reason: "signature_mismatch",
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["signature_mismatch"],
      },
      {
        label: "malformed_header",
        reason: "malformed_header",
        expectedCode: "malformed_header",
        expectedDetail: "Webhook signature header is malformed.",
      },
      {
        label: "timestamp_skew",
        reason: "timestamp_skew",
        expectedCode: "timestamp_skew",
        expectedDetail: "Webhook timestamp is outside the allowed replay window.",
      },
      {
        label: "unexpected runtime reason code (masked)",
        reason: "internal_secret_config_code" as WebhookVerificationFailureReason,
        expectedCode: "invalid_signature",
        expectedDetail: "Webhook signature verification failed.",
        forbiddenSubstrings: ["internal_secret_config_code"],
      },
    ];

    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
      }),
      (c) => c.json({ ok: true }),
    );

    for (let i = 0; i < cases.length; i += 1) {
      const testCase = cases[i]!;
      const canary = `SENSITIVE_VERIFY_CANARY_${i}_whsec_live_supersecret`;
      mockVerifyWebhookSignature.mockResolvedValueOnce({
        valid: false,
        reason: testCase.reason,
        message: canary,
      });

      const res = await app.request("/webhooks/paymos", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
        },
        body: VALID_RAW_BODY,
      });

      expect(res.status, testCase.label).toBe(401);
      expect(res.headers.get("content-type"), testCase.label).toBe(
        "application/problem+json; charset=utf-8",
      );
      expect(res.headers.get("x-content-type-options"), testCase.label).toBe("nosniff");
      expect(res.headers.get("cache-control"), testCase.label).toBe("no-store");

      const rawText = await res.text();
      expect(rawText, testCase.label).not.toContain(canary);
      expect(rawText, testCase.label).not.toContain(WEBHOOK_SECRET);
      for (const forbidden of testCase.forbiddenSubstrings ?? []) {
        expect(rawText, `${testCase.label} forbidden=${forbidden}`).not.toContain(forbidden);
      }

      const body = JSON.parse(rawText) as Record<string, unknown>;
      expect("error" in body, testCase.label).toBe(false);
      expect(body, testCase.label).toEqual({
        type: `https://paymos.io/docs/errors/codes#${testCase.expectedCode}`,
        title: "Unauthorized",
        status: 401,
        detail: testCase.expectedDetail,
        code: testCase.expectedCode,
      });
    }
  });

  it("catches unexpected exceptions from verifyWebhookSignature without leaking error.message", async () => {
    const canary = "SENSITIVE_SUBTLE_CRYPTO_EXCEPTION_CANARY_XYZ";
    mockVerifyWebhookSignature.mockRejectedValueOnce(new Error(canary));

    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
      }),
      (c) => c.json({ ok: true }),
    );

    const res = await app.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
      },
      body: VALID_RAW_BODY,
    });

    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");

    const rawText = await res.text();
    expect(rawText).not.toContain(canary);
    expect(rawText).not.toContain(WEBHOOK_SECRET);

    const body = JSON.parse(rawText) as Record<string, unknown>;
    expect("error" in body).toBe(false);
    expect(body).toEqual({
      type: "https://paymos.io/docs/errors/codes#invalid_signature",
      title: "Unauthorized",
      status: 401,
      detail: "Webhook signature verification failed.",
      code: "invalid_signature",
    });
  });

  it("never leaks exception message when reading request arrayBuffer fails", async () => {
    const canary = "SENSITIVE_STREAM_READ_FAILURE_CANARY_400";
    const app = new Hono();
    app.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
      }),
      (c) => c.json({ ok: true }),
    );

    const brokenRequest = new Request("http://localhost/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
      },
      body: VALID_RAW_BODY,
    });
    vi.spyOn(brokenRequest, "arrayBuffer").mockRejectedValueOnce(new Error(canary));

    const res = await app.fetch(brokenRequest);

    expect(res.status).toBe(400);
    expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");

    const rawText = await res.text();
    expect(rawText).not.toContain(canary);

    const body = JSON.parse(rawText) as Record<string, unknown>;
    expect("error" in body).toBe(false);
    expect(body).toEqual({
      type: "https://paymos.io/docs/errors/codes#invalid_payload",
      title: "Bad Request",
      status: 400,
      detail: "Webhook payload must be a valid JSON object.",
      code: "invalid_payload",
    });
  });

  it("keeps custom onError working cleanly and passes only static safe detail (never raw verification.message)", async () => {
    const cases: Array<{
      reason: WebhookVerificationFailureReason;
      expectedSafeMessage: string;
    }> = [
      { reason: "invalid_tolerance", expectedSafeMessage: "Webhook signature verification failed." },
      { reason: "empty_secret", expectedSafeMessage: "Webhook signature verification failed." },
      { reason: "invalid_timestamp", expectedSafeMessage: "Webhook signature verification failed." },
      { reason: "signature_mismatch", expectedSafeMessage: "Webhook signature verification failed." },
      { reason: "malformed_header", expectedSafeMessage: "Webhook signature header is malformed." },
      {
        reason: "timestamp_skew",
        expectedSafeMessage: "Webhook timestamp is outside the allowed replay window.",
      },
    ];

    for (let i = 0; i < cases.length; i += 1) {
      const testCase = cases[i]!;
      const canary = `RAW_VERIFICATION_MESSAGE_CANARY_${i}_skew_999s_tolerance_300s`;
      mockVerifyWebhookSignature.mockResolvedValueOnce({
        valid: false,
        reason: testCase.reason,
        message: canary,
      });

      let capturedError: { status: number; code: string; reason?: string; message: string } | undefined;
      const app = new Hono();
      app.post(
        "/webhooks/paymos",
        paymosWebhook({
          secret: WEBHOOK_SECRET,
          nowSeconds: 1700000000,
          onError: (err, c) => {
            capturedError = {
              status: err.status,
              code: err.code,
              reason: err.reason,
              message: err.message,
            };
            return c.json({ handled_by: "custom", code: err.code, message: err.message }, err.status);
          },
        }),
        (c) => c.json({ ok: true }),
      );

      const res = await app.request("/webhooks/paymos", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
        },
        body: VALID_RAW_BODY,
      });

      expect(res.status, testCase.reason).toBe(401);
      const rawText = await res.text();
      expect(rawText, testCase.reason).not.toContain(canary);
      expect(capturedError, testCase.reason).toEqual({
        status: 401,
        code: testCase.reason,
        reason: testCase.reason,
        message: testCase.expectedSafeMessage,
      });
      expect(JSON.parse(rawText), testCase.reason).toEqual({
        handled_by: "custom",
        code: testCase.reason,
        message: testCase.expectedSafeMessage,
      });
    }
  });

  it("falls back to safe RFC 9457 ProblemDetails if custom onError throws synchronously or rejects asynchronously", async () => {
    // 1. Synchronous throw on 401 verification failure (masked config reason)
    const syncCanary = "SENSITIVE_ONERROR_SYNC_THROW_CANARY_111";
    mockVerifyWebhookSignature.mockResolvedValueOnce({
      valid: false,
      reason: "invalid_tolerance",
      message: "INTERNAL_TOLERANCE_CANARY_222",
    });

    const syncApp = new Hono();
    syncApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
        onError: () => {
          throw new Error(syncCanary);
        },
      }),
      (c) => c.json({ ok: true }),
    );

    const syncRes = await syncApp.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
      },
      body: VALID_RAW_BODY,
    });

    expect(syncRes.status).toBe(401);
    expect(syncRes.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(syncRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(syncRes.headers.get("cache-control")).toBe("no-store");

    const syncRawText = await syncRes.text();
    expect(syncRawText).not.toContain(syncCanary);
    expect(syncRawText).not.toContain("INTERNAL_TOLERANCE_CANARY_222");
    expect(syncRawText).not.toContain("invalid_tolerance");
    const syncBody = JSON.parse(syncRawText) as Record<string, unknown>;
    expect("error" in syncBody).toBe(false);
    expect(syncBody).toEqual({
      type: "https://paymos.io/docs/errors/codes#invalid_signature",
      title: "Unauthorized",
      status: 401,
      detail: "Webhook signature verification failed.",
      code: "invalid_signature",
    });

    // 2. Async rejection on 400 invalid_json failure
    const asyncCanary = "SENSITIVE_ONERROR_ASYNC_REJECT_CANARY_333";
    mockVerifyWebhookSignature.mockResolvedValueOnce({
      valid: true,
      timestamp: 1700000000,
      matchedSignature: "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      matchedIndex: 0,
      signatureCount: 1,
      skewSeconds: 0,
    });

    const asyncApp = new Hono();
    asyncApp.post(
      "/webhooks/paymos",
      paymosWebhook({
        secret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
        onError: async () => {
          throw new Error(asyncCanary);
        },
      }),
      (c) => c.json({ ok: true }),
    );

    const asyncRes = await asyncApp.request("/webhooks/paymos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: VALID_HEADER,
      },
      body: "{not-json",
    });

    expect(asyncRes.status).toBe(400);
    expect(asyncRes.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(asyncRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(asyncRes.headers.get("cache-control")).toBe("no-store");

    const asyncRawText = await asyncRes.text();
    expect(asyncRawText).not.toContain(asyncCanary);
    const asyncBody = JSON.parse(asyncRawText) as Record<string, unknown>;
    expect("error" in asyncBody).toBe(false);
    expect(asyncBody).toEqual({
      type: "https://paymos.io/docs/errors/codes#invalid_json",
      title: "Bad Request",
      status: 400,
      detail: "Webhook body is not valid JSON.",
      code: "invalid_json",
    });
  });
});
