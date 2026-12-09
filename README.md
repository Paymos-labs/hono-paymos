# @paymos/hono

Official [Paymos](https://paymos.io) middleware and zero-runtime-dependency edge client for **[Hono](https://hono.dev)** (`^4.0.0`).

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only) into a unified merchant balance per asset.

- Website: [paymos.io](https://paymos.io)
- Overview Docs: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Docs: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)

## Highlights

- **100% Web Standards / Edge-Runtime Compatible:** Built strictly on `crypto.subtle`, `TextEncoder`, and `fetch` with zero `node:*` imports and zero runtime dependencies. Runs unmodified on **Cloudflare Workers**, **Deno**, **Bun**, and **Node.js 18+**.
- **`paymosWebhook()` Middleware:** Reads raw request body bytes, verifies `X-Webhook-Signature: t={unix},v1={hex}` fail-closed with constant-time comparison, dual-`v1=` secret rotation support, and a bounded replay window (`300s` default, `0..86400s`), then attaches `paymosWebhookEvent` and `paymosWebhookRawBody` to Hono's `ContextVariableMap`.
- **`paymosClient()` Middleware & `PaymosClient`:** Canonical HMAC-SHA256 request signing (`X-Request-Timestamp` + `Authorization: HMAC-SHA256 {api_key}:{signature}`), strict `https://` anti-SSRF base URL validation, RFC 9457 `PaymosApiError`, and safe retries on idempotent requests and `429`.
- **Single API Base URL:** Uses `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).

## Installation

```bash
npm install @paymos/hono hono
```

## Quick Start

### 1. Verify Paymos Webhooks (`paymosWebhook`)

Works with both static secrets (Node, Bun, Deno) and per-request bindings (Cloudflare Workers `c.env`):

```ts
import { Hono } from "hono";
import { paymosWebhook } from "@paymos/hono";

type Bindings = {
  PAYMOS_WEBHOOK_SECRET: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.post(
  "/webhooks/paymos",
  paymosWebhook({
    secret: (c) => c.env.PAYMOS_WEBHOOK_SECRET,
    toleranceSeconds: 300,
  }),
  (c) => {
    const event = c.get("paymosWebhookEvent");
    const rawBody = c.get("paymosWebhookRawBody");

    if (event.event_type === "invoice.paid") {
      // Fulfill order idempotently using event.event_id
    }

    return c.json({ received: true, event_id: event.event_id, bytes: rawBody.length });
  },
);

export default app;
```

Fail-closed responses from `paymosWebhook()`:

- Returns **`401`** if the webhook secret is missing/empty, `X-Webhook-Signature` is missing or malformed (including duplicate or non-integer `t=`), the timestamp exceeds `toleranceSeconds`, or no `v1=` signature matches the raw payload bytes.
- Returns **`400`** if a validly signed body is invalid UTF-8, invalid JSON, or is not a JSON object (e.g. `null`, `[1, 2]`, or primitives).
- Default error responses follow Paymos's canonical **RFC 9457 Problem Details** format (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with static safe messages and zero internal exception or configuration leakage (internal configuration/clock failures are masked as `invalid_signature`):

```json
{
  "type": "https://paymos.io/docs/errors/codes#invalid_signature",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Webhook signature verification failed.",
  "code": "invalid_signature"
}
```

- Customize error responses via `onError(error, c)` (which receives the full `PaymosWebhookErrorContext`).

### 2. Inject `PaymosClient` in Routes (`paymosClient`)

```ts
import { Hono } from "hono";
import { paymosClient } from "@paymos/hono";

type Bindings = {
  PAYMOS_API_KEY: string;
  PAYMOS_API_SECRET: string;
  PAYMOS_PROJECT_ID: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.use(
  "/api/payments/*",
  paymosClient((c) => ({
    apiKey: c.env.PAYMOS_API_KEY,
    apiSecret: c.env.PAYMOS_API_SECRET,
  })),
);

app.post("/api/payments/invoices", async (c) => {
  const paymos = c.get("paymos");

  // Fiat-priced invoices automatically omit `network` so the payer chooses asset and network at checkout
  const invoice = await paymos.createInvoice({
    project_id: c.env.PAYMOS_PROJECT_ID,
    amount: "47.00",
    currency: "USD",
    external_order_id: "order-1001",
  });

  return c.json(invoice, 201);
});

app.post("/api/payments/invoices/:id/cancel", async (c) => {
  const paymos = c.get("paymos");
  const cancelled = await paymos.cancelInvoice(c.req.param("id"), "Customer requested cancellation");
  return c.json(cancelled);
});

app.post("/api/payments/refunds", async (c) => {
  const paymos = c.get("paymos");
  const refund = await paymos.createRefund({
    invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
    mode: "full",
    external_order_id: "refund-order-1001",
  });
  return c.json(refund, 201);
});

export default app;
```

### 3. Standalone Edge Crypto Helpers

```ts
import { signRequest, verifyWebhookSignature, isValidBaseUrl } from "@paymos/hono";

const signed = await signRequest({
  apiKey: "pk_test_...",
  apiSecret: "sk_test_...",
  timestamp: Math.floor(Date.now() / 1000),
  method: "GET",
  path: "/v1/invoices",
  query: { project_id: "prj_1", limit: 50, status: ["paid", "paid_over"] },
});

const check = await verifyWebhookSignature({
  secret: "whsec_...",
  signatureHeader: "t=1700000000,v1=...",
  rawBody: '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
});

isValidBaseUrl("https://api.paymos.io"); // true
```

## API Reference

- **Middleware:** `paymosWebhook(options)`, `paymosClient(options)`
- **Client (`PaymosClient`):**
  - `createInvoice(input)` (`POST /v1/invoices`; fiat-priced invoices omit `network`)
  - `listInvoices(params?)` (`GET /v1/invoices`; RFC 3986 sorted query)
  - `getInvoice(invoiceId)` (`GET /v1/invoices/{id}`)
  - `cancelInvoice(invoiceId, reason)` (`POST /v1/invoices/{id}/cancel`; requires non-empty `reason` 1–500 UTF-16 code units)
  - `createRefund(input)` (`POST /v1/refunds`; requires `invoice_id`, `mode` in `full | overpayment`, and `external_order_id` 1–200 UTF-16 code units)
  - `getRefund(refundId)` (`GET /v1/refunds/{id}`), `listRefunds(params?)` (`GET /v1/refunds`), `getTime()` (`GET /v1/time`), `request(method, path, options?)`
- **Crypto & Security:** `signRequest`, `canonicalizeQuery`, `sha256Hex`, `computeBodyHash`, `verifyWebhookSignature`, `signWebhookPayload`, `buildWebhookSignatureHeader`, `parseWebhookSignatureHeader`, `constantTimeEqual`, `isValidBaseUrl`, `normalizeBaseUrl`
- **Errors:** `PaymosError`, `PaymosConfigurationError`, `PaymosApiError` (RFC 9457 `ProblemDetails`)

## License

MIT — Copyright (c) 2026 Paymos Labs
