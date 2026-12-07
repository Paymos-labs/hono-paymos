import type { Context, Env, MiddlewareHandler } from "hono";
import { PaymosClient, type PaymosClientOptions } from "./client.js";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  verifyWebhookSignature,
  type WebhookVerificationFailureReason,
} from "./crypto.js";

export type PaymosWebhookEventType =
  | "invoice.awaiting_payment"
  | "invoice.confirming"
  | "invoice.underpaid_waiting"
  | "invoice.paid"
  | "invoice.paid_over"
  | "invoice.underpaid"
  | "invoice.expired"
  | "invoice.cancelled"
  | "invoice.paid_late"
  | "withdrawal.created"
  | "withdrawal.processing"
  | "withdrawal.completed"
  | "withdrawal.failed"
  | "withdrawal.cancelled"
  | "withdrawal.completion_rewound"
  | "payment_channel.deposit.confirming"
  | "payment_channel.deposit.reorged"
  | "payment_channel.deposit.confirmed"
  | (string & {});

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export type PaymosWebhookErrorCode =
  | WebhookVerificationFailureReason
  | "missing_signature"
  | "invalid_utf8"
  | "invalid_json"
  | "invalid_payload";

export interface PaymosWebhookErrorContext {
  readonly status: 400 | 401;
  readonly code: PaymosWebhookErrorCode;
  readonly message: string;
  readonly reason?: WebhookVerificationFailureReason;
}

export type WebhookSecretResolver<E extends Env = any> =
  | string
  | ((c: Context<E>) => string | undefined | null | Promise<string | undefined | null>);

export interface PaymosWebhookOptions<E extends Env = any> {
  /**
   * Paymos webhook signing secret (`whsec_...`), or a context resolver for runtimes such as
   * Cloudflare Workers where secrets live on `c.env`.
   */
  secret: WebhookSecretResolver<E>;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Header carrying the Paymos signature. Defaults to `X-Webhook-Signature`. */
  signatureHeader?: string;
  /** Optional Unix timestamp in seconds (or clock function) for deterministic verification. */
  nowSeconds?: number | ((c: Context<E>) => number);
  /** Optional custom error responder. Defaults to JSON `{ error: { code, message } }`. */
  onError?: (error: PaymosWebhookErrorContext, c: Context<E>) => Response | Promise<Response>;
}

export type PaymosClientMiddlewareOptions<E extends Env = any> =
  | PaymosClient
  | PaymosClientOptions
  | ((
      c: Context<E>,
    ) => PaymosClient | PaymosClientOptions | Promise<PaymosClient | PaymosClientOptions>);

declare module "hono" {
  interface ContextVariableMap {
    paymos: PaymosClient;
    paymosWebhookEvent: PaymosWebhookEvent;
    paymosWebhookRawBody: string;
  }
}

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

async function respondWithWebhookError<E extends Env>(
  c: Context<E>,
  error: PaymosWebhookErrorContext,
  onError?: PaymosWebhookOptions<E>["onError"],
): Promise<Response> {
  if (onError) {
    return onError(error, c);
  }
  return c.json(
    {
      error: {
        code: error.code,
        message: error.message,
      },
    },
    error.status,
  );
}

/**
 * Hono middleware that reads the exact raw request bytes (`c.req.arrayBuffer()`), verifies
 * Paymos `X-Webhook-Signature` fail-closed using Web Crypto HMAC-SHA256 before UTF-8 decoding,
 * parses and validates the JSON object payload, and stores `paymosWebhookEvent` and
 * `paymosWebhookRawBody` on the Hono context.
 */
export function paymosWebhook<E extends Env = any>(
  options: PaymosWebhookOptions<E>,
): MiddlewareHandler<E> {
  const headerName = options?.signatureHeader?.trim() || PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  const toleranceSeconds = options?.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  return async (c, next) => {
    let secret: string | undefined | null;
    try {
      secret = typeof options?.secret === "function" ? await options.secret(c) : options?.secret;
    } catch {
      secret = undefined;
    }

    if (typeof secret !== "string" || secret.trim() === "") {
      return respondWithWebhookError(
        c,
        {
          status: 401,
          code: "empty_secret",
          reason: "empty_secret",
          message: "Webhook signing secret is not configured.",
        },
        options?.onError,
      );
    }

    const signatureHeader = c.req.header(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      return respondWithWebhookError(
        c,
        {
          status: 401,
          code: "missing_signature",
          message: `Missing ${headerName} header.`,
        },
        options?.onError,
      );
    }

    let nowSeconds: number | undefined;
    if (typeof options?.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds(c);
      } catch {
        return respondWithWebhookError(
          c,
          {
            status: 401,
            code: "invalid_timestamp",
            reason: "invalid_timestamp",
            message: "Reference Unix timestamp could not be determined.",
          },
          options?.onError,
        );
      }
    } else {
      nowSeconds = options?.nowSeconds;
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = new Uint8Array(await c.req.arrayBuffer());
    } catch {
      return respondWithWebhookError(
        c,
        {
          status: 400,
          code: "invalid_payload",
          message: "Unable to read webhook request body.",
        },
        options?.onError,
      );
    }

    const verification = await verifyWebhookSignature({
      secret,
      signatureHeader,
      rawBody: rawBytes,
      nowSeconds,
      toleranceSeconds,
    });

    if (!verification.valid) {
      return respondWithWebhookError(
        c,
        {
          status: 401,
          code: verification.reason,
          reason: verification.reason,
          message: verification.message,
        },
        options?.onError,
      );
    }

    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      return respondWithWebhookError(
        c,
        {
          status: 400,
          code: "invalid_utf8",
          message: "Webhook body is not valid UTF-8.",
        },
        options?.onError,
      );
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      return respondWithWebhookError(
        c,
        {
          status: 400,
          code: "invalid_json",
          message: "Webhook body is not valid JSON.",
        },
        options?.onError,
      );
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return respondWithWebhookError(
        c,
        {
          status: 400,
          code: "invalid_payload",
          message: "Webhook payload must be a JSON object.",
        },
        options?.onError,
      );
    }

    c.set("paymosWebhookEvent", parsed as PaymosWebhookEvent);
    c.set("paymosWebhookRawBody", rawBody);

    await next();
  };
}

/**
 * Hono middleware that attaches a configured `PaymosClient` instance to `c.get('paymos')`.
 * Accepts static options, an existing `PaymosClient`, or a per-request factory for Cloudflare Workers `c.env`.
 */
export function paymosClient<E extends Env = any>(
  options: PaymosClientMiddlewareOptions<E>,
): MiddlewareHandler<E> {
  if (typeof options === "function") {
    return async (c, next) => {
      const resolved = await options(c);
      const client = resolved instanceof PaymosClient ? resolved : new PaymosClient(resolved);
      c.set("paymos", client);
      await next();
    };
  }

  const client = options instanceof PaymosClient ? options : new PaymosClient(options);
  return async (c, next) => {
    c.set("paymos", client);
    await next();
  };
}
