import type { Context, Env, MiddlewareHandler } from "hono";
import { PaymosClient, PaymosConfigurationError, type PaymosClientOptions } from "./client.js";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  verifyWebhookSignature,
  type WebhookVerificationFailureReason,
} from "./crypto.js";

type PaymosEnvironment = "live" | "test";

function classifyCredentialEnvironment(value: unknown): PaymosEnvironment | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (/^(?:pk|rk|sk|whsec)_live_/i.test(trimmed)) {
    return "live";
  }
  if (/^(?:pk|rk|sk|whsec)_test_/i.test(trimmed)) {
    return "test";
  }
  return null;
}

function parseExplicitEnvironment(
  rawValue: unknown,
): { present: boolean; value: PaymosEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null };
  }
  if (typeof rawValue !== "string") {
    return { present: true, value: null };
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized === "") {
    return { present: false, value: null };
  }
  if (normalized === "live" || normalized === "production" || normalized === "prod") {
    return { present: true, value: "live" };
  }
  if (normalized === "test" || normalized === "sandbox") {
    return { present: true, value: "test" };
  }
  return { present: true, value: null };
}

function resolveWebhookEnvironment(sources: {
  environment?: unknown;
  apiKey?: unknown;
  clientEnvironment?: PaymosEnvironment | null;
  secret?: unknown;
}): { ok: true; expectedEnvironment: PaymosEnvironment | null } | { ok: false; message: string } {
  const parsedEnv = parseExplicitEnvironment(sources.environment);
  if (parsedEnv.present && parsedEnv.value === null) {
    return {
      ok: false,
      message: 'Configured Paymos environment must be "production"/"live" or "sandbox"/"test".',
    };
  }

  const detected = new Set<PaymosEnvironment>();
  if (parsedEnv.value !== null) {
    detected.add(parsedEnv.value);
  }
  const apiKeyEnv = classifyCredentialEnvironment(sources.apiKey);
  if (apiKeyEnv !== null) {
    detected.add(apiKeyEnv);
  }
  if (sources.clientEnvironment === "live" || sources.clientEnvironment === "test") {
    detected.add(sources.clientEnvironment);
  }
  const secretEnv = classifyCredentialEnvironment(sources.secret);
  if (secretEnv !== null) {
    detected.add(secretEnv);
  }

  if (detected.has("live") && detected.has("test")) {
    return {
      ok: false,
      message:
        "Webhook signing secret prefix conflicts with the configured Paymos API key or environment.",
    };
  }

  const expectedEnvironment =
    parsedEnv.value ?? apiKeyEnv ?? sources.clientEnvironment ?? secretEnv ?? null;
  return { ok: true, expectedEnvironment };
}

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
  | "invalid_payload"
  | "environment_mismatch";

export interface PaymosWebhookErrorContext {
  readonly status: 400 | 401 | 403;
  readonly code: PaymosWebhookErrorCode;
  readonly message: string;
  readonly reason?: WebhookVerificationFailureReason;
}

export type WebhookSecretResolver<E extends Env = any> =
  | string
  | ((c: Context<E>) => string | undefined | null | Promise<string | undefined | null>);

export type WebhookStringResolver<E extends Env = any> =
  | string
  | ((c: Context<E>) => string | undefined | null | Promise<string | undefined | null>);

export interface PaymosWebhookOptions<E extends Env = any> {
  /**
   * Paymos webhook signing secret (`whsec_...`), or a context resolver for runtimes such as
   * Cloudflare Workers where secrets live on `c.env`.
   */
  secret: WebhookSecretResolver<E>;
  /**
   * Optional Paymos API key (`pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`) or resolver
   * used to enforce webhook secret prefix and `data.is_test` environment parity.
   */
  apiKey?: WebhookStringResolver<E>;
  /**
   * Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`)
   * or context resolver.
   */
  environment?: WebhookStringResolver<E>;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number;
  /** Header carrying the Paymos signature. Defaults to `X-Webhook-Signature`. */
  signatureHeader?: string;
  /** Optional Unix timestamp in seconds (or clock function) for deterministic verification. */
  nowSeconds?: number | ((c: Context<E>) => number);
  /**
   * Optional custom error responder.
   * Defaults to an RFC 9457 `application/problem+json` response (`{ type, title, status, detail, code }`).
   */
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

const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#";

const HTTP_TITLES: Readonly<Record<400 | 401 | 403 | 413 | 500, string>> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  413: "Payload Too Large",
  500: "Internal Server Error",
};

interface PublicWebhookProblem {
  readonly code: string;
  readonly detail: string;
}

const DEFAULT_SIGNATURE_PROBLEM: PublicWebhookProblem = {
  code: "invalid_signature",
  detail: "Webhook signature verification failed.",
};

function mapPublicWebhookProblem(
  status: 400 | 401 | 403 | 413 | 500,
  code: string,
): PublicWebhookProblem {
  switch (code) {
    case "missing_signature":
      return {
        code: "missing_signature",
        detail: "Missing webhook signature header.",
      };
    case "malformed_header":
      return {
        code: "malformed_header",
        detail: "Webhook signature header is malformed.",
      };
    case "timestamp_skew":
      return {
        code: "timestamp_skew",
        detail: "Webhook timestamp is outside the allowed replay window.",
      };
    case "invalid_utf8":
      return {
        code: "invalid_utf8",
        detail: "Webhook body is not valid UTF-8.",
      };
    case "invalid_json":
      return {
        code: "invalid_json",
        detail: "Webhook body is not valid JSON.",
      };
    case "invalid_payload":
      return {
        code: "invalid_payload",
        detail: "Webhook payload must be a valid JSON object.",
      };
    case "environment_mismatch":
      return {
        code: "environment_mismatch",
        detail:
          "Webhook secret or event environment does not match the configured Paymos environment.",
      };
    // Mask internal configuration/clock failures and signature mismatches as generic invalid_signature
    // so internal server configuration never leaks on default 401 responses.
    case "empty_secret":
    case "missing_secret":
    case "invalid_tolerance":
    case "invalid_timestamp":
    case "signature_mismatch":
      return DEFAULT_SIGNATURE_PROBLEM;
    default:
      if (status === 401) {
        return DEFAULT_SIGNATURE_PROBLEM;
      }
      if (status === 403) {
        return {
          code: "environment_mismatch",
          detail:
            "Webhook secret or event environment does not match the configured Paymos environment.",
        };
      }
      return {
        code: "invalid_payload",
        detail: "Webhook payload must be a valid JSON object.",
      };
  }
}

function createProblemResponse(
  status: 400 | 401 | 403 | 413 | 500,
  publicCode: string,
  publicDetail: string,
): Response {
  const title = HTTP_TITLES[status] ?? (status >= 500 ? "Internal Server Error" : "Bad Request");
  return new Response(
    JSON.stringify({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${publicCode}`,
      title,
      status,
      detail: publicDetail,
      code: publicCode,
    }),
    {
      status,
      headers: {
        "content-type": "application/problem+json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      },
    },
  );
}

async function respondWithWebhookError<E extends Env>(
  c: Context<E>,
  status: 400 | 401 | 403,
  code: PaymosWebhookErrorCode,
  options?: {
    reason?: WebhookVerificationFailureReason;
    onError?: PaymosWebhookOptions<E>["onError"];
  },
): Promise<Response> {
  const publicProblem = mapPublicWebhookProblem(status, code);
  if (options?.onError) {
    const safeError: PaymosWebhookErrorContext =
      options.reason !== undefined
        ? {
            status,
            code,
            reason: options.reason,
            message: publicProblem.detail,
          }
        : {
            status,
            code,
            message: publicProblem.detail,
          };
    try {
      return await options.onError(safeError, c);
    } catch {
      return createProblemResponse(status, publicProblem.code, publicProblem.detail);
    }
  }
  return createProblemResponse(status, publicProblem.code, publicProblem.detail);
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

  const staticCheck = resolveWebhookEnvironment({
    secret: typeof options?.secret === "string" ? options.secret : undefined,
    apiKey: typeof options?.apiKey === "string" ? options.apiKey : undefined,
    environment: typeof options?.environment === "string" ? options.environment : undefined,
  });
  if (!staticCheck.ok) {
    throw new PaymosConfigurationError(staticCheck.message);
  }

  return async (c, next) => {
    let secret: string | undefined | null;
    try {
      secret = typeof options?.secret === "function" ? await options.secret(c) : options?.secret;
    } catch {
      secret = undefined;
    }

    if (typeof secret !== "string" || secret.trim() === "") {
      return respondWithWebhookError(c, 401, "empty_secret", {
        reason: "empty_secret",
        onError: options?.onError,
      });
    }

    const signatureHeader = c.req.header(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      return respondWithWebhookError(c, 401, "missing_signature", {
        onError: options?.onError,
      });
    }

    let nowSeconds: number | undefined;
    if (typeof options?.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds(c);
      } catch {
        return respondWithWebhookError(c, 401, "invalid_timestamp", {
          reason: "invalid_timestamp",
          onError: options?.onError,
        });
      }
    } else {
      nowSeconds = options?.nowSeconds;
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = new Uint8Array(await c.req.arrayBuffer());
    } catch {
      return respondWithWebhookError(c, 400, "invalid_payload", {
        onError: options?.onError,
      });
    }

    let verification: Awaited<ReturnType<typeof verifyWebhookSignature>>;
    try {
      verification = await verifyWebhookSignature({
        secret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
      });
    } catch {
      return respondWithWebhookError(c, 401, "signature_mismatch", {
        reason: "signature_mismatch",
        onError: options?.onError,
      });
    }

    if (!verification.valid) {
      return respondWithWebhookError(c, 401, verification.reason, {
        reason: verification.reason,
        onError: options?.onError,
      });
    }

    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      return respondWithWebhookError(c, 400, "invalid_utf8", {
        onError: options?.onError,
      });
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      return respondWithWebhookError(c, 400, "invalid_json", {
        onError: options?.onError,
      });
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return respondWithWebhookError(c, 400, "invalid_payload", {
        onError: options?.onError,
      });
    }

    let resolvedApiKey: string | undefined | null;
    if (typeof options?.apiKey === "function") {
      try {
        resolvedApiKey = await options.apiKey(c);
      } catch {
        return respondWithWebhookError(c, 403, "environment_mismatch", {
          onError: options?.onError,
        });
      }
    } else {
      resolvedApiKey = options?.apiKey;
    }

    let resolvedEnvironment: string | undefined | null;
    if (typeof options?.environment === "function") {
      try {
        resolvedEnvironment = await options.environment(c);
      } catch {
        return respondWithWebhookError(c, 403, "environment_mismatch", {
          onError: options?.onError,
        });
      }
    } else {
      resolvedEnvironment = options?.environment;
    }

    let contextClientEnvironment: PaymosEnvironment | null = null;
    try {
      const ctxClient = c.get("paymos");
      if (ctxClient && (ctxClient.environment === "live" || ctxClient.environment === "test")) {
        contextClientEnvironment = ctxClient.environment;
      }
    } catch {
      contextClientEnvironment = null;
    }

    const envResolution = resolveWebhookEnvironment({
      secret,
      apiKey: resolvedApiKey,
      environment: resolvedEnvironment,
      clientEnvironment: contextClientEnvironment,
    });
    if (!envResolution.ok) {
      return respondWithWebhookError(c, 403, "environment_mismatch", {
        onError: options?.onError,
      });
    }

    if (envResolution.expectedEnvironment !== null) {
      const eventRecord = parsed as Record<string, unknown>;
      const eventData =
        eventRecord.data !== null &&
        typeof eventRecord.data === "object" &&
        !Array.isArray(eventRecord.data)
          ? (eventRecord.data as Record<string, unknown>)
          : null;
      const expectedIsTest = envResolution.expectedEnvironment === "test";
      if (
        !eventData ||
        !Object.prototype.hasOwnProperty.call(eventData, "is_test") ||
        typeof eventData.is_test !== "boolean" ||
        eventData.is_test !== expectedIsTest
      ) {
        return respondWithWebhookError(c, 403, "environment_mismatch", {
          onError: options?.onError,
        });
      }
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
