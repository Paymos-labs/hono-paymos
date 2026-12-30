import {
  PAYMOS_TIMESTAMP_HEADER,
  canonicalizeQuery,
  encodePathSegment,
  signRequest,
} from "./crypto.js";

export const PAYMOS_API_BASE_URL = "https://api.paymos.io";
export const PAYMOS_USER_AGENT = "paymos-hono/1.0.1";

/** Accepted stablecoins (4). XAUT is gold-backed and listed separately. */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Accepted gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/** All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

/** All 13 mainnet networks supported for deposits. */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "PLASMA",
  "SUI",
] as const;

/** All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

export const PAYMOS_REFUND_MODES = ["full", "overpayment"] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type DepositNetworkCode = (typeof PAYMOS_DEPOSIT_NETWORKS)[number] | (string & {});
export type WithdrawalNetworkCode = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number] | (string & {});
export type InvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {});
export type RefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type WithdrawalStatus =
  | "created"
  | "pending_review"
  | "signed"
  | "cancelling"
  | "completed"
  | "failed"
  | "cancelled"
  | (string & {});

export interface InvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface InvoiceOrder {
  external_id: string;
  client_id?: string;
  amount: string;
  currency: string;
  network?: DepositNetworkCode;
  products?: InvoiceProduct[];
}

export interface InvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: "confirming" | "confirmed" | (string & {});
  created_at: number;
  confirmed_at?: number;
  required_confirmations?: number;
  estimated_confirmation_at?: number;
  explorer_url?: string;
}

export interface InvoicePayment {
  currency: string;
  network: DepositNetworkCode;
  chain_id?: number;
  contract_address?: string;
  expected: string;
  address?: string;
  exchange_rate?: string;
  paid?: string;
  remaining?: string;
  fee?: string;
  net?: string;
  transfers?: InvoiceTransfer[];
}

export interface Invoice {
  invoice_id: string;
  project_id: string;
  status: InvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: InvoiceOrder;
  payment?: InvoicePayment;
  created_at: number;
  updated_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string;
  status: InvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: string;
  network?: DepositNetworkCode;
  created_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListPage {
  items: InvoiceListItem[];
  next_cursor: string | null;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: DepositNetworkCode | null;
  customer_fee_percent?: number | null;
  client_id?: string | null;
  products?: InvoiceProduct[] | null;
}

export interface ListInvoicesParams {
  project_id?: string;
  limit?: number;
  cursor?: string;
  status?: InvoiceStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
}

export interface CreateRefundInput {
  invoice_id: string;
  mode: RefundMode;
  external_order_id: string;
}

export interface Refund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: "refund";
  mode: RefundMode;
  external_order_id: string;
  status: WithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: DepositNetworkCode;
  destination_address: string;
  first_sender: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
}

export interface RefundListPage {
  items: Refund[];
  next_cursor: string | null;
}

export interface ListRefundsParams {
  invoice_id?: string;
  status?: WithdrawalStatus[];
  created_from?: string;
  created_to?: string;
  cursor?: string;
  limit?: number;
}

export interface ProblemErrorItem {
  code: string;
  field?: string | null;
  message: string;
}

export interface ProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
  field?: string | null;
  errors?: ProblemErrorItem[];
  trace_id?: string;
}

export interface RetryOptions {
  maxRetries?: number;
  baseDelayMs?: number;
}

export interface PaymosClientOptions {
  apiKey: string;
  apiSecret: string;
  /** Defaults to `https://api.paymos.io` (used for both Sandbox `pk_test_*`/`rk_test_*` and Production `pk_live_*`/`rk_live_*`). */
  baseUrl?: string;
  timeoutMs?: number;
  retry?: RetryOptions | false;
  fetch?: typeof globalThis.fetch;
  clock?: () => number;
}

export interface RequestCallOptions {
  signal?: AbortSignal;
}

export interface RawRequestOptions {
  body?: unknown;
  query?: string;
  signal?: AbortSignal;
}

export class PaymosError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class PaymosConfigurationError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly field: string | null | undefined;
  readonly errors: readonly ProblemErrorItem[];
  readonly traceId: string | undefined;
  readonly problem: ProblemDetails | null;
  readonly headers: Headers;
  readonly rawBody: string;

  constructor(
    status: number,
    message: string,
    problem: ProblemDetails | null,
    headers: Headers,
    rawBody: string,
  ) {
    super(message);
    this.status = status;
    this.problem = problem;
    this.code = problem?.code;
    this.title = problem?.title;
    this.detail = problem?.detail;
    this.field = problem?.field;
    this.errors = normalizeProblemErrors(problem?.errors);
    this.traceId = problem?.trace_id;
    this.headers = headers;
    this.rawBody = rawBody;
  }

  get retryAfterSeconds(): number | null {
    const ms = parseRetryAfterMs(this.headers.get("retry-after"));
    return ms === null ? null : Math.ceil(ms / 1000);
  }
}

const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_ACCEPTED_ASSETS);
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const NON_NEGATIVE_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;

export function isAcceptedCryptoAsset(currency: string): boolean {
  return ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase());
}

/**
 * Validates a non-negative decimal string with 1..20 integer digits and up to 18 fractional digits.
 * Accepts `"0"` and `"0.00"` (for example, zero-priced product line items).
 */
export function isValidNonNegativeDecimalAmount(value: string): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!NON_NEGATIVE_DECIMAL_RE.test(trimmed)) {
    return false;
  }
  return Number.isFinite(Number(trimmed));
}

/**
 * Validates a strictly positive decimal string with 1..20 integer digits and up to 18 fractional digits.
 */
export function isValidDecimalAmount(value: string): boolean {
  if (!isValidNonNegativeDecimalAmount(value)) {
    return false;
  }
  return /[1-9]/.test(value.trim());
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    octets.push(value);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isReservedOrPrivateIpv4(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 (unspecified / this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 (6to4 relay anycast)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function parseIpv6(rawHost: string): number[] | null {
  if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return null;
  let addr = rawHost.slice(1, -1).toLowerCase();
  if (addr === "" || addr.includes("%")) return null; // Reject zone identifiers

  let embeddedIpv4Groups: number[] = [];
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4(addr.slice(lastColon + 1));
    if (!ipv4) return null;
    embeddedIpv4Groups = [(ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]];
    addr = addr.slice(0, lastColon);
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const parseSide = (segment: string): number[] | null => {
    if (segment === "") return [];
    const groups: number[] = [];
    for (const part of segment.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(Number.parseInt(part, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;

  if (halves.length === 1) {
    const combined = [...left, ...embeddedIpv4Groups];
    return combined.length === 8 ? combined : null;
  }

  const right = parseSide(halves[1]!);
  if (!right) return null;
  const totalSpecified = left.length + right.length + embeddedIpv4Groups.length;
  if (totalSpecified >= 8) return null;
  const zeros = new Array<number>(8 - totalSpecified).fill(0);
  return [...left, ...zeros, ...right, ...embeddedIpv4Groups];
}

function isGlobalUnicastIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  // Only IANA Global Unicast 2000::/3 is permitted.
  // Automatically rejects ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, fc00::/7, fe80::/10, ff00::/8.
  if ((g0 & 0xe000) !== 0x2000) return false;
  if (g0 === 0x2001 && g1 === 0x0000) return false; // 2001::/32 Teredo
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return false; // 2001:2::/48 benchmarking
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0010) return false; // 2001:10::/28 ORCHID
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0020) return false; // 2001:20::/28 ORCHIDv2
  if (g0 === 0x2001 && g1 === 0x0db8) return false; // 2001:db8::/32 documentation
  if (g0 === 0x2002) return false; // 2002::/16 6to4
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return false; // 3fff::/20 documentation (RFC 9637)
  return true;
}

/**
 * Strict anti-SSRF validator for Paymos API base URLs.
 * Allows HTTPS public root URLs only (`https://api.paymos.io` by default); rejects cleartext `http://`,
 * userinfo, query strings, fragments, non-root paths, localhost/internal hosts, and private/loopback/
 * link-local/reserved IPv4 and IPv6 addresses.
 */
export function isValidBaseUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  if (/[\s\u0000-\u001f\u007f]/.test(rawUrl)) return false;

  const rawMatch = /^https:\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i.exec(rawUrl);
  if (!rawMatch) return false;
  const rawHost = rawMatch[1]!.toLowerCase();
  const rawPort = rawMatch[2];
  if (rawHost.includes("%")) return false;
  if (rawPort !== undefined) {
    if (rawPort.startsWith("0")) return false;
    const portNum = Number(rawPort);
    if (portNum < 1 || portNum > 65535) return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "/") return false;

  const host = parsed.hostname.toLowerCase();
  if (host === "") return false;

  if (host.startsWith("[") || host.includes(":")) {
    if (!rawHost.startsWith("[") || !rawHost.endsWith("]")) return false;
    const groups = parseIpv6(host);
    return groups !== null && isGlobalUnicastIpv6(groups);
  }

  const ipv4 = parseIpv4(host);
  if (ipv4 !== null) {
    // Reject hex, octal, shorthand, integer, or trailing-dot IPv4 encodings that WHATWG URL normalized.
    if (rawHost !== host) return false;
    return !isReservedOrPrivateIpv4(ipv4);
  }

  // Reject trailing dots (e.g. `localhost.` or `8.8.8.8.`) and non-public/internal domains.
  if (rawHost.endsWith(".") || host.endsWith(".") || host.startsWith(".") || host.includes("..")) {
    return false;
  }

  if (
    host === "localhost" ||
    host === "ip6-localhost" ||
    host === "ip6-loopback" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain")
  ) {
    return false;
  }

  // Require at least one dot for FQDNs (blocks single-label internal hosts like `metadata`, `redis`, `intranet`).
  if (!host.includes(".")) {
    return false;
  }

  // Reject all-numeric last labels (catches non-standard IP encodings).
  const labels = host.split(".");
  if (labels.some((label) => label.length === 0) || /^\d+$/.test(labels[labels.length - 1]!)) {
    return false;
  }

  return true;
}

export function normalizeBaseUrl(rawUrl: string): string {
  if (!isValidBaseUrl(rawUrl)) {
    throw new PaymosConfigurationError(
      "baseUrl must be a valid public HTTPS root URL (defaults to https://api.paymos.io).",
    );
  }
  return new URL(rawUrl).origin;
}

function requireValidApiKey(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || INVALID_API_KEY_RE.test(value)) {
    throw new PaymosConfigurationError(
      "apiKey must be a non-empty string without whitespace, control characters, or ':'.",
    );
  }
  return value;
}

function requireNonEmptySecret(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  return value;
}

function isIdempotentMethod(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

function isRetryable429Method(method: string): boolean {
  return isIdempotentMethod(method) || method === "POST";
}

function shouldRetry(method: string, status: number): boolean {
  return (
    (status === 429 && isRetryable429Method(method)) ||
    (status >= 500 && isIdempotentMethod(method))
  );
}

function backoffMs(baseDelayMs: number, attempt: number): number {
  return baseDelayMs * 2 ** Math.max(0, attempt - 1);
}

function parseRetryAfterMs(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed) * 1000;
  }
  const dateMs = Date.parse(trimmed);
  return Number.isNaN(dateMs) ? null : Math.max(0, dateMs - Date.now());
}

function parseProblemDetails(rawBody: string): ProblemDetails | null {
  if (rawBody.trim() === "") return null;
  try {
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as ProblemDetails;
  } catch {
    return null;
  }
}

function normalizeProblemErrors(rawErrors: unknown): ProblemErrorItem[] {
  if (!Array.isArray(rawErrors)) return [];
  const valid: ProblemErrorItem[] = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    const code = typeof record.code === "string" ? record.code : "";
    const message = typeof record.message === "string" ? record.message : "";
    const field =
      typeof record.field === "string" || record.field === null ? record.field : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

function buildApiError(status: number, rawBody: string, headers: Headers): PaymosApiError {
  const problem = parseProblemDetails(rawBody);
  if (problem) {
    const normalizedErrors = normalizeProblemErrors(problem.errors);
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
        : "";
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status})`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, headers, rawBody);
  }
  return new PaymosApiError(status, `Paymos API returned HTTP ${status}.`, null, headers, rawBody);
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  const error = new Error("The operation was aborted.");
  error.name = "AbortError";
  return error;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function normalizeInvoiceProduct(product: InvoiceProduct): InvoiceProduct {
  if (product === null || typeof product !== "object" || Array.isArray(product)) {
    throw new TypeError("Each invoice product item must be an object.");
  }
  if (typeof product.title !== "string" || product.title.trim() === "") {
    throw new TypeError("Invoice product title must be a non-empty string.");
  }
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new TypeError("Invoice product quantity must be a positive integer.");
  }
  if (
    typeof product.unit_amount !== "string" ||
    !isValidNonNegativeDecimalAmount(product.unit_amount)
  ) {
    throw new TypeError("Invoice product unit_amount must be a non-negative decimal string.");
  }
  const normalized: InvoiceProduct = {
    title: product.title.trim(),
    quantity: product.quantity,
    unit_amount: product.unit_amount.trim(),
  };
  if (product.description !== undefined && product.description !== null) {
    normalized.description = product.description;
  }
  return normalized;
}

/**
 * Edge-compatible, zero-dependency Paymos Merchant API client built exclusively on Web Standards
 * (`crypto.subtle`, `TextEncoder`, `fetch`).
 */
export class PaymosClient {
  private readonly apiKey: string;
  private readonly apiSecret: string;
  readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly baseDelayMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly clock: () => number;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }
    this.apiKey = requireValidApiKey(options.apiKey);
    this.apiSecret = requireNonEmptySecret(options.apiSecret, "apiSecret");
    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL);
    this.timeoutMs = options.timeoutMs ?? 20_000;
    if (!Number.isSafeInteger(this.timeoutMs) || this.timeoutMs <= 0) {
      throw new PaymosConfigurationError("timeoutMs must be a positive integer.");
    }
    this.maxRetries = options.retry === false ? 0 : (options.retry?.maxRetries ?? 2);
    this.baseDelayMs = options.retry === false ? 0 : (options.retry?.baseDelayMs ?? 150);
    if (!Number.isSafeInteger(this.maxRetries) || this.maxRetries < 0) {
      throw new PaymosConfigurationError("retry.maxRetries must be a non-negative integer.");
    }
    if (!Number.isSafeInteger(this.baseDelayMs) || this.baseDelayMs < 0) {
      throw new PaymosConfigurationError("retry.baseDelayMs must be a non-negative integer.");
    }
    const fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Web Fetch implementation is required.");
    }
    this.fetchImpl = fetchImpl;
    this.clock = options.clock ?? Date.now;
  }

  /**
   * Safe environment indicator inferred from the configured API key prefix
   * (`"live"` for `*_live_*`, `"test"` for `*_test_*`, or `null` when unprefixed).
   */
  get environment(): "live" | "test" | null {
    if (/^(?:pk|rk)_live_/i.test(this.apiKey)) {
      return "live";
    }
    if (/^(?:pk|rk)_test_/i.test(this.apiKey)) {
      return "test";
    }
    return null;
  }

  /**
   * Executes a signed HTTP request against the Paymos Merchant API (`/v1/*`).
   * Retries idempotent methods on transport errors and 5xx, and retries 429 on GET/HEAD/OPTIONS/POST.
   */
  async request<T>(method: string, path: string, options?: RawRequestOptions): Promise<T> {
    if (
      typeof method !== "string" ||
      method.length === 0 ||
      /[\u0000-\u001f\u007f\s]/.test(method) ||
      !/^[A-Za-z]+$/.test(method)
    ) {
      throw new TypeError("HTTP method must be a non-empty ASCII token without whitespace or control characters.");
    }
    if (
      typeof path !== "string" ||
      !path.startsWith("/") ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
      /[?#\s\u0000-\u001f\u007f]/.test(path)
    ) {
      throw new TypeError(
        "Request path must start with '/' and must not contain dot-segments, '?', '#', whitespace, or control characters.",
      );
    }
    const upperMethod = method.toUpperCase();
    const rawQuery = options?.query;
    let query = "";
    if (rawQuery !== undefined && rawQuery !== "" && rawQuery !== "?") {
      if (typeof rawQuery !== "string" || /[#\u0000-\u001f\u007f]/.test(rawQuery)) {
        throw new TypeError("Request query must not contain '#' or control characters.");
      }
      query = rawQuery.startsWith("?") ? rawQuery : `?${rawQuery}`;
    }
    const bodyText = options?.body === undefined ? "" : JSON.stringify(options.body);
    const externalSignal = options?.signal;
    const url = `${this.baseUrl}${path}${query}`;
    let attempt = 0;

    while (true) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal);
      }

      const timestamp = Math.floor(this.clock() / 1000).toString();
      const signed = await signRequest({
        apiKey: this.apiKey,
        apiSecret: this.apiSecret,
        timestamp,
        method: upperMethod,
        path,
        query,
        body: bodyText,
      });

      const headers = new Headers({
        Authorization: signed.authorization,
        [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });
      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
      const onExternalAbort = () => controller.abort(externalSignal?.reason);
      externalSignal?.addEventListener("abort", onExternalAbort, { once: true });
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          signal: controller.signal,
          redirect: "manual",
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const response = await this.fetchImpl(url, init);
        if (externalSignal?.aborted) {
          await response.body?.cancel().catch(() => undefined);
          throw createAbortError(externalSignal);
        }

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API returned unexpected HTTP redirect (${response.status || "opaque"}); redirects are disabled.`,
          );
        }

        if (shouldRetry(upperMethod, response.status) && attempt < this.maxRetries) {
          const retryAfter = parseRetryAfterMs(response.headers.get("retry-after"));
          await response.body?.cancel().catch(() => undefined);
          attempt += 1;
          retryDelayMs = Math.max(backoffMs(this.baseDelayMs, attempt), retryAfter ?? 0);
        } else {
          let responseText: string;
          try {
            responseText = await response.text();
          } catch (error) {
            if (externalSignal?.aborted) {
              throw createAbortError(externalSignal);
            }
            throw new PaymosError(
              `Paymos request failed while reading response: ${formatError(error)}`,
              { cause: error },
            );
          }

          if (!response.ok) {
            throw buildApiError(response.status, responseText, response.headers);
          }

          if (responseText === "") {
            return {} as T;
          }

          try {
            return JSON.parse(responseText) as T;
          } catch (error) {
            throw new PaymosError("Paymos API returned invalid JSON.", { cause: error });
          }
        }
      } catch (error) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal);
        }
        if (error instanceof PaymosError) throw error;
        if (attempt >= this.maxRetries || !isIdempotentMethod(upperMethod)) {
          throw new PaymosError(`Paymos request failed: ${formatError(error)}`, { cause: error });
        }
        attempt += 1;
        retryDelayMs = backoffMs(this.baseDelayMs, attempt);
      } finally {
        clearTimeout(timeout);
        externalSignal?.removeEventListener("abort", onExternalAbort);
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await sleep(retryDelayMs, externalSignal);
      }
    }
  }

  /**
   * Creates an invoice via `POST /v1/invoices`.
   * Fiat-priced invoices automatically omit `network` on the wire.
   */
  createInvoice(input: CreateInvoiceInput, options?: RequestCallOptions): Promise<Invoice> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Invoice input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Invoice amount must be a positive decimal string (e.g. '47.00').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 128
    ) {
      throw new TypeError(
        "external_order_id must be a non-empty string of 1 to 128 UTF-16 code units.",
      );
    }
    const externalOrderId = input.external_order_id.trim();

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    // Fiat-priced invoices MUST omit `network`; only crypto-priced invoices may pin a deposit network.
    if (
      isAcceptedCryptoAsset(currency) &&
      input.network !== undefined &&
      input.network !== null &&
      input.network.trim() !== ""
    ) {
      payload.network = input.network.trim().toUpperCase();
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new TypeError("customer_fee_percent must be an integer between 0 and 100.");
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (input.client_id !== undefined && input.client_id !== null && input.client_id.trim() !== "") {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new TypeError("products must contain between 1 and 50 items when provided.");
        }
        payload.products = input.products.map(normalizeInvoiceProduct);
      } else {
        throw new TypeError("products must be an array or null.");
      }
    }

    return this.request<Invoice>("POST", "/v1/invoices", {
      body: payload,
      signal: options?.signal,
    });
  }

  /**
   * Lists invoices via `GET /v1/invoices` with RFC 3986 sorted query parameters.
   */
  listInvoices(
    params: ListInvoicesParams = {},
    options?: RequestCallOptions,
  ): Promise<InvoiceListPage> {
    const query = canonicalizeQuery({
      project_id: params.project_id?.trim() || undefined,
      limit: params.limit,
      cursor: params.cursor,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    });
    return this.request<InvoiceListPage>("GET", "/v1/invoices", {
      query,
      signal: options?.signal,
    });
  }

  /**
   * Fetches an invoice by ID via `GET /v1/invoices/{id}`.
   */
  getInvoice(invoiceId: string, options?: RequestCallOptions): Promise<Invoice> {
    const id = requireResourceId(invoiceId, "invoice_id");
    return this.request<Invoice>("GET", `/v1/invoices/${encodePathSegment(id)}`, {
      signal: options?.signal,
    });
  }

  /**
   * Cancels an invoice via `POST /v1/invoices/{id}/cancel`.
   * Requires a non-empty `reason` of 1–500 UTF-16 code units.
   */
  cancelInvoice(invoiceId: string, reason: string, options?: RequestCallOptions): Promise<Invoice> {
    const id = requireResourceId(invoiceId, "invoice_id");
    if (typeof reason !== "string" || reason.trim().length === 0 || reason.length > 500) {
      throw new TypeError("Cancellation reason must be a non-empty string of 1 to 500 UTF-16 code units.");
    }
    return this.request<Invoice>("POST", `/v1/invoices/${encodePathSegment(id)}/cancel`, {
      body: { reason: reason.trim() },
      signal: options?.signal,
    });
  }

  /**
   * Creates a server-calculated invoice refund via `POST /v1/refunds`.
   * Requires `invoice_id`, `mode` (`"full"` or `"overpayment"`), and `external_order_id` (1–200 UTF-16 code units).
   */
  createRefund(input: CreateRefundInput, options?: RequestCallOptions): Promise<Refund> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Refund input is required.");
    }
    const invoiceId = requireNonEmptyField(input.invoice_id, "invoice_id");
    if (input.mode !== "full" && input.mode !== "overpayment") {
      throw new TypeError("Refund mode must be 'full' or 'overpayment'.");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new TypeError(
        "Refund external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.",
      );
    }

    return this.request<Refund>("POST", "/v1/refunds", {
      body: {
        invoice_id: invoiceId,
        mode: input.mode,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options?.signal,
    });
  }

  /**
   * Fetches a refund by ID via `GET /v1/refunds/{id}`.
   */
  getRefund(refundId: string, options?: RequestCallOptions): Promise<Refund> {
    const id = requireResourceId(refundId, "refund_id");
    return this.request<Refund>("GET", `/v1/refunds/${encodePathSegment(id)}`, {
      signal: options?.signal,
    });
  }

  /**
   * Lists refunds via `GET /v1/refunds`.
   */
  listRefunds(
    params: ListRefundsParams = {},
    options?: RequestCallOptions,
  ): Promise<RefundListPage> {
    const query = canonicalizeQuery({
      invoice_id: params.invoice_id?.trim() || undefined,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<RefundListPage>("GET", "/v1/refunds", {
      query,
      signal: options?.signal,
    });
  }

  /**
   * Fetches Paymos server time via `GET /v1/time`.
   */
  getTime(options?: RequestCallOptions): Promise<{ server_time: number }> {
    return this.request<{ server_time: number }>("GET", "/v1/time", {
      signal: options?.signal,
    });
  }
}

function requireNonEmptyField(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function requireResourceId(value: unknown, fieldName: string): string {
  const trimmed = requireNonEmptyField(value, fieldName);
  if (trimmed === "." || trimmed === "..") {
    throw new TypeError(`${fieldName} must not be a "." or ".." dot-segment.`);
  }
  return trimmed;
}
