import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import Fastify, { type FastifyInstance, type FastifyReply } from "fastify";
import pg from "pg";
import {
  IdempotencyStore,
  SCHEMA_SQL,
  hashRequest,
  isValidIdempotencyKey,
  type ExistingKeyOutcome,
  type StoredResponse,
} from "./idempotency.js";

// ---------- Domain ----------

export interface PaymentRequest {
  orderId: string;
  amountCents: number;
  currency: string;
}

export type ChargeResult =
  | { status: "succeeded"; chargeId: string }
  | { status: "declined"; reason: string };

export interface PaymentProvider {
  charge(input: { idempotencyKey: string; amountCents: number; currency: string }): Promise<ChargeResult>;
}

/** "I don't know whether it went through" outcome: timeout, 5xx, network error. */
export class TransientProviderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TransientProviderError";
  }
}

/**
 * Fake PSP with the property that matters: it deduplicates by idempotency key.
 * It can simulate a failure BEFORE the charge or AFTER it (charge made, response lost):
 * the latter is the case that actually causes double charges.
 */
export class FakeProvider implements PaymentProvider {
  private readonly charges = new Map<string, ChargeResult>();
  private readonly pendingFailures: Array<"before_charge" | "after_charge"> = [];

  constructor(private readonly latencyMs = 0) {}

  failNext(mode: "before_charge" | "after_charge"): void {
    this.pendingFailures.push(mode);
  }

  /** Number of real charges created: this is the value the tests check. */
  get createdCharges(): number {
    return [...this.charges.values()].filter((c) => c.status === "succeeded").length;
  }

  async charge(input: { idempotencyKey: string; amountCents: number; currency: string }): Promise<ChargeResult> {
    if (this.latencyMs > 0) await sleep(this.latencyMs);
    const failure = this.pendingFailures.shift();
    if (failure === "before_charge") throw new TransientProviderError("simulated PSP timeout");

    const result =
      this.charges.get(input.idempotencyKey) ??
      (input.amountCents > 1_000_000
        ? ({ status: "declined", reason: "amount_limit_exceeded" } as const)
        : ({ status: "succeeded", chargeId: `ch_${randomUUID()}` } as const));
    this.charges.set(input.idempotencyKey, result);

    if (failure === "after_charge") throw new TransientProviderError("response lost after the charge");
    return result;
  }
}

// ---------- HTTP ----------

const paymentBodySchema = {
  type: "object",
  required: ["orderId", "amountCents", "currency"],
  additionalProperties: false,
  properties: {
    orderId: { type: "string", minLength: 1, maxLength: 64 },
    amountCents: { type: "integer", minimum: 1 },
    currency: { type: "string", pattern: "^[A-Z]{3}$" },
  },
} as const;

/** 409 and 422 follow the IETF draft on the Idempotency-Key header. */
function sendExistingOutcome(reply: FastifyReply, outcome: ExistingKeyOutcome): FastifyReply {
  switch (outcome.kind) {
    case "replay":
      return reply
        .code(outcome.response.statusCode)
        .header("idempotent-replayed", "true")
        .send(outcome.response.body);
    case "in_progress":
      return reply
        .code(409)
        .header("retry-after", "1")
        .send({ error: "request_in_progress", message: "A request with this key is still being processed" });
    case "mismatch":
      return reply
        .code(422)
        .send({ error: "idempotency_key_reused", message: "Key already used with a different payload" });
  }
}

export interface AppDeps {
  pool: pg.Pool;
  provider: PaymentProvider;
  lockTimeoutSeconds?: number;
  logger?: boolean;
}

export function buildApp(deps: AppDeps): FastifyInstance {
  const app = Fastify({ logger: deps.logger ?? false });
  const store = new IdempotencyStore(deps.pool, deps.lockTimeoutSeconds ?? 30);

  app.post<{ Body: PaymentRequest }>("/payments", { schema: { body: paymentBodySchema } }, async (request, reply) => {
    // Demo only: in production the merchant comes from authentication (API key or JWT), never from an arbitrary header.
    const merchantId = request.headers["x-merchant-id"];
    if (typeof merchantId !== "string" || merchantId.length === 0) {
      return reply.code(401).send({ error: "unauthenticated" });
    }

    const key = request.headers["idempotency-key"];
    if (!isValidIdempotencyKey(key)) {
      return reply.code(400).send({
        error: "idempotency_key_required",
        message: "Missing or invalid Idempotency-Key header (8-255 characters from A-Z, a-z, 0-9, _ and -)",
      });
    }

    const requestHash = hashRequest("POST", "/payments", request.body);
    const claim = await store.claim(merchantId, key, requestHash);
    if (claim.kind !== "acquired") return sendExistingOutcome(reply, claim);

    const { orderId, amountCents, currency } = request.body;

    let charge: ChargeResult;
    try {
      // Derived key propagated to the PSP: a crash between the charge and the save
      // does not produce a second charge on retry.
      charge = await deps.provider.charge({ idempotencyKey: `${merchantId}:${key}`, amountCents, currency });
    } catch (err) {
      // Unknown outcome: no final response, just release the lock.
      await store.release(merchantId, key);
      if (err instanceof TransientProviderError) {
        request.log.warn({ err }, "PSP unavailable, key released for retry");
        return reply.code(503).header("retry-after", "2").send({ error: "provider_unavailable" });
      }
      throw err;
    }

    let response: StoredResponse;
    let persist: ((tx: pg.PoolClient) => Promise<void>) | undefined;

    if (charge.status === "declined") {
      // A decline is a final outcome and must be stored.
      // To retry with a different card, the client generates a NEW key.
      response = { statusCode: 402, body: { status: "declined", reason: charge.reason, orderId } };
    } else {
      const paymentId = `pay_${randomUUID()}`;
      const chargeId = charge.chargeId;
      response = {
        statusCode: 201,
        body: { id: paymentId, status: "succeeded", orderId, amountCents, currency, chargeId },
      };
      persist = async (tx) => {
        await tx.query(
          `INSERT INTO payments (id, merchant_id, order_id, amount_cents, currency, psp_charge_id)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [paymentId, merchantId, orderId, amountCents, currency, chargeId],
        );
      };
    }

    const stored = await store.complete(merchantId, key, response, persist);
    if (!stored) {
      // Another worker completed the key before us: return its response.
      return sendExistingOutcome(reply, await store.lookup(merchantId, key, requestHash));
    }
    return reply.code(response.statusCode).send(response.body);
  });

  return app;
}

// ---------- Startup ----------

function intFromEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0) throw new Error(`${name} must be an integer >= 0, got: ${raw}`);
  return value;
}

async function main(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) throw new Error("DATABASE_URL is not set (see README)");

  const port = intFromEnv("PORT", 3000);
  const lockTimeoutSeconds = intFromEnv("LOCK_TIMEOUT_SECONDS", 30);
  const keyTtlHours = intFromEnv("KEY_TTL_HOURS", 24);
  const pspLatencyMs = intFromEnv("PSP_LATENCY_MS", 2000);

  const pool = new pg.Pool({ connectionString: databaseUrl, max: 20 });
  await pool.query(SCHEMA_SQL);

  const app = buildApp({ pool, provider: new FakeProvider(pspLatencyMs), lockTimeoutSeconds, logger: true });
  const store = new IdempotencyStore(pool, lockTimeoutSeconds);

  // Hourly cleanup of expired keys. In production, a separate scheduled job is preferable.
  const purgeTimer = setInterval(() => {
    store
      .purgeOlderThan(keyTtlHours)
      .then((purged) => app.log.info({ purged }, "expired idempotency keys deleted"))
      .catch((err: unknown) => app.log.error({ err }, "idempotency key cleanup failed"));
  }, 60 * 60 * 1000);
  purgeTimer.unref();

  const shutdown = async (): Promise<void> => {
    clearInterval(purgeTimer);
    await app.close();
    await pool.end();
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());

  await app.listen({ port, host: "0.0.0.0" });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err: unknown) => {
    console.error(err);
    process.exit(1);
  });
}
