import { randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SCHEMA_SQL } from "../src/idempotency.js";
import { FakeProvider, buildApp } from "../src/server.js";

const MERCHANT = "merchant_42";
const ORDER = { orderId: "ord_1001", amountCents: 4990, currency: "EUR" };

let pool: pg.Pool;
const openApps: FastifyInstance[] = [];

beforeAll(async () => {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new Error("DATABASE_URL is not set: start docker compose and follow the README");
  pool = new pg.Pool({ connectionString, max: 20 });
  await pool.query(SCHEMA_SQL);
});

beforeEach(async () => {
  await pool.query("TRUNCATE idempotency_keys, payments");
});

afterEach(async () => {
  await Promise.all(openApps.splice(0).map((app) => app.close()));
});

afterAll(async () => {
  await pool?.end();
});

function setup(latencyMs = 0) {
  const provider = new FakeProvider(latencyMs);
  const app = buildApp({ pool, provider, lockTimeoutSeconds: 30 });
  openApps.push(app);
  return { app, provider };
}

function pay(app: FastifyInstance, key: string | undefined, body: object = ORDER, merchantId = MERCHANT) {
  const headers: Record<string, string> = { "x-merchant-id": merchantId };
  if (key !== undefined) headers["idempotency-key"] = key;
  return app.inject({ method: "POST", url: "/payments", headers, payload: body });
}

async function countPayments(): Promise<number> {
  const { rows } = await pool.query<{ n: string }>("SELECT count(*) AS n FROM payments");
  return Number(rows[0]?.n ?? 0);
}

describe("POST /payments with Idempotency-Key", () => {
  it("a retry after a timeout returns the same payment and charges only once", async () => {
    const { app, provider } = setup();
    const key = randomUUID();

    const first = await pay(app, key);
    const retry = await pay(app, key);

    expect(first.statusCode).toBe(201);
    expect(retry.statusCode).toBe(201);
    expect(retry.json()).toEqual(first.json());
    expect(retry.headers["idempotent-replayed"]).toBe("true");
    expect(provider.createdCharges).toBe(1);
    expect(await countPayments()).toBe(1);
  });

  it("concurrent requests with the same key: only one is executed", async () => {
    // PSP latency: all requests arrive while the first one is still in progress.
    const { app, provider } = setup(200);
    const key = randomUUID();

    const responses = await Promise.all(Array.from({ length: 5 }, () => pay(app, key)));
    const codes = responses.map((r) => r.statusCode).sort();

    expect(codes).toEqual([201, 409, 409, 409, 409]);
    expect(provider.createdCharges).toBe(1);

    // Once execution has finished, the retry gets the stored response.
    const retry = await pay(app, key);
    expect(retry.statusCode).toBe(201);
    expect(retry.headers["idempotent-replayed"]).toBe("true");
    expect(await countPayments()).toBe(1);
  });

  it("same key with a different payload: 422 and no new charge", async () => {
    const { app, provider } = setup();
    const key = randomUUID();

    await pay(app, key);
    const reused = await pay(app, key, { ...ORDER, amountCents: 9990 });

    expect(reused.statusCode).toBe(422);
    expect(reused.json()).toMatchObject({ error: "idempotency_key_reused" });
    expect(provider.createdCharges).toBe(1);
  });

  it("PSP response lost after the charge: the retry does not charge twice", async () => {
    const { app, provider } = setup();
    provider.failNext("after_charge");
    const key = randomUUID();

    const first = await pay(app, key);
    expect(first.statusCode).toBe(503);
    // The charge happened, but our server doesn't know it yet.
    expect(provider.createdCharges).toBe(1);
    expect(await countPayments()).toBe(0);

    const retry = await pay(app, key);
    expect(retry.statusCode).toBe(201);
    expect(provider.createdCharges).toBe(1);
    expect(await countPayments()).toBe(1);
  });

  it("a decline is final: a retry with the same key gets the same 402", async () => {
    const { app, provider } = setup();
    const key = randomUUID();
    const bigOrder = { ...ORDER, amountCents: 2_000_000 };

    const first = await pay(app, key, bigOrder);
    const retry = await pay(app, key, bigOrder);

    expect(first.statusCode).toBe(402);
    expect(retry.statusCode).toBe(402);
    expect(retry.headers["idempotent-replayed"]).toBe("true");
    expect(provider.createdCharges).toBe(0);
  });

  it("keys are isolated per merchant", async () => {
    const { app, provider } = setup();
    const key = randomUUID();

    const a = await pay(app, key, ORDER, "merchant_a");
    const b = await pay(app, key, ORDER, "merchant_b");

    expect(a.statusCode).toBe(201);
    expect(b.statusCode).toBe(201);
    expect(a.json().id).not.toBe(b.json().id);
    expect(provider.createdCharges).toBe(2);
  });

  it("without an Idempotency-Key the request is rejected before reaching the PSP", async () => {
    const { app, provider } = setup();

    const res = await pay(app, undefined);

    expect(res.statusCode).toBe(400);
    expect(provider.createdCharges).toBe(0);
  });
});
