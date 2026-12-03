import { createHash } from "node:crypto";
import type { Pool, PoolClient } from "pg";

/**
 * Minimal schema. In production this would live in a versioned migration;
 * here it uses IF NOT EXISTS so it can run on every startup.
 */
export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS idempotency_keys (
  merchant_id    text        NOT NULL,
  idem_key       text        NOT NULL,
  request_hash   text        NOT NULL,
  status         text        NOT NULL CHECK (status IN ('in_progress', 'completed')),
  locked_at      timestamptz,
  response_code  integer,
  response_body  jsonb,
  created_at     timestamptz NOT NULL DEFAULT now(),
  completed_at   timestamptz,
  -- The key is unique PER MERCHANT: two different clients may generate the same value.
  PRIMARY KEY (merchant_id, idem_key)
);

CREATE INDEX IF NOT EXISTS idempotency_keys_created_at_idx ON idempotency_keys (created_at);

CREATE TABLE IF NOT EXISTS payments (
  id             text        PRIMARY KEY,
  merchant_id    text        NOT NULL,
  order_id       text        NOT NULL,
  amount_cents   bigint      NOT NULL CHECK (amount_cents > 0),
  currency       char(3)     NOT NULL,
  -- Second safety net: the same PSP charge cannot produce two payments.
  psp_charge_id  text        NOT NULL UNIQUE,
  created_at     timestamptz NOT NULL DEFAULT now()
);
`;

// We accept UUIDs or opaque URL-safe strings. 255 characters is enough and limits abuse.
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{8,255}$/;

export function isValidIdempotencyKey(value: unknown): value is string {
  return typeof value === "string" && IDEMPOTENCY_KEY_PATTERN.test(value);
}

export interface StoredResponse {
  statusCode: number;
  body: unknown;
}

/** Outcome when the key already exists and we cannot execute. */
export type ExistingKeyOutcome =
  | { kind: "replay"; response: StoredResponse }
  | { kind: "in_progress" }
  | { kind: "mismatch" };

export type ClaimResult = { kind: "acquired" } | ExistingKeyOutcome;

/**
 * Sorts object keys recursively: {a,b} and {b,a} must produce
 * the same hash, otherwise a client that serializes keys in a different
 * order would get an unjustified 422.
 */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, canonicalize(record[key])]),
    );
  }
  return value;
}

/** Request fingerprint: used to reject reuse of the same key with a different payload. */
export function hashRequest(method: string, route: string, body: unknown): string {
  return createHash("sha256")
    .update(`${method.toUpperCase()} ${route}\n${JSON.stringify(canonicalize(body))}`)
    .digest("hex");
}

interface KeyRow {
  request_hash: string;
  status: "in_progress" | "completed";
  response_code: number | null;
  response_body: unknown;
}

export class IdempotencyStore {
  constructor(
    private readonly pool: Pool,
    private readonly lockTimeoutSeconds: number,
  ) {
    if (!Number.isInteger(lockTimeoutSeconds) || lockTimeoutSeconds <= 0) {
      throw new RangeError("lockTimeoutSeconds must be a positive integer");
    }
  }

  /**
   * Tries to become the "owner" of the execution for this key.
   *
   * A single atomic statement handles three cases:
   * - new key                 -> INSERT, the request executes;
   * - key in progress but with an expired or released lock (crash, transient error)
   *                           -> lock UPDATE, the request executes again;
   * - every other case        -> no row returned, we read the state.
   * Concurrency is resolved by the PK constraint: two simultaneous INSERTs cannot both win.
   */
  async claim(merchantId: string, key: string, requestHash: string): Promise<ClaimResult> {
    const claimed = await this.pool.query(
      `INSERT INTO idempotency_keys (merchant_id, idem_key, request_hash, status, locked_at)
       VALUES ($1, $2, $3, 'in_progress', clock_timestamp())
       ON CONFLICT (merchant_id, idem_key) DO UPDATE
         SET locked_at = clock_timestamp()
         WHERE idempotency_keys.status = 'in_progress'
           AND idempotency_keys.request_hash = EXCLUDED.request_hash
           AND (idempotency_keys.locked_at IS NULL
                OR idempotency_keys.locked_at < clock_timestamp() - ($4::int * interval '1 second'))
       RETURNING idem_key`,
      [merchantId, key, requestHash, this.lockTimeoutSeconds],
    );
    if (claimed.rowCount === 1) return { kind: "acquired" };
    return this.lookup(merchantId, key, requestHash);
  }

  /** Reads the state of an existing key without trying to acquire it. */
  async lookup(merchantId: string, key: string, requestHash: string): Promise<ExistingKeyOutcome> {
    const { rows } = await this.pool.query<KeyRow>(
      `SELECT request_hash, status, response_code, response_body
         FROM idempotency_keys
        WHERE merchant_id = $1 AND idem_key = $2`,
      [merchantId, key],
    );
    const row = rows[0];
    // Row is gone (e.g. deleted by the TTL cleanup just now): ask the client to retry.
    if (!row) return { kind: "in_progress" };
    if (row.request_hash !== requestHash) return { kind: "mismatch" };
    if (row.status === "completed" && row.response_code !== null) {
      return { kind: "replay", response: { statusCode: row.response_code, body: row.response_body } };
    }
    return { kind: "in_progress" };
  }

  /**
   * Saves the final response and, in the SAME transaction, the domain side effects
   * (e.g. the row in payments). Either both are saved or neither is.
   * Returns false if another worker has already completed the key.
   */
  async complete(
    merchantId: string,
    key: string,
    response: StoredResponse,
    persist?: (tx: PoolClient) => Promise<void>,
  ): Promise<boolean> {
    const tx = await this.pool.connect();
    try {
      await tx.query("BEGIN");
      // Update the key FIRST: the row lock serializes two workers that
      // complete the same key (rare case: lock expired and taken over by another worker).
      const updated = await tx.query(
        `UPDATE idempotency_keys
            SET status = 'completed',
                locked_at = NULL,
                response_code = $3,
                response_body = $4,
                completed_at = clock_timestamp()
          WHERE merchant_id = $1 AND idem_key = $2 AND status = 'in_progress'`,
        [merchantId, key, response.statusCode, JSON.stringify(response.body)],
      );
      if (updated.rowCount !== 1) {
        await tx.query("ROLLBACK");
        return false;
      }
      if (persist) await persist(tx);
      await tx.query("COMMIT");
      return true;
    } catch (err) {
      await tx.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      tx.release();
    }
  }

  /**
   * Uncertain outcome (PSP timeout or 5xx): we don't save any response, we only
   * release the lock. The client's retry can execute again right away, reusing the same key with the PSP.
   */
  async release(merchantId: string, key: string): Promise<void> {
    await this.pool.query(
      `UPDATE idempotency_keys SET locked_at = NULL
        WHERE merchant_id = $1 AND idem_key = $2 AND status = 'in_progress'`,
      [merchantId, key],
    );
  }

  /** TTL cleanup: the window must exceed the maximum duration of client retries. */
  async purgeOlderThan(hours: number): Promise<number> {
    const result = await this.pool.query(
      `DELETE FROM idempotency_keys WHERE created_at < clock_timestamp() - ($1::int * interval '1 hour')`,
      [hours],
    );
    return result.rowCount ?? 0;
  }
}
