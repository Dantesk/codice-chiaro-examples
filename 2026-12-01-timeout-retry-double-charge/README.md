# Idempotency keys for a payment API (Fastify + PostgreSQL)

[Read the article](https://dantesk.github.io/codice-chiaro/en/p/timeout-retry-doppio-addebito/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7536019253846798351/)

## Scenario (simulated)

**Bottega Rapida** is an Italian B2C e-commerce company (fictional):

- ~40,000 orders per day, peaks of ~120 checkouts/s during promotions;
- mobile and web apps with a **10-second client timeout** and automatic retry;
- an external PSP (Payment Service Provider) that can take **12-15 seconds** to respond at peak times;
- a 4-person backend team, PostgreSQL already in production, no appetite for adding infrastructure.

**What breaks:** the client times out while the server is still talking to the PSP.
The client retries `POST /payments`, the server doesn't know it's the same payment and charges again.
The customer sees two charges, and support has to issue a refund.

## The technical problem

- A client-side timeout **tells you nothing about the outcome**: the payment may have failed, succeeded or still be in progress.
- `POST` is not an idempotent method (RFC 9110, §9.2.2): repeating it can produce a second effect.
- Giving up on retries is not a solution: mobile networks lose responses all the time.

## The solution: idempotency keys

The client generates a unique key (e.g. a UUID v4) **when the payment intent is created** (when checkout opens),
stores it and resends it unchanged on every retry in the `Idempotency-Key` header.

The server (`src/idempotency.ts`):

1. computes the SHA-256 hash of the canonicalized body;
2. tries to register the key with an atomic `INSERT ... ON CONFLICT` on the `(merchant_id, idem_key)` PK:
   only one request "wins" and executes the payment;
3. the other requests read the key's state:
   - **completed** → returns the stored response with `Idempotent-Replayed: true`;
   - **in progress** → `409 Conflict` + `Retry-After`;
   - **same key, different payload** → `422 Unprocessable Content`;
4. **propagates the key to the PSP** (`merchant:key`): if the server crashes between "charge executed" and "response saved",
   the retry calls the PSP again with the same key and gets the same charge, not a new one;
5. saves the response and the payment **in the same transaction**;
6. if the PSP outcome is uncertain (timeout, 5xx) it **does not save a final response**: it releases the lock and responds `503`,
   so the retry is safe.

The 409/422 codes follow the IETF draft `draft-ietf-httpapi-idempotency-key-header` (still a draft: check its current status).

## Trade-offs

- **One extra write** per payment request (acceptable: the payment writes to the database anyway).
- **Storage and TTL**: keys must be deleted after a window (24 hours here, configurable); after that, a retry
  would be treated as a new request. The window must be longer than the clients' retry policy.
- **Client-side discipline**: if the app generates a new key on every tap, idempotency is useless.
- **Lock with timeout**: if a worker dies while the key is "in progress", the key is unlocked after `LOCK_TIMEOUT_SECONDS`.
  The timeout must exceed the maximum duration of a PSP call.

## Rejected alternatives

- **Only a UNIQUE constraint on `order_id`**: useful as a second line of defense, but it blocks a legitimate retry with a different card after a decline,
  and it doesn't work for operations without a natural ID.
- **Redis `SET NX`**: fast, but the key's state isn't in the same transaction as the payment, and with failover or
  eviction the key can be lost. I would only consider it at volumes PostgreSQL can't handle.
- **Disabling client retries**: shifts the problem onto the user, who just presses "Pay" again.

## When you DON'T need it

- Methods that are already idempotent by specification (`PUT`, `DELETE`), or endpoints where the client chooses the resource ID
  (`PUT /payments/{id}`).
- Operations without side effects (reads).

## Structure

```
src/idempotency.ts        # schema, request hashing, PostgreSQL-backed key store
src/server.ts             # Fastify API POST /payments + fake PSP that deduplicates by key
test/payments.test.ts     # retries, concurrency, different payload, PSP errors
docker-compose.yml        # local PostgreSQL 17
```

## Getting started

Requirements: Node.js 22 LTS, Docker.

```bash
docker compose up -d
npm install
# Credentials for the local docker-compose environment only
export DATABASE_URL=postgres://payments:payments_local_only@localhost:5432/payments
npm test
```

## Reproducing the timeout by hand

```bash
# Slow PSP: 3 seconds per charge
PSP_LATENCY_MS=3000 npm start

# In another terminal
KEY=$(uuidgen)
BODY='{"orderId":"ord_1001","amountCents":4990,"currency":"EUR"}'

# 1) The client times out after 1 second, but the server keeps processing the payment
curl -i --max-time 1 -X POST localhost:3000/payments -H 'content-type: application/json' -H 'x-merchant-id: merchant_42' -H "idempotency-key: $KEY" -d "$BODY"

# 2) Immediate retry: 409 (still in progress). After 3 seconds: 201 with Idempotent-Replayed: true
curl -i -X POST localhost:3000/payments -H 'content-type: application/json' -H 'x-merchant-id: merchant_42' -H "idempotency-key: $KEY" -d "$BODY"

# 3) Only one payment in the database
docker compose exec postgres psql -U payments -d payments -c 'SELECT id, order_id, amount_cents FROM payments;'
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL connection string |
| `PORT` | `3000` | HTTP port |
| `LOCK_TIMEOUT_SECONDS` | `30` | how long before an "in progress" key can be taken over |
| `KEY_TTL_HOURS` | `24` | how long before keys are deleted |
| `PSP_LATENCY_MS` | `2000` | simulated latency of the fake PSP |

## References

- RFC 9110, §9.2.2 Idempotent Methods
- Stripe API Reference, "Idempotent requests"
- IETF draft "The Idempotency-Key HTTP Header Field"
- PostgreSQL, `INSERT ... ON CONFLICT`
