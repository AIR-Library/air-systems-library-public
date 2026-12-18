"""A payment provider simulator: Stripe-shaped subscriptions and signed webhook events, with no network and no money.

WHAT: stands in for Stripe in two places. billing_subscriptions calls stripe.Subscription.create/retrieve/modify
  (the workspace swaps the module's `stripe` name for SimulatedStripe); stripe_webhook_entitlements calls
  client.retrieve_subscription(id). Owner actions in the simulator (pay, fail, cancel) produce the signed
  customer.subscription.* events a real provider would send, signed with stripe_webhook_entitlements.sign_payload.
IN: the webhook secret, a sign function, a clock, and where to keep its records (a SQLite file; default memory).
OUT: subscriptions and (payload, signature header) pairs.
WHY: BP-SAAS (prebuild:bp:saas:v1) keeps the exercise offline: "fictional data and simulated payment events. No
  ... real payments". Stripe is also off on purpose for every current site (owner rule, 2026-11-05).
  The records live in a file because a real provider keeps them across our restarts: with memory only, an unpaid
  plan could not be paid after a restart, nor a paid one cancelled or failed, and a new event could be dated
  before one already applied and be refused as stale (PR 24 review 4981189549, major).
HOW ANOTHER PROJECT REUSES IT: for a real provider, keep the workspace and replace this class with the provider's
  SDK (same three Subscription calls and retrieve_subscription); the webhook route already verifies signatures.
TOUCHES: its SQLite file (tables sim_subscriptions, sim_customers, sim_state).
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59. Persistence, and one lock from a status change through its
  signed event: 2026-12-18, Claude Code session 87be2f80 (PR 24 reviews 4981189549 and 4981189428).
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Callable

PERIOD_SECONDS = 30 * 24 * 3600

SIM_SQL = """
CREATE TABLE IF NOT EXISTS sim_subscriptions (id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sim_customers (customer_id TEXT PRIMARY KEY, account_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sim_state (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""


class StripeObject(dict):
    """A dict that also answers attribute access, like the Stripe SDK's objects (billing_subscriptions reads
    stripe_sub.id and stripe_sub.status)."""

    def __getattr__(self, name):
        try:
            value = self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc
        return _wrap(value)


def _wrap(value):
    if isinstance(value, dict) and not isinstance(value, StripeObject):
        return StripeObject(value)
    if isinstance(value, list):
        return [_wrap(v) for v in value]
    return value


class SimulatedStripe:
    """The provider simulator. Thread-safe: one lock covers every read and change, and a status change keeps it
    until its signed event is built. Every method is quick and offline."""

    def __init__(self, webhook_secret: str, sign: Callable[[bytes, str, int], str],
                 clock: Callable[[], int] | None = None, db_path: str | os.PathLike = ":memory:"):
        self._secret = webhook_secret
        self._sign = sign
        self._clock = clock or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
        self._db.executescript(SIM_SQL)
        # The SDK-shaped namespace billing_subscriptions calls: stripe.Subscription.create(...), etc.
        sim = self

        class _Subscription:
            @staticmethod
            def create(customer: str, items: list, **_kw):
                return sim._create(customer, items)

            @staticmethod
            def retrieve(sub_id: str):
                return sim._get(sub_id)

            @staticmethod
            def modify(sub_id: str, **changes):
                return sim._modify(sub_id, changes)

        self.Subscription = _Subscription

    def close(self) -> None:
        """Close the simulator's database (tests and shutdown)."""
        with self._lock:
            self._db.close()

    # ---- its records -------------------------------------------------------------------------------------------
    def _load(self, sub_id: str) -> dict | None:
        row = self._db.execute("SELECT body FROM sim_subscriptions WHERE id = ?", (sub_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def _save(self, sub: dict) -> None:
        self._db.execute("INSERT INTO sim_subscriptions (id, body) VALUES (?, ?) "
                         "ON CONFLICT(id) DO UPDATE SET body = excluded.body", (sub["id"], json.dumps(sub)))

    def _require(self, sub_id: str) -> dict:
        sub = self._load(sub_id)
        if sub is None:
            raise KeyError(sub_id)
        return sub

    # ---- customers and subscriptions -------------------------------------------------------------------------
    def register_customer(self, customer_id: str, account_id: str) -> None:
        """Remember which account (here: a workspace id) a provider customer belongs to. The provider echoes it as
        metadata.user_id on that customer's subscriptions, as a real integration would set it at checkout."""
        with self._lock:
            self._db.execute("INSERT INTO sim_customers (customer_id, account_id) VALUES (?, ?) ON CONFLICT"
                             "(customer_id) DO UPDATE SET account_id = excluded.account_id", (customer_id, account_id))

    def _create(self, customer: str, items: list) -> StripeObject:
        with self._lock:
            now = self._clock()
            price = items[0]["price"] if items else None
            row = self._db.execute("SELECT account_id FROM sim_customers WHERE customer_id = ?",
                                   (customer,)).fetchone()
            sub = {
                "id": "sub_sim" + secrets.token_hex(10), "object": "subscription", "customer": customer,
                "status": "incomplete", "current_period_end": now + PERIOD_SECONDS, "cancel_at_period_end": False,
                "items": {"data": [{"id": "si_sim" + secrets.token_hex(6), "price": {"id": price},
                                    "current_period_end": now + PERIOD_SECONDS}]},
                "metadata": {"user_id": row[0] if row else ""},
            }
            self._save(sub)
            return _wrap(sub)

    def _get(self, sub_id: str) -> StripeObject:
        with self._lock:
            return _wrap(self._require(sub_id))

    def _modify(self, sub_id: str, changes: dict) -> StripeObject:
        with self._lock:
            sub = self._require(sub_id)
            for item in changes.get("items") or []:
                if "price" in item:
                    sub["items"]["data"][0]["price"] = {"id": item["price"]}
            if "cancel_at_period_end" in changes:
                sub["cancel_at_period_end"] = bool(changes["cancel_at_period_end"])
            self._save(sub)
            return _wrap(sub)

    def retrieve_subscription(self, sub_id: str) -> dict | None:
        """stripe_webhook_entitlements' client call. Out: the subscription as plain JSON, or None if unknown."""
        with self._lock:
            return self._load(sub_id)

    # ---- what the paying customer (or the provider) does --------------------------------------------------------
    def pay(self, sub_id: str) -> tuple[bytes, str]:
        """A successful simulated payment: the subscription turns active. Out: the signed updated event."""
        return self._set_status(sub_id, "active", "customer.subscription.updated")

    def fail_renewal(self, sub_id: str) -> tuple[bytes, str]:
        """A failed renewal: the subscription is past due (no paid features). Out: the signed updated event."""
        return self._set_status(sub_id, "past_due", "customer.subscription.updated")

    def cancel(self, sub_id: str) -> tuple[bytes, str]:
        """The subscription ends now. Out: the signed deleted event, built under the same lock as the change."""
        with self._lock:
            sub = self._require(sub_id)
            now = self._clock()
            sub["current_period_end"] = now
            for item in sub["items"]["data"]:
                item["current_period_end"] = now
            return self._set_status(sub_id, "canceled", "customer.subscription.deleted", sub)

    def created_event(self, sub_id: str) -> tuple[bytes, str]:
        """The customer.subscription.created event for a new subscription."""
        return self.event("customer.subscription.created", sub_id)

    def _set_status(self, sub_id: str, status: str, etype: str, sub: dict | None = None) -> tuple[bytes, str]:
        # One lock from the change through the signed event: a concurrent change cannot slip in between, so the
        # event always carries the state this call made (PR 24 review 4981189428).
        with self._lock:
            sub = sub or self._require(sub_id)
            sub["status"] = status
            self._save(sub)
            return self.event(etype, sub_id)

    def event(self, etype: str, sub_id: str, created: int | None = None) -> tuple[bytes, str]:
        """A signed event carrying the subscription as it is now. In: type, subscription id, an optional created
        time (tests use an old one to send a stale event). Out: (raw body, Stripe-Signature header).

        Each new event is dated after every earlier one, also across restarts (the last date is kept in
        sim_state): the entitlement service orders events by that date and refuses older ones as stale."""
        with self._lock:
            sub = self._require(sub_id)
            if created is None:
                row = self._db.execute("SELECT value FROM sim_state WHERE key = 'last_event_at'").fetchone()
                created = max(self._clock(), (row[0] if row else 0) + 1)
                self._db.execute("INSERT INTO sim_state (key, value) VALUES ('last_event_at', ?) "
                                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (created,))
            body = {"id": "evt_sim" + secrets.token_hex(10), "object": "event", "type": etype,
                    "created": created, "data": {"object": sub}}
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            return payload, self._sign(payload, self._secret, self._clock())
