"""A payment provider simulator: Stripe-shaped subscriptions and signed webhook events, with no network and no money.

WHAT: stands in for Stripe in two places. billing_subscriptions calls stripe.Subscription.create/retrieve/modify
  (the workspace swaps the module's `stripe` name for SimulatedStripe); stripe_webhook_entitlements calls
  client.retrieve_subscription(id). Owner actions in the simulator (pay, fail, cancel) produce the signed
  customer.subscription.* events a real provider would send, signed with stripe_webhook_entitlements.sign_payload.
IN: the webhook secret, a sign function, a clock. OUT: subscriptions and (payload, signature header) pairs.
WHY: BP-SAAS (prebuild:bp:saas:v1) keeps the exercise offline: "fictional data and simulated payment events. No
  ... real payments". Stripe is also off on purpose for every current site (owner rule, 2026-11-05).
HOW ANOTHER PROJECT REUSES IT: for a real provider, keep the workspace and replace this class with the provider's
  SDK (same three Subscription calls and retrieve_subscription); the webhook route already verifies signatures.
TOUCHES: memory only.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from typing import Callable

PERIOD_SECONDS = 30 * 24 * 3600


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
    """The provider simulator. Thread-safe; every method is quick and offline."""

    def __init__(self, webhook_secret: str, sign: Callable[[bytes, str, int], str],
                 clock: Callable[[], int] | None = None):
        self._secret = webhook_secret
        self._sign = sign
        self._clock = clock or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._subs: dict[str, dict] = {}
        self._customers: dict[str, str] = {}
        self._last_event_at = 0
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

    # ---- customers and subscriptions -------------------------------------------------------------------------
    def register_customer(self, customer_id: str, account_id: str) -> None:
        """Remember which account (here: a workspace id) a provider customer belongs to. The provider echoes it as
        metadata.user_id on that customer's subscriptions, as a real integration would set it at checkout."""
        with self._lock:
            self._customers[customer_id] = account_id

    def _create(self, customer: str, items: list) -> StripeObject:
        with self._lock:
            now = self._clock()
            price = items[0]["price"] if items else None
            sub_id = "sub_sim" + secrets.token_hex(10)
            sub = {
                "id": sub_id, "object": "subscription", "customer": customer, "status": "incomplete",
                "current_period_end": now + PERIOD_SECONDS, "cancel_at_period_end": False,
                "items": {"data": [{"id": "si_sim" + secrets.token_hex(6), "price": {"id": price},
                                    "current_period_end": now + PERIOD_SECONDS}]},
                "metadata": {"user_id": self._customers.get(customer, "")},
            }
            self._subs[sub_id] = sub
            return _wrap(json.loads(json.dumps(sub)))

    def _get(self, sub_id: str) -> StripeObject:
        with self._lock:
            if sub_id not in self._subs:
                raise KeyError(sub_id)
            return _wrap(json.loads(json.dumps(self._subs[sub_id])))

    def _modify(self, sub_id: str, changes: dict) -> StripeObject:
        with self._lock:
            sub = self._subs[sub_id]
            for item in changes.get("items") or []:
                if "price" in item:
                    sub["items"]["data"][0]["price"] = {"id": item["price"]}
            if "cancel_at_period_end" in changes:
                sub["cancel_at_period_end"] = bool(changes["cancel_at_period_end"])
            return self._get(sub_id)

    def retrieve_subscription(self, sub_id: str) -> dict | None:
        """stripe_webhook_entitlements' client call. Out: the subscription as plain JSON, or None if unknown."""
        with self._lock:
            sub = self._subs.get(sub_id)
            return json.loads(json.dumps(sub)) if sub else None

    # ---- what the paying customer (or the provider) does --------------------------------------------------------
    def pay(self, sub_id: str) -> tuple[bytes, str]:
        """A successful simulated payment: the subscription turns active. Out: the signed updated event."""
        return self._set_status(sub_id, "active", "customer.subscription.updated")

    def fail_renewal(self, sub_id: str) -> tuple[bytes, str]:
        """A failed renewal: the subscription is past due (no paid features). Out: the signed updated event."""
        return self._set_status(sub_id, "past_due", "customer.subscription.updated")

    def cancel(self, sub_id: str) -> tuple[bytes, str]:
        """The subscription ends now. Out: the signed deleted event."""
        with self._lock:
            self._subs[sub_id]["current_period_end"] = self._clock()
            for item in self._subs[sub_id]["items"]["data"]:
                item["current_period_end"] = self._clock()
        return self._set_status(sub_id, "canceled", "customer.subscription.deleted")

    def created_event(self, sub_id: str) -> tuple[bytes, str]:
        """The customer.subscription.created event for a new subscription."""
        return self.event("customer.subscription.created", sub_id)

    def _set_status(self, sub_id: str, status: str, etype: str) -> tuple[bytes, str]:
        with self._lock:
            self._subs[sub_id]["status"] = status
        return self.event(etype, sub_id)

    def event(self, etype: str, sub_id: str, created: int | None = None) -> tuple[bytes, str]:
        """A signed event carrying the subscription as it is now. In: type, subscription id, an optional created
        time (tests use an old one to send a stale event). Out: (raw body, Stripe-Signature header)."""
        with self._lock:
            if created is None:
                created = max(self._clock(), self._last_event_at + 1)
                self._last_event_at = created
            body = {"id": "evt_sim" + secrets.token_hex(10), "object": "event", "type": etype,
                    "created": created, "data": {"object": self._subs[sub_id]}}
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            return payload, self._sign(payload, self._secret, self._clock())
