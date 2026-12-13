# SPDX-License-Identifier: AGPL-3.0-only
"""What the relay keeps of a subscription: exactly the fields of ADR 0006 of the mobile
repository, one row per space. Never a price, a currency, a country, a store account, an
e-mail or a receipt (tests/test_entitlement.py lists the columns)."""

from django.db import models

from housecairn_relay.models import Space

STORES = ("apple", "google")
STATES = ("active", "grace", "expired", "refunded")


class Entitlement(models.Model):
    """The subscription that pays for one space."""

    space = models.OneToOneField(
        Space, primary_key=True, on_delete=models.CASCADE, related_name="entitlement"
    )
    store = models.CharField(max_length=8, choices=[(s, s) for s in STORES])
    # SHA-256 (hexadecimal) of Apple's originalTransactionId, or of the latest Google Play
    # purchase token of the chain: the one link between a purchase and a space, held by the
    # relay only.
    purchase = models.CharField(max_length=64)
    product = models.CharField(max_length=100)
    expires = models.DateTimeField(null=True, blank=True)
    state = models.CharField(max_length=8, choices=[(s, s) for s in STATES])
    # The time of the newest store information applied: a notification signed or sent
    # before it changes nothing (a replay, or older than a check made since).
    checked_at = models.DateTimeField()
    # A purchase of Apple's Sandbox (App Review, TestFlight), taken by a Production relay
    # with RELAY_APPLE_ACCEPT_SANDBOX, or by a Sandbox relay. A purchase never changes
    # environment, and a notification of one environment never changes a row of the other.
    sandbox = models.BooleanField(default=False)

    class Meta:
        db_table = "relay_entitlement"
        constraints = [
            models.UniqueConstraint(fields=["store", "purchase"], name="relay_entitlement_once"),
        ]

    def __str__(self) -> str:
        return f"{self.space_id}:{self.store}:{self.state}"
