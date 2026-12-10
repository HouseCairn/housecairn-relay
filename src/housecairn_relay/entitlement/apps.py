# SPDX-License-Identifier: AGPL-3.0-only
from django.apps import AppConfig


class EntitlementConfig(AppConfig):
    name = "housecairn_relay.entitlement"
    label = "entitlement"
    verbose_name = "Housecairn relay: subscription"
    default_auto_field = "django.db.models.BigAutoField"
