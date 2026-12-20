# SPDX-License-Identifier: AGPL-3.0-only
import logging

from django.apps import AppConfig
from django.conf import settings

logger = logging.getLogger(__name__)

STORE_OFF = (
    "The subscription is required, but %s is off (its RELAY_* settings are not set): its "
    "purchases are answered 503 unavailable (docs/subscription.md)."
)


class EntitlementConfig(AppConfig):
    name = "housecairn_relay.entitlement"
    label = "entitlement"
    verbose_name = "Housecairn relay: subscription"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from . import config

        # No store at all is refused before this point (settings.py, config.refusal).
        for store in config.stores_off(config.current(settings)):
            logger.warning(STORE_OFF, store)
