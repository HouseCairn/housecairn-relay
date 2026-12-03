# SPDX-License-Identifier: AGPL-3.0-only
import logging

from django.apps import AppConfig
from django.conf import settings

from . import testmode

logger = logging.getLogger(__name__)


class RelayConfig(AppConfig):
    name = "housecairn_relay"
    verbose_name = "Housecairn relay"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from . import checks  # noqa: F401 -- registers the checks

        if settings.RELAY_TEST_MODE:
            origins = ", ".join(settings.RELAY_TEST_PUSH_ORIGINS) or "no origin"
            logger.warning(testmode.WARNING, origins)
