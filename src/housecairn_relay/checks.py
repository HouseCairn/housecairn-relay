# SPDX-License-Identifier: AGPL-3.0-only
"""System checks of the relay: ``manage.py check --deploy`` fails in test mode."""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.checks import CheckMessage, Error, Tags, register


@register(Tags.security, deploy=True)
def no_test_mode_when_deployed(app_configs: Any = None, **kwargs: Any) -> list[CheckMessage]:
    """``RELAY_TEST_MODE`` or ``RELAY_TEST_PUSH_ORIGINS`` on a relay being deployed."""
    if not (settings.RELAY_TEST_MODE or settings.RELAY_TEST_PUSH_ORIGINS):
        return []
    return [
        Error(
            "The test mode is on (RELAY_TEST_MODE, RELAY_TEST_PUSH_ORIGINS).",
            hint="It lets the relay reach push servers over HTTP at private addresses: "
            "unset both on a relay others use.",
            id="housecairn_relay.E001",
        )
    ]
