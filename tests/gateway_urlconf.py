# SPDX-License-Identifier: AGPL-3.0-only
"""The root routes of a push gateway (``RELAY_MODE=gateway``), for the tests that switch a
relay to that mode without reloading ``relay_project.urls``."""

from django.urls import include, path

urlpatterns = [path("v1/", include("housecairn_relay.gateway_urls"))]
