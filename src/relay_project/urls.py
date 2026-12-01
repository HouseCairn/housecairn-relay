# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of the standalone relay: the API of the app under ``/v1/``, nothing else; or, in
gateway mode, the push gateway."""

from django.conf import settings
from django.urls import include, path

# RELAY_MODE=gateway serves the push gateway only (POST /v1/wake), relay otherwise.
_ROUTES = (
    "housecairn_relay.gateway_urls"
    if getattr(settings, "RELAY_MODE", "relay") == "gateway"
    else "housecairn_relay.urls"
)

urlpatterns = [
    path("v1/", include(_ROUTES)),
]

handler400 = "housecairn_relay.errors.bad_request"
handler403 = "housecairn_relay.errors.permission_denied"
handler404 = "housecairn_relay.errors.not_found"
handler500 = "housecairn_relay.errors.server_error"
