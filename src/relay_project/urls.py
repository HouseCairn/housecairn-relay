# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of the standalone relay: the API of the app under ``/v1/``, nothing else."""

from django.urls import include, path

urlpatterns = [
    path("v1/", include("housecairn_relay.urls")),
]

handler400 = "housecairn_relay.errors.bad_request"
handler403 = "housecairn_relay.errors.permission_denied"
handler404 = "housecairn_relay.errors.not_found"
handler500 = "housecairn_relay.errors.server_error"
