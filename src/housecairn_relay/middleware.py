# SPDX-License-Identifier: AGPL-3.0-only
"""Every answer carries ``HC-Protocol: 1`` (protocol section 3)."""

from collections.abc import Callable

from django.http import HttpRequest, HttpResponse

PROTOCOL = "1"


class ProtocolHeaderMiddleware:
    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        response["HC-Protocol"] = PROTOCOL
        return response
