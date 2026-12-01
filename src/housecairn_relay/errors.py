# SPDX-License-Identifier: AGPL-3.0-only
"""Errors of section 3.6: ``{"error": code, "detail": text}``."""

from typing import Any

from django.http import HttpRequest, JsonResponse
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler

CODES = {
    400: "bad_request",
    401: "unauthorized",
    402: "payment_required",
    403: "forbidden",
    404: "not_found",
    405: "bad_request",
    406: "bad_request",
    409: "conflict",
    410: "gone",
    413: "too_large",
    415: "bad_request",
    429: "rate_limited",
}


def error(status_code: int, detail: str) -> Response:
    return Response(
        {"error": CODES.get(status_code, "server_error"), "detail": detail}, status=status_code
    )


def exception_handler(exc: Exception, context: dict[str, Any]) -> Response | None:
    """DRF's handler, with the body of section 3.6. The detail of a parse error is replaced
    by a fixed text, so that nothing of the request body comes back or reaches a log."""
    response = drf_exception_handler(exc, context)
    if response is None:
        return None
    if isinstance(exc, exceptions.ParseError):
        detail = "The body is not valid JSON."
    elif isinstance(exc, exceptions.APIException):
        detail = str(exc.detail) if isinstance(exc.detail, str) else str(exc.default_detail)
    else:  # Http404, the only other exception DRF answers
        detail = "Not found."
    response.data = {"error": CODES.get(response.status_code, "server_error"), "detail": detail}
    return response


def _json(status_code: int, detail: str) -> JsonResponse:
    return JsonResponse(
        {"error": CODES.get(status_code, "server_error"), "detail": detail}, status=status_code
    )


def bad_request(request: HttpRequest, exception: Exception) -> JsonResponse:
    return _json(status.HTTP_400_BAD_REQUEST, "Bad request.")


def permission_denied(request: HttpRequest, exception: Exception) -> JsonResponse:
    return _json(status.HTTP_403_FORBIDDEN, "Forbidden.")


def not_found(request: HttpRequest, exception: Exception) -> JsonResponse:
    return _json(status.HTTP_404_NOT_FOUND, "Not found.")


def server_error(request: HttpRequest) -> JsonResponse:
    return _json(status.HTTP_500_INTERNAL_SERVER_ERROR, "Server error.")
