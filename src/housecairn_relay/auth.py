# SPDX-License-Identifier: AGPL-3.0-only
"""Authentication of phones without an account (protocol section 3.1, ADR 0005 of the mobile
repository): a nonce signed with the device's Ed25519 key gives a bearer token valid one
hour, stored as its SHA-256 only."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from django.utils import timezone
from rest_framework import authentication, exceptions, permissions
from rest_framework.request import Request

from .models import Token

TOKEN_LIFETIME = timedelta(hours=1)
CHALLENGE_LIFETIME = timedelta(minutes=5)
AUTH_CONTEXT = b"hcauth1"


@dataclass(frozen=True)
class DeviceUser:
    """The caller: one device of one space."""

    space_id: str
    device: str

    # What DRF and Django look for on request.user.
    is_authenticated = True
    is_anonymous = False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def new_token() -> str:
    """32 random bytes, in b64 (43 characters)."""
    return secrets.token_urlsafe(32)


def auth_message(space: bytes, device: bytes, nonce: bytes) -> bytes:
    return AUTH_CONTEXT + space + device + nonce


class DeviceTokenAuthentication(authentication.BaseAuthentication):
    def authenticate(self, request: Request) -> tuple[DeviceUser, None] | None:
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header:
            return None
        scheme, _, value = header.partition(" ")
        # A token is b64 text: anything else is refused before it is hashed.
        if scheme.lower() != "bearer" or not value or " " in value or not value.isascii():
            raise exceptions.AuthenticationFailed("Invalid authorization header.")
        token = (
            Token.objects.filter(key_hash=hash_token(value), expires__gt=timezone.now())
            .only("space_id", "device")
            .first()
        )
        if token is None:
            raise exceptions.AuthenticationFailed("Invalid or expired token.")
        return DeviceUser(space_id=token.space_id, device=token.device), None

    def authenticate_header(self, request: Request) -> str:
        return "Bearer"


class IsDevice(permissions.BasePermission):
    def has_permission(self, request: Request, view: Any) -> bool:
        return isinstance(request.user, DeviceUser)
