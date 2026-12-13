# SPDX-License-Identifier: AGPL-3.0-only
"""Fake App Store and Google Play for the subscription tests: no request leaves the process.

Apple: a certificate authority made here (a root, an intermediate and a leaf carrying the
extensions Apple's library looks for), whose root the tests trust instead of Apple's, signs
transactions and notifications of the shape Apple documents (``JWSTransaction``,
``responseBodyV2DecodedPayload``); the App Store Server API answers through the library's
own request method, replaced. Google: an ``httpx.MockTransport`` plays the OAuth server, the
Play Developer API and the published OIDC keys, and an RSA key made here signs the tokens of
Pub/Sub.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

BUNDLE = "app.housecairn.mobile"
APP_ID = 1234567890
MONTHLY = "app.housecairn.mobile.familysync.monthly"
YEARLY = "app.housecairn.mobile.familysync.yearly"
PUBSUB_AUDIENCE = "https://relay.example.com/v1/stores/google"
PUBSUB_ACCOUNT = "pubsub-push@example-project.iam.gserviceaccount.com"
ORIGINAL = "2000000000000001"
OID_LEAF = x509.ObjectIdentifier("1.2.840.113635.100.6.11.1")
OID_INTERMEDIATE = x509.ObjectIdentifier("1.2.840.113635.100.6.2.1")


def millis(moment: datetime) -> int:
    return int(moment.timestamp() * 1000)


def now() -> datetime:
    return datetime.now(UTC)


class Authority:
    """A root, an intermediate and a leaf: the chain of an App Store signature."""

    def __init__(self, name: str = "Test") -> None:
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.root = self._cert(f"{name} Root", self.root_key, None, None, ca=True)
        self.inter = self._cert(
            f"{name} Intermediate",
            self.inter_key,
            self.root,
            self.root_key,
            ca=True,
            oid=OID_INTERMEDIATE,
        )
        self.leaf = self._cert(
            f"{name} Leaf", self.leaf_key, self.inter, self.inter_key, ca=False, oid=OID_LEAF
        )

    @staticmethod
    def _cert(
        name: str,
        key: ec.EllipticCurvePrivateKey,
        issuer: x509.Certificate | None,
        issuer_key: ec.EllipticCurvePrivateKey | None,
        *,
        ca: bool,
        oid: x509.ObjectIdentifier | None = None,
    ) -> x509.Certificate:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        start = now() - timedelta(days=1)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=not ca,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca,
                    crl_sign=ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
        )
        if issuer is not None and issuer_key is not None:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                critical=False,
            )
        if oid is not None:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(oid, b"\x05\x00"), critical=False
            )
        return builder.sign(issuer_key or key, hashes.SHA256())

    def root_der(self) -> bytes:
        return self.root.public_bytes(serialization.Encoding.DER)

    def sign(self, payload: dict[str, Any]) -> str:
        chain = [
            base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
            for cert in (self.leaf, self.inter, self.root)
        ]
        return jwt.encode(payload, self.leaf_key, algorithm="ES256", headers={"x5c": chain})


def transaction(
    *,
    original: str = ORIGINAL,
    product: str = MONTHLY,
    bundle: str = BUNDLE,
    environment: str = "Production",
    expires: datetime | None = None,
    revoked: datetime | None = None,
    kind: str = "Auto-Renewable Subscription",
) -> dict[str, Any]:
    """A ``JWSTransactionDecodedPayload`` as Apple documents it (the sample of the App Store
    Server API documentation, with this app's values)."""
    signed = now()
    payload: dict[str, Any] = {
        "transactionId": original + "7",
        "originalTransactionId": original,
        "webOrderLineItemId": "2000000000000777",
        "bundleId": bundle,
        "productId": product,
        "subscriptionGroupIdentifier": "21000001",
        "purchaseDate": millis(signed - timedelta(days=3)),
        "originalPurchaseDate": millis(signed - timedelta(days=3)),
        "expiresDate": millis(expires or signed + timedelta(days=27)),
        "quantity": 1,
        "type": kind,
        "inAppOwnershipType": "PURCHASED",
        "signedDate": millis(signed),
        "environment": environment,
        "transactionReason": "PURCHASE",
        "storefront": "FRA",
        "storefrontId": "143442",
        "price": 990,
        "currency": "EUR",
    }
    if revoked is not None:
        payload["revocationDate"] = millis(revoked)
        payload["revocationReason"] = 0
    return payload


def renewal(
    *, grace_until: datetime | None = None, environment: str = "Production"
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "originalTransactionId": ORIGINAL,
        "autoRenewProductId": MONTHLY,
        "productId": MONTHLY,
        "autoRenewStatus": 1,
        "signedDate": millis(now()),
        "environment": environment,
    }
    if grace_until is not None:
        payload["isInBillingRetryPeriod"] = True
        payload["gracePeriodExpiresDate"] = millis(grace_until)
    return payload


def notification(
    authority: Authority,
    kind: str,
    tx: dict[str, Any],
    *,
    status: int | None = None,
    subtype: str | None = None,
    renewal_info: dict[str, Any] | None = None,
    signed: datetime | None = None,
    environment: str = "Production",
    bundle: str = BUNDLE,
    app_id: int | None = APP_ID,
) -> str:
    """A signed ``responseBodyV2DecodedPayload`` of App Store Server Notifications V2. Apple
    leaves ``appAppleId`` out of Sandbox notifications: ``app_id=None``."""
    data: dict[str, Any] = {
        "bundleId": bundle,
        "bundleVersion": "1",
        "environment": environment,
        "signedTransactionInfo": authority.sign(tx),
    }
    if app_id is not None:
        data["appAppleId"] = app_id
    if renewal_info is not None:
        data["signedRenewalInfo"] = authority.sign(renewal_info)
    if status is not None:
        data["status"] = status
    payload: dict[str, Any] = {
        "notificationType": kind,
        "notificationUUID": secrets.token_hex(16),
        "data": data,
        "version": "2.0",
        "signedDate": millis(signed or now()),
    }
    if subtype is not None:
        payload["subtype"] = subtype
    return authority.sign(payload)


@dataclass
class AppleApi:
    """The App Store Server API: ``Get All Subscription Statuses`` answers ``statuses``."""

    authority: Authority
    statuses: dict[str, tuple[int, dict[str, Any], dict[str, Any] | None]] = field(
        default_factory=dict
    )
    status_code: int = 200
    calls: list[str] = field(default_factory=list)

    def execute(
        self,
        method: str,
        url: str,
        params: Any,
        headers: dict[str, str],
        json_body: Any,
        data: Any,
    ) -> requests.Response:
        self.calls.append(url)
        answer = requests.Response()
        answer.status_code = self.status_code
        answer.headers["content-type"] = "application/json"
        if self.status_code != 200:
            answer._content = json.dumps(
                {"errorCode": 4040010, "errorMessage": "Transaction id not found."}
            ).encode()
            return answer
        wanted = url.rsplit("/", 1)[-1]
        items = []
        for original, (status, tx, info) in self.statuses.items():
            if wanted not in (original, tx.get("transactionId")):
                continue
            item: dict[str, Any] = {
                "status": status,
                "originalTransactionId": original,
                "signedTransactionInfo": self.authority.sign(tx),
            }
            if info is not None:
                item["signedRenewalInfo"] = self.authority.sign(info)
            items.append(item)
        body = {
            "environment": "Production",
            "bundleId": BUNDLE,
            "appAppleId": APP_ID,
            "data": [{"subscriptionGroupIdentifier": "21000001", "lastTransactions": items}],
        }
        answer._content = json.dumps(body).encode()
        return answer


def apple_key_file(folder: Path) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    path = folder / "AuthKey_TEST.p8"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


# Google ---------------------------------------------------------------------------------


def google_purchase(
    *,
    state: str = "SUBSCRIPTION_STATE_ACTIVE",
    product: str = "familysync",
    plan: str = "monthly",
    expires: datetime | None = None,
    acknowledged: bool = False,
    linked: str | None = None,
) -> dict[str, Any]:
    """A ``SubscriptionPurchaseV2`` as the Play Developer API documents it."""
    end = expires or now() + timedelta(days=27)
    body: dict[str, Any] = {
        "kind": "androidpublisher#subscriptionPurchaseV2",
        "regionCode": "FR",
        "startTime": (now() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.123Z"),
        "subscriptionState": state,
        "latestOrderId": "GPA.3333-4444-5555-66666",
        "acknowledgementState": (
            "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED"
            if acknowledged
            else "ACKNOWLEDGEMENT_STATE_PENDING"
        ),
        "lineItems": [
            {
                "productId": product,
                "expiryTime": end.strftime("%Y-%m-%dT%H:%M:%S.456789Z"),
                "autoRenewingPlan": {"autoRenewEnabled": True},
                "offerDetails": {"basePlanId": plan, "offerTags": []},
            }
        ],
    }
    if linked is not None:
        body["linkedPurchaseToken"] = linked
    return body


def purchase_token() -> str:
    return "tok." + secrets.token_urlsafe(48)


_RSA: list[rsa.RSAPrivateKey] = []


def _rsa_keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    """Two RSA keys made once per test process: the service account and Google's OIDC."""
    while len(_RSA) < 2:
        _RSA.append(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    return _RSA[0], _RSA[1]


class GoogleFake:
    """OAuth, the Play Developer API of the package ``app.housecairn.mobile``, and the
    OIDC keys of Google."""

    def __init__(self) -> None:
        self.rsa, self.oidc = _rsa_keys()
        self.purchases: dict[str, tuple[int, dict[str, Any]]] = {}
        self.acknowledged: list[str] = []
        self.calls: list[str] = []
        self.key_fetches = 0

    def account(self, folder: Path) -> Path:
        pem = self.rsa.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        path = folder / "play-service-account.json"
        path.write_text(
            json.dumps(
                {
                    "type": "service_account",
                    "project_id": "example-project",
                    "private_key": pem,
                    "client_email": "relay@example-project.iam.gserviceaccount.com",
                    "token_uri": "https://oauth2.googleapis.com/token",
                }
            ),
            "utf-8",
        )
        return path

    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.oidc.public_key()))
        return {"keys": [{**jwk, "kid": "test-kid", "alg": "RS256", "use": "sig"}]}

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.calls.append(url)
        if url == "https://oauth2.googleapis.com/token":
            return httpx.Response(200, json={"access_token": "ya29.test", "expires_in": 3600})
        if url == "https://www.googleapis.com/oauth2/v3/certs":
            self.key_fetches += 1
            return httpx.Response(200, json=self.jwks())
        prefix = (
            "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/"
            "app.housecairn.mobile/purchases/"
        )
        if not url.startswith(prefix):
            return httpx.Response(404, json={"error": {"code": 404}})
        rest = url[len(prefix) :]
        if rest.endswith(":acknowledge"):
            self.acknowledged.append(rest.split("/tokens/")[1].removesuffix(":acknowledge"))
            return httpx.Response(200, json={})
        token = rest.removeprefix("subscriptionsv2/tokens/")
        if token not in self.purchases:
            return httpx.Response(400, json={"error": {"code": 400, "status": "INVALID"}})
        status, body = self.purchases[token]
        return httpx.Response(status, json=body)

    def oidc_token(
        self,
        *,
        audience: str = PUBSUB_AUDIENCE,
        email: str = PUBSUB_ACCOUNT,
        key: rsa.RSAPrivateKey | None = None,
        issuer: str = "https://accounts.google.com",
        expires_in: int = 3600,
    ) -> str:
        moment = int(time.time())
        return jwt.encode(
            {
                "iss": issuer,
                "aud": audience,
                "azp": "1234567890",
                "email": email,
                "email_verified": True,
                "sub": "1234567890",
                "iat": moment,
                "exp": moment + expires_in,
            },
            key or self.oidc,
            algorithm="RS256",
            headers={"kid": "test-kid"},
        )


def rtdn(
    token: str,
    kind: int = 2,
    *,
    package: str = BUNDLE,
    at: datetime | None = None,
    voided: bool = False,
) -> dict[str, Any]:
    """The body of a Pub/Sub push of a Real-time developer notification."""
    note: dict[str, Any] = {
        "version": "1.0",
        "packageName": package,
        "eventTimeMillis": str(millis(at or now())),
    }
    if voided:
        note["voidedPurchaseNotification"] = {
            "purchaseToken": token,
            "orderId": "GPA.3333-4444-5555-66666",
            "productType": 1,
            "refundType": 1,
        }
    else:
        note["subscriptionNotification"] = {
            "version": "1.0",
            "notificationType": kind,
            "purchaseToken": token,
        }
    data = base64.b64encode(json.dumps(note).encode()).decode()
    return {
        "message": {
            "data": data,
            "messageId": "136969346945",
            "publishTime": "2026-12-01T00:00:00Z",
        },
        "subscription": "projects/example-project/subscriptions/relay-push",
    }
