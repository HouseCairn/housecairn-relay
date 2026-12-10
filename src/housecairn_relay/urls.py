# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of the protocol, version 1, to be included under ``/v1/``."""

from django.urls import path

from . import data, invites, push_routes, views
from .entitlement import views as entitlement

urlpatterns = [
    path("info", views.InfoView.as_view()),
    path("spaces", views.SpacesView.as_view()),
    path("auth/challenge", views.ChallengeView.as_view()),
    path("auth/token", views.TokenView.as_view()),
    path("spaces/<str:s>", views.SpaceView.as_view()),
    path("spaces/<str:s>/head", views.HeadView.as_view()),
    path("spaces/<str:s>/log", views.LogView.as_view()),
    path("spaces/<str:s>/keys", views.KeysView.as_view()),
    path("spaces/<str:s>/push", push_routes.PushView.as_view()),
    path("spaces/<str:s>/entitlement", entitlement.EntitlementView.as_view()),
    path("spaces/<str:s>/batches", data.BatchesView.as_view()),
    path("spaces/<str:s>/snapshot", data.SnapshotView.as_view()),
    path("spaces/<str:s>/blobs", data.BlobsView.as_view()),
    path("spaces/<str:s>/blobs/<str:blob>", data.BlobView.as_view()),
    path("recovery/<str:device_id>", views.RecoveryView.as_view()),
    path("invites", invites.InvitesView.as_view()),
    path("invites/<str:i>", invites.InviteView.as_view()),
    path("invites/<str:i>/claim", invites.ClaimView.as_view()),
    path("stores/apple", entitlement.AppleNotificationView.as_view()),
    path("stores/google", entitlement.GoogleNotificationView.as_view()),
]

# A push gateway (RELAY_MODE=gateway) serves its info and the wake-ups, nothing of a relay.
gateway_urlpatterns = [
    path("info", views.InfoView.as_view()),
    path("wake", push_routes.WakeView.as_view()),
]
