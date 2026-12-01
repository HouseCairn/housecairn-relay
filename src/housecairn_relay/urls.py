# SPDX-License-Identifier: AGPL-3.0-only
"""Routes of the protocol, version 1, to be included under ``/v1/``."""

from django.urls import path

from . import views

urlpatterns = [
    path("info", views.InfoView.as_view()),
    path("spaces", views.SpacesView.as_view()),
    path("auth/challenge", views.ChallengeView.as_view()),
    path("auth/token", views.TokenView.as_view()),
    path("spaces/<str:s>", views.SpaceView.as_view()),
    path("spaces/<str:s>/head", views.HeadView.as_view()),
    path("spaces/<str:s>/log", views.LogView.as_view()),
    path("spaces/<str:s>/keys", views.KeysView.as_view()),
    path("recovery/<str:device_id>", views.RecoveryView.as_view()),
]
