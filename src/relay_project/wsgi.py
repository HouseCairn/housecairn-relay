# SPDX-License-Identifier: AGPL-3.0-only
"""WSGI entry point of the standalone relay."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "relay_project.settings")

application = get_wsgi_application()
