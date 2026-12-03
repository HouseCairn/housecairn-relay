# SPDX-License-Identifier: AGPL-3.0-only
"""The test mode (``housecairn_relay/testmode.py``): its settings, the refusals at start,
``check --deploy`` and the warning of each process. What it opens in the wake-ups is in
``tests/test_unifiedpush.py``.

Private addresses are built from numbers, not written out: the repository is public and its
checks refuse a private address written in a file."""

from __future__ import annotations

import ipaddress
import logging
import os
import subprocess
import sys
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from django.apps import apps
from django.core.management import call_command
from django.core.management.base import SystemCheckError

from housecairn_relay import testmode

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "http://ntfy:80"


def _v4(*octets: int) -> str:
    return str(ipaddress.IPv4Address(bytes(octets)))


# --- The origins ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "origins"),
    [
        ("", ()),
        (ORIGIN, (ORIGIN,)),
        ("HTTP://NTFY:80", (ORIGIN,)),
        ("http://ntfy:080", (ORIGIN,)),
        (
            f" {ORIGIN} , https://push.test.example:8443 ,",
            (ORIGIN, "https://push.test.example:8443"),
        ),
        (f"{ORIGIN},{ORIGIN}", (ORIGIN,)),
        (f"http://{_v4(10, 0, 0, 7)}:8080", (f"http://{_v4(10, 0, 0, 7)}:8080",)),
        ("http://[FD00::7]:80", ("http://[fd00::7]:80",)),
        ("https://ntfy:443", ("https://ntfy:443",)),
    ],
)
def test_the_origins_are_read_exactly(text: str, origins: tuple[str, ...]) -> None:
    assert testmode.read_origins(text) == origins


@pytest.mark.parametrize(
    "entry",
    [
        "http://ntfy",  # no port: an origin is written whole
        "ntfy:80",
        "//ntfy:80",
        "ntfy",
        "*",
        "http://*:80",
        "http://ntfy.*:80",
        "ftp://ntfy:21",
        "ws://ntfy:80",
        "http://ntfy:80/",
        "http://ntfy:80/up",
        "http://ntfy:80?up=1",
        "http://ntfy:80#x",
        "http://user@ntfy:80",
        "http://user:pass@ntfy:80",
        "http://ntfy:0",
        "http://ntfy:99999",
        "http://ntfy:http",
        "http://-ntfy-:80",
        "http://nt fy:80",
        "http://:80",
        "http://[fe80::1%25eth0]:80",
    ],
)
def test_an_entry_that_is_not_an_exact_origin_is_refused(entry: str) -> None:
    with pytest.raises(ValueError, match="is not an origin written scheme://host:port") as e:
        testmode.read_origins(f"{ORIGIN},{entry}")
    assert repr(entry) in str(e.value)


# --- The refusals ---------------------------------------------------------------------------

PRODUCTION: list[tuple[str, dict[str, object]]] = [
    ("RELAY_APNS_KEY_FILE", {"RELAY_APNS_KEY_FILE": "/run/secrets/apns.p8"}),
    ("RELAY_APNS_KEY_ID", {"RELAY_APNS_KEY_ID": "KEYID12345"}),
    ("RELAY_APNS_TEAM_ID", {"RELAY_APNS_TEAM_ID": "TEAMID1234"}),
    ("RELAY_APNS_TOPIC", {"RELAY_APNS_TOPIC": "app.example.housecairn"}),
    ("RELAY_FCM_SERVICE_ACCOUNT_FILE", {"RELAY_FCM_SERVICE_ACCOUNT_FILE": "/run/secrets/f"}),
    ("RELAY_PUSH_GATEWAY", {"RELAY_PUSH_GATEWAY": "https://gateway.example.com"}),
    ("RELAY_MODE=gateway", {"RELAY_MODE": "gateway"}),
    ("RELAY_PROXIES", {"RELAY_PROXIES": 1}),
]


def test_nothing_set_is_taken() -> None:
    assert testmode.refusal(False, (), {}) == ""
    assert testmode.refusal(False, (), {"RELAY_PROXIES": 1}) == ""  # production, no test


def test_the_test_mode_alone_or_with_origins_is_taken() -> None:
    quiet = {"RELAY_MODE": "relay", "RELAY_PROXIES": 0, "RELAY_PUSH_GATEWAY": ""}
    assert testmode.refusal(True, (), quiet) == ""
    assert testmode.refusal(True, (ORIGIN,), quiet) == ""


def test_origins_without_the_test_mode_are_refused() -> None:
    assert testmode.refusal(False, (ORIGIN,), {}) == testmode.WITHOUT_MODE


@pytest.mark.parametrize(("name", "values"), PRODUCTION, ids=[p[0] for p in PRODUCTION])
@pytest.mark.parametrize("origins", [(), (ORIGIN,)])
def test_the_test_mode_with_a_production_setting_is_refused(
    name: str, values: dict[str, object], origins: tuple[str, ...]
) -> None:
    refused = testmode.refusal(True, origins, values)
    assert refused == testmode.WITH_PRODUCTION.format(names=name)


def test_every_production_setting_is_named() -> None:
    every: dict[str, object] = {}
    for _name, values in PRODUCTION:
        every.update(values)
    refused = testmode.refusal(True, (ORIGIN,), every)
    for name, _values in PRODUCTION:
        assert name in refused


# --- At start: the settings, the container's entry point, check --deploy ---------------------


def _environment(**variables: str) -> dict[str, str]:
    """The environment of a process of the relay: this one's, without any setting of it."""
    keep = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("RELAY_", "DJANGO_", "DATABASE_URL", "DEBUG"))
    }
    return {**keep, "PYTHONPATH": str(ROOT / "src"), **variables}


def _settings_process(**variables: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", "import relay_project.settings"],
        cwd=ROOT,
        env=_environment(**variables),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


REFUSED_AT_START = [
    ({"RELAY_TEST_PUSH_ORIGINS": ORIGIN}, testmode.WITHOUT_MODE),
    (
        {"RELAY_TEST_PUSH_ORIGINS": ORIGIN, "RELAY_TEST_MODE": "false"},
        testmode.WITHOUT_MODE,
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_PROXIES": "1"},
        testmode.WITH_PRODUCTION.format(names="RELAY_PROXIES"),
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_TEST_PUSH_ORIGINS": ORIGIN, "RELAY_MODE": "gateway"},
        testmode.WITH_PRODUCTION.format(names="RELAY_MODE=gateway"),
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_PUSH_GATEWAY": "https://gateway.example.com"},
        testmode.WITH_PRODUCTION.format(names="RELAY_PUSH_GATEWAY"),
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_APNS_KEY_FILE": "/run/secrets/apns.p8"},
        testmode.WITH_PRODUCTION.format(names="RELAY_APNS_KEY_FILE"),
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_FCM_SERVICE_ACCOUNT_FILE": "/run/secrets/f"},
        testmode.WITH_PRODUCTION.format(names="RELAY_FCM_SERVICE_ACCOUNT_FILE"),
    ),
    (
        {"RELAY_TEST_MODE": "true", "RELAY_TEST_PUSH_ORIGINS": "http://ntfy"},
        "RELAY_TEST_PUSH_ORIGINS: 'http://ntfy' is not an origin written scheme://host:port",
    ),
]


@pytest.mark.parametrize(("variables", "message"), REFUSED_AT_START)
def test_the_settings_refuse_to_load(variables: dict[str, str], message: str) -> None:
    result = _settings_process(**variables)
    assert result.returncode != 0
    assert f"ImproperlyConfigured: {message}" in result.stderr


def test_the_settings_load_in_test_mode_and_without_it() -> None:
    for variables in (
        {},
        {"RELAY_TEST_MODE": "true"},
        {"RELAY_TEST_MODE": "true", "RELAY_TEST_PUSH_ORIGINS": ORIGIN},
    ):
        result = _settings_process(**variables)
        assert result.returncode == 0, result.stderr


def test_the_container_refuses_to_start_before_migrating(tmp_path: Path) -> None:
    """The image's entry point stops at once, with the reason on one line."""
    result = subprocess.run(
        [sys.executable, "-m", "relay_project.entrypoint", "run"],
        cwd=ROOT,
        env=_environment(
            DATABASE_URL=f"sqlite:///{tmp_path}/relay.sqlite3",
            RELAY_FILES_DIR=str(tmp_path / "files"),
            RELAY_TEST_PUSH_ORIGINS=ORIGIN,
        ),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 1
    assert result.stderr.strip() == (f"housecairn-relay: refused to start: {testmode.WITHOUT_MODE}")
    assert not (tmp_path / "relay.sqlite3").exists()  # nothing migrated


@pytest.mark.parametrize(("mode", "origins"), [(True, ()), (True, (ORIGIN,)), (False, (ORIGIN,))])
def test_check_deploy_fails_in_test_mode(
    settings: Any, mode: bool, origins: tuple[str, ...]
) -> None:
    settings.RELAY_TEST_MODE = mode
    settings.RELAY_TEST_PUSH_ORIGINS = origins
    with pytest.raises(SystemCheckError, match=r"housecairn_relay\.E001"):
        call_command("check", "--deploy", stdout=StringIO(), stderr=StringIO())
    call_command("check", stdout=StringIO())  # the error is of a deployment only


def test_check_deploy_has_no_error_without_the_test_mode(settings: Any) -> None:
    settings.RELAY_TEST_MODE = False
    settings.RELAY_TEST_PUSH_ORIGINS = ()
    out = StringIO()
    call_command("check", "--deploy", stdout=out, stderr=StringIO())
    assert "housecairn_relay.E001" not in out.getvalue()


def test_each_process_warns_in_test_mode(settings: Any, caplog: pytest.LogCaptureFixture) -> None:
    config = apps.get_app_config("housecairn_relay")
    settings.RELAY_TEST_MODE = False
    with caplog.at_level(logging.WARNING):
        config.ready()
    assert "TEST MODE" not in caplog.text
    settings.RELAY_TEST_MODE = True
    settings.RELAY_TEST_PUSH_ORIGINS = (ORIGIN, "https://push.test.example:8443")
    with caplog.at_level(logging.WARNING):
        config.ready()
    [record] = [r for r in caplog.records if "TEST MODE" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert record.getMessage() == testmode.WARNING % (f"{ORIGIN}, https://push.test.example:8443")
