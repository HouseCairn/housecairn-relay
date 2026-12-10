# SPDX-License-Identifier: AGPL-3.0-only
"""The Compose files for Coolify (``docs/coolify.md``): the relay and the push gateway.

``deploy/coolify/relay/docker-compose.yaml`` and ``deploy/coolify/gateway/docker-compose.yaml``
must run the image published from ``main`` with the hardening of ``docs/self-hosting.md``,
expose every setting the relay reads (``src/relay_project/settings.py``) with the default of
the image, mount the credential files empty, and keep out what breaks under Coolify: a
published port, an ``env_file``, a fixed network range, a project name. Modelled on the test
of the Coolify file of the web application (HouseCairn/housecairn).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
RELAY = ROOT / "deploy" / "coolify" / "relay" / "docker-compose.yaml"
GATEWAY = ROOT / "deploy" / "coolify" / "gateway" / "docker-compose.yaml"
SELF_HOSTING = ROOT / "docs" / "self-hosting.md"
SETTINGS = ROOT / "src" / "relay_project" / "settings.py"
DOCKERFILE = ROOT / "Dockerfile"

IMAGE = re.compile(r"^ghcr\.io/housecairn/housecairn-relay:edge@sha256:[0-9a-f]{64}$")
# Settings the relay reads that the Coolify file of the relay leaves out on purpose.
NOT_IN_COOLIFY = {
    "RELAY_TEST_MODE",  # tests only: the relay refuses it with production settings
    "RELAY_TEST_PUSH_ORIGINS",  # tests only, and refused without RELAY_TEST_MODE
    "DATABASE_URL",  # set by the image to SQLite in the /data volume
    "RELAY_FILES_DIR",  # set by the image to /data/files
    "SECRET_KEY",  # the relay signs nothing with it, and draws one at start
}
# What the push gateway needs, and nothing else (RELAY_MODE=gateway, docs/self-hosting.md).
GATEWAY_VARIABLES = {
    "SERVICE_URL_GATEWAY_8000",
    "ALLOWED_HOSTS",
    "RELAY_PROXIES",
    "DEBUG",
    "RELAY_MODE",
    "RELAY_APNS_KEY_FILE",
    "RELAY_APNS_KEY_ID",
    "RELAY_APNS_TEAM_ID",
    "RELAY_APNS_TOPIC",
    "RELAY_FCM_SERVICE_ACCOUNT_FILE",
    "RELAY_GATEWAY_WAKES_PER_RELAY",
    "RELAY_GATEWAY_WAKES_PER_TOKEN",
}
# The credential file of each setting, mounted empty from Coolify's file storage.
SECRET_FILES = {
    "RELAY_APPLE_KEY_FILE": "/run/secrets/apple-api-key.p8",
    "RELAY_GOOGLE_SERVICE_ACCOUNT_FILE": "/run/secrets/google-play-service-account.json",
    "RELAY_APNS_KEY_FILE": "/run/secrets/apns-key.p8",
    "RELAY_FCM_SERVICE_ACCOUNT_FILE": "/run/secrets/fcm-service-account.json",
    "RELAY_VAPID_KEY_FILE": "/run/secrets/vapid.pem",
}
GATEWAY_SECRET_FILES = {
    name: SECRET_FILES[name] for name in ("RELAY_APNS_KEY_FILE", "RELAY_FCM_SERVICE_ACCOUNT_FILE")
}
# Keys of a Coolify service template header (templates/compose/*.yaml in Coolify).
HEADER_KEYS = ("documentation", "slogan", "category", "tags", "port")
FILES = {"relay": RELAY, "gateway": GATEWAY}
TEST_NET = "192.0.2.0/24"  # RFC 5737


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text("utf-8"))
    assert isinstance(data, dict)
    return data


def _service(data: dict[str, Any], name: str) -> dict[str, Any]:
    service = data["services"][name]
    assert isinstance(service, dict)
    return service


def _environment(service: dict[str, Any]) -> dict[str, str | None]:
    environment = service["environment"]
    assert isinstance(environment, list), "a list, as in Coolify's service templates"
    pairs = (str(item).partition("=") for item in environment)
    return {name: (value if sep else None) for name, sep, value in pairs}


def _default(name: str, value: str | None) -> str | None:
    """The value Compose gives ``${NAME:-default}`` when Coolify has nothing for NAME."""
    match = re.fullmatch(rf"\$\{{{name}:-([^}}]*)\}}", value or "")
    return match.group(1) if match else None


def settings_variables() -> set[str]:
    """Every environment variable ``settings.py`` reads."""
    names = set(re.findall(r"env\.\w+\(\s*\"([A-Z][A-Z0-9_]+)\"", SETTINGS.read_text("utf-8")))
    assert {"DATABASE_URL", "RELAY_PROXIES", "RELAY_REQUIRE_ENTITLEMENT"} <= names
    return names


def documented_variables() -> set[str]:
    """The variables of the table of ``docs/self-hosting.md``."""
    names: set[str] = set()
    for line in SELF_HOSTING.read_text("utf-8").splitlines():
        if line.startswith("| `"):
            names.update(re.findall(r"`([A-Z][A-Z0-9_]+)`", line.split("|")[1]))
    return names


def self_hosting_example() -> dict[str, Any]:
    """The service of the Docker Compose example of ``docs/self-hosting.md``."""
    text = SELF_HOSTING.read_text("utf-8")
    block = re.search(r"Or with Docker Compose:\n\n```yaml\n(.*?)```", text, flags=re.DOTALL)
    assert block
    return _service(yaml.safe_load(block.group(1)), "relay")


def image_healthcheck() -> dict[str, str]:
    """The options and the command of the ``HEALTHCHECK`` of the Dockerfile."""
    text = DOCKERFILE.read_text("utf-8").replace("\\\n", " ")
    line = re.search(r"^HEALTHCHECK (.*)$", text, flags=re.MULTILINE)
    assert line
    options = dict(re.findall(r"--([a-z-]+)=(\S+)", line.group(1)))
    options["CMD"] = line.group(1).split(" CMD ", 1)[1].strip()
    return options


def coolify_problems(data: dict[str, Any]) -> list[str]:
    """What would break a deployment under Coolify, or two resources on one server."""
    problems = []
    if "name" in data:
        problems.append("project name")
    for name, service in data["services"].items():
        for key in ("ports", "env_file", "network_mode", "container_name"):
            if key in service:
                problems.append(f"{name}: {key}")
    for name, network in (data.get("networks") or {}).items():
        if (network or {}).get("ipam"):
            problems.append(f"network {name}: fixed range")
    return problems


def secret_problems(service: dict[str, Any]) -> list[str]:
    """A credential file that is not an empty file mount Coolify creates and lets edit."""
    problems = []
    for volume in service["volumes"]:
        if not isinstance(volume, dict):
            continue
        target = volume.get("target", "")
        if volume.get("type") != "bind" or not target.startswith("/run/secrets/"):
            problems.append(f"{target}: not a bind under /run/secrets")
            continue
        if volume.get("content") != "":
            problems.append(f"{target}: content in the repository")
        if volume.get("is_directory") is not False:
            problems.append(f"{target}: not a file")
        if volume.get("read_only"):
            # Coolify then locks the editor of the file, which could never be filled.
            problems.append(f"{target}: read_only")
        if volume.get("source") != "./secrets/" + target.removeprefix("/run/secrets/"):
            problems.append(f"{target}: source outside ./secrets")
    return problems


def _mounted_files(service: dict[str, Any]) -> set[str]:
    return {v["target"] for v in service["volumes"] if isinstance(v, dict)}


@pytest.fixture(scope="module")
def relay() -> dict[str, Any]:
    return _load(RELAY)


@pytest.fixture(scope="module")
def gateway() -> dict[str, Any]:
    return _load(GATEWAY)


@pytest.fixture(scope="module", params=sorted(FILES))
def each(request: pytest.FixtureRequest) -> tuple[str, dict[str, Any]]:
    name = str(request.param)
    return name, _service(_load(FILES[name]), name)


# --- Image, hardening, health check ---------------------------------------------------------


def test_one_image_pinned_by_digest(relay: dict[str, Any], gateway: dict[str, Any]) -> None:
    image = _service(relay, "relay")["image"]
    assert IMAGE.fullmatch(image)
    assert _service(gateway, "gateway")["image"] == image


def test_hardening_of_the_self_hosting_example(each: tuple[str, dict[str, Any]]) -> None:
    _, service = each
    example = self_hosting_example()
    for key in ("read_only", "cap_drop", "security_opt", "restart"):
        assert service[key] == example[key], key
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["pull_policy"] == "missing"


def test_health_check_of_the_image(each: tuple[str, dict[str, Any]]) -> None:
    _, service = each
    image = image_healthcheck()
    healthcheck = service["healthcheck"]
    assert ["CMD", *json.loads(image["CMD"])] == healthcheck["test"]
    for key in ("interval", "timeout", "retries", "start-interval"):
        assert str(healthcheck[key.replace("-", "_")]) == image[key], key
    # Longer than the image's: it covers the migrations of the first start.
    assert int(healthcheck["start_period"].removesuffix("s")) >= int(
        image["start-period"].removesuffix("s")
    )


def test_data_in_a_named_volume(each: tuple[str, dict[str, Any]]) -> None:
    name, service = each
    data = _load(FILES[name])
    assert f"{name}-data:/data" in service["volumes"]
    assert f"{name}-data" in data["volumes"]


# --- What breaks under Coolify --------------------------------------------------------------


def test_nothing_that_breaks_under_coolify(relay: dict[str, Any], gateway: dict[str, Any]) -> None:
    assert coolify_problems(relay) == []
    assert coolify_problems(gateway) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(name="relay"),
        lambda d: d["services"]["relay"].update(ports=["8000:8000"]),
        lambda d: d["services"]["relay"].update(env_file=".env"),
        lambda d: d["services"]["relay"].update(container_name="relay"),
        lambda d: d.update(networks={"default": {"ipam": {"config": [{"subnet": TEST_NET}]}}}),
    ],
)
def test_coolify_problems_are_caught(
    relay: dict[str, Any], change: Callable[[dict[str, Any]], None]
) -> None:
    mutant = yaml.safe_load(yaml.safe_dump(relay))
    change(mutant)
    assert len(coolify_problems(mutant)) == 1


@pytest.mark.parametrize("path", sorted(FILES.values()))
def test_template_header(path: Path) -> None:
    header = {}
    for line in path.read_text("utf-8").splitlines():
        if not line.startswith("# ") or ":" not in line:
            break
        key, _, value = line[2:].partition(":")
        header[key] = value.strip()
    assert tuple(header) == HEADER_KEYS
    assert header["port"] == "8000"
    assert all(header.values())


def test_domain_comes_from_coolify(each: tuple[str, dict[str, Any]]) -> None:
    name, service = each
    environment = _environment(service)
    # Declared without a value: Coolify generates the URL and routes it to port 8000.
    assert environment[f"SERVICE_URL_{name.upper()}_8000"] is None
    assert environment["ALLOWED_HOSTS"] == f"${{SERVICE_FQDN_{name.upper()}}}"
    # Coolify's proxy appends the client's address to X-Forwarded-For.
    assert environment["RELAY_PROXIES"] == "${RELAY_PROXIES:-1}"
    assert environment["DEBUG"] == "false"
    assert environment["RELAY_MODE"] == name


# --- Variables ------------------------------------------------------------------------------


def test_the_documentation_lists_every_setting() -> None:
    assert documented_variables() == settings_variables()


def test_every_setting_is_in_the_relay_file(relay: dict[str, Any]) -> None:
    """A setting the relay reads must be one Coolify shows, or be left out on purpose."""
    environment = _environment(_service(relay, "relay"))
    assert settings_variables() - set(environment) - NOT_IN_COOLIFY == set()
    assert not NOT_IN_COOLIFY & set(environment)
    assert settings_variables() >= NOT_IN_COOLIFY


def test_a_missing_variable_is_caught(relay: dict[str, Any]) -> None:
    mutant = yaml.safe_load(yaml.safe_dump(relay))
    service = _service(mutant, "relay")
    service["environment"] = [
        item for item in service["environment"] if not item.startswith("RELAY_GOOGLE_")
    ]
    missing = settings_variables() - set(_environment(service)) - NOT_IN_COOLIFY
    assert missing == {
        "RELAY_GOOGLE_SERVICE_ACCOUNT_FILE",
        "RELAY_GOOGLE_PACKAGE_NAME",
        "RELAY_GOOGLE_PUBSUB_AUDIENCE",
        "RELAY_GOOGLE_PUBSUB_SERVICE_ACCOUNT",
    }


def test_the_gateway_file_has_the_gateway_settings_only(gateway: dict[str, Any]) -> None:
    environment = _environment(_service(gateway, "gateway"))
    assert set(environment) == GATEWAY_VARIABLES


def test_every_variable_has_a_default(each: tuple[str, dict[str, Any]]) -> None:
    """None is required (``:?``): every resource deploys as it is."""
    _, service = each
    fixed = {"ALLOWED_HOSTS", "DEBUG", "RELAY_MODE"}
    for name, value in _environment(service).items():
        if value is None or name in fixed:
            continue
        assert value.startswith(f"${{{name}:-"), name
        assert ":?" not in value, name


def test_no_subscription_by_default(relay: dict[str, Any]) -> None:
    """``true`` is set in Coolify, on the hosted relay only (docs/coolify.md)."""
    environment = _environment(_service(relay, "relay"))
    assert environment["RELAY_REQUIRE_ENTITLEMENT"] == "${RELAY_REQUIRE_ENTITLEMENT:-false}"


# Prints the settings of the relay as JSON, in a process of its own.
_DUMP_SETTINGS = """
import json, sys
import django
django.setup()
from django.conf import settings
wrapped = settings._wrapped
values = {name: repr(getattr(wrapped, name)) for name in dir(wrapped) if name.isupper()}
json.dump(values, sys.stdout, sort_keys=True)
"""


def _django_settings(environ: dict[str, str], data_dir: Path) -> dict[str, str]:
    environ = {
        **environ,
        "DJANGO_SETTINGS_MODULE": "relay_project.settings",
        "ALLOWED_HOSTS": "relay.example.com",
        "DATABASE_URL": f"sqlite:///{data_dir / 'relay.sqlite3'}",
        "RELAY_FILES_DIR": str(data_dir / "files"),
    }
    run = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, "-c", _DUMP_SETTINGS],
        env=environ,
        cwd=ROOT / "src",
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr[-2000:]
    values = json.loads(run.stdout)
    assert isinstance(values, dict)
    values.pop("SECRET_KEY")  # drawn by each process
    return values


def test_defaults_are_those_of_the_image(each: tuple[str, dict[str, Any]], tmp_path: Path) -> None:
    """The file, with nothing set in Coolify, gives the settings of no variable at all.

    Except what it sets on purpose: one proxy, and the mode of the resource.
    """
    name, service = each
    environment = _environment(service)
    defaults = {
        key: default
        for key, value in environment.items()
        if (default := _default(key, value)) is not None
    }
    assert defaults
    base = {key: value for key, value in os.environ.items() if not key.startswith("RELAY_")}
    base = {key: value for key, value in base.items() if key not in environment}
    absent = _django_settings({**base, "RELAY_MODE": name}, tmp_path)
    coolify = _django_settings({**base, **defaults, "RELAY_MODE": name}, tmp_path)
    changed = {key for key in absent.keys() | coolify.keys() if absent.get(key) != coolify.get(key)}
    assert changed == {"RELAY_PROXIES", "REST_FRAMEWORK"}
    assert coolify["RELAY_PROXIES"] == "1"


# --- Credential files -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "files"), [("relay", SECRET_FILES), ("gateway", GATEWAY_SECRET_FILES)]
)
def test_credential_files_are_mounted_empty(name: str, files: dict[str, str]) -> None:
    service = _service(_load(FILES[name]), name)
    assert secret_problems(service) == []
    assert _mounted_files(service) == set(files.values())
    environment = _environment(service)
    for variable in files:
        # Empty by default: the file is never read until its variable names it.
        assert environment[variable] == f"${{{variable}:-}}", variable


def test_every_file_setting_has_its_mount() -> None:
    files = {name for name in settings_variables() if name.endswith("_FILE")}
    assert files == set(SECRET_FILES)


@pytest.mark.parametrize(
    "change",
    [
        lambda v: v.update(content="not empty"),
        lambda v: v.update(read_only=True),
        lambda v: v.pop("is_directory"),
        lambda v: v.update(source="/etc/relay/apns-key.p8"),
        lambda v: v.update(target="/app/apns-key.p8"),
    ],
)
def test_secret_problems_are_caught(
    relay: dict[str, Any], change: Callable[[dict[str, Any]], object]
) -> None:
    mutant = yaml.safe_load(yaml.safe_dump(relay))
    service = _service(mutant, "relay")
    volume = next(v for v in service["volumes"] if isinstance(v, dict))
    change(volume)
    assert len(secret_problems(service)) == 1
