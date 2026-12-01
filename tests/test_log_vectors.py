# SPDX-License-Identifier: AGPL-3.0-only
"""The record vectors of the mobile repository (section 2.5): the relay accepts the valid log
and refuses every altered one, in its verifier and over HTTP."""

from __future__ import annotations

from typing import Any

import pytest
from rest_framework.test import APIClient

from conftest import ADMIN, LOG, OTHER_SPACE, SPACE, VECTORS, b64, create_space, login
from housecairn_relay import membership
from housecairn_relay.wire import Rejected

pytestmark = pytest.mark.django_db

RECORD = VECTORS["record"]


def records(log: list[dict[str, str]]) -> list[membership.Record]:
    return [membership.Record.parse(r) for r in log]


def test_the_valid_log_verifies_with_its_state() -> None:
    state = membership.verify(SPACE, records(LOG))
    expected = RECORD["valid"]["state"]
    assert state.epoch == expected["epoch"]
    assert {b64(d.id): d.last_seq for d in state.devices.values() if d.removed} == expected[
        "removed"
    ]
    assert state.purged == expected["purged"]
    assert state.recovery is not None
    assert state.recovery.id.hex() == RECORD["recovery"]["id"]
    assert state.length == len(LOG)


@pytest.mark.parametrize("case", RECORD["valid_more"], ids=lambda c: c["why"])
def test_more_valid_logs_verify(case: dict[str, Any]) -> None:
    membership.verify(SPACE, records(case["log"]))


@pytest.mark.parametrize("case", RECORD["reject"], ids=lambda c: c["why"])
def test_every_altered_log_is_refused_at_its_last_record(case: dict[str, Any]) -> None:
    space = bytes.fromhex(case.get("space", VECTORS["space"]))
    log = case["log"]
    # Everything before the last record is valid.
    if len(log) > 1:
        membership.verify(space, records(log[:-1]))
    with pytest.raises(Rejected):
        membership.verify(space, records(log))


def test_the_relay_takes_the_valid_log_record_by_record(client: APIClient) -> None:
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    for record in LOG[1:]:
        answer = admin.post(f"/v1/spaces/{b64(SPACE)}/log", record, format="json")
        assert answer.status_code == 201, answer.content
    got = admin.get(f"/v1/spaces/{b64(SPACE)}/log").json()["records"]
    assert got == LOG
    head = admin.get(f"/v1/spaces/{b64(SPACE)}/head").json()
    assert head["log"] == len(LOG) - 1
    assert head["epoch"] == RECORD["valid"]["state"]["epoch"]


@pytest.mark.parametrize(
    "case", [c for c in RECORD["reject"] if "space" not in c], ids=lambda c: c["why"]
)
def test_the_relay_refuses_every_altered_record(client: APIClient, case: dict[str, Any]) -> None:
    log = case["log"]
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    for record in log[1:-1]:
        assert admin.post(f"/v1/spaces/{b64(SPACE)}/log", record, format="json").status_code == 201
    answer = admin.post(f"/v1/spaces/{b64(SPACE)}/log", log[-1], format="json")
    if case["why"] == "record placed after one it does not follow (prev)":
        # Its n is not the next index: refused before its signature is read.
        assert answer.status_code == 409
    else:
        assert answer.status_code in (400, 403), answer.content
    assert answer.json()["error"] in ("bad_request", "forbidden", "conflict")
    stored = admin.get(f"/v1/spaces/{b64(SPACE)}/log").json()["records"]
    assert stored == log[:-1]


def test_a_purge_by_a_member_who_is_not_an_admin_is_forbidden(client: APIClient) -> None:
    case = next(c for c in RECORD["reject"] if c["why"].startswith("purge signed by a member"))
    assert create_space(client).status_code == 201
    admin = login(client, ADMIN)
    assert (
        admin.post(f"/v1/spaces/{b64(SPACE)}/log", case["log"][1], format="json").status_code == 201
    )
    answer = admin.post(f"/v1/spaces/{b64(SPACE)}/log", case["log"][2], format="json")
    assert answer.status_code == 403
    assert answer.json() == {"error": "forbidden", "detail": "signer is not an admin"}


def test_a_genesis_of_another_space_is_refused(client: APIClient) -> None:
    answer = client.post(
        "/v1/spaces", {"space": b64(OTHER_SPACE), "genesis": LOG[0], "envelopes": []}, format="json"
    )
    assert answer.status_code == 403
    assert answer.json()["error"] == "forbidden"


def test_a_log_that_does_not_start_with_genesis_is_refused() -> None:
    with pytest.raises(Rejected):
        membership.verify(SPACE, records(LOG[1:]))
    with pytest.raises(Rejected):
        membership.verify(SPACE, [])
