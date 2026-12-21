"""What an escalation level does to the outside world. Every action answers with a
sentence for the ticket's timeline, right or wrong, and never raises.

A relay is physical: one left on is a siren that will not stop, so when a release
is scheduled matters more than the happy path.

    python -m pytest services/ticket-service/test_alarm_actions.py -q
"""
import asyncio
import pathlib
import sys
import types
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
sys.modules.setdefault("gateway_assertion", types.SimpleNamespace(identity_headers=lambda *a: {"X-User-Role": a[1]}))
sys.modules.setdefault("database", types.SimpleNamespace(current_tenant=NS(get=lambda: None)))
sys.modules.setdefault("models", types.SimpleNamespace(Bookmark=lambda **k: NS(**k)))
import alarm_actions as aa  # noqa: E402

TICKET = dict(id="t1", ticket_number="TKT-1", title="Panic button", description=None, severity="high", status="open",
              alarm_type="digital_input", camera_id=7, escalation_level=1, created_at=100.0, last_occurred_at=200.0,
              organization_id="org")


@pytest.fixture()
def cam(monkeypatch):
    """Records camera-management calls; `answers[path]` is a reply or an exception."""
    calls, answers = [], {}

    async def fake(method, path, body=None, role="administrator", timeout=0):
        calls.append((method, path, body, role))
        got = answers.get((method, path))
        if isinstance(got, Exception):
            raise got
        return got
    monkeypatch.setattr(aa, "_camera", fake)
    aa._restores.clear()
    return NS(calls=calls, answers=answers)


def go(action_type, params, ticket=None, wait=0.0, db=None):
    async def run():
        said = await aa.run(NS(action_type=action_type, params=params), NS(**{**TICKET, **(ticket or {})}), db)
        await asyncio.sleep(wait)
        return said
    return asyncio.run(run())


RELAY = "cameras/7/relay-outputs/R1"


def test_relay_pulse_is_released(cam):
    assert go("actuate_relay", {"output_token": "R1", "pulse_seconds": 0.05}, wait=0.15) == "Relay output R1 switched on for 0.05 s"
    assert [c[:3] for c in cam.calls] == [("POST", RELAY, {"state": "active"}), ("POST", RELAY, {"state": "inactive"})]


@pytest.mark.parametrize("params", [{}, {"pulse_seconds": 0}, {"pulse_seconds": "soon"}, {"pulse_seconds": -5},
                                    {"state": "inactive", "pulse_seconds": 0.01}])
def test_no_release_when_none_was_asked_for(cam, params):
    go("actuate_relay", {"output_token": "R1", **params}, wait=0.05)
    assert len(cam.calls) == 1


def test_no_release_when_the_drive_failed(cam):
    cam.answers[("POST", RELAY)] = aa.ActionFailed("Camera timed out")
    assert go("actuate_relay", {"output_token": "R1", "pulse_seconds": 0.01}, wait=0.05) == "Relay output was not switched: Camera timed out"
    assert len(cam.calls) == 1


def test_a_pulse_is_capped_so_a_restart_cannot_leave_it_on_for_long():
    assert aa._seconds(3600, aa.MAX_PULSE_SECONDS) == 60


def test_ptz_goes_to_the_preset_as_the_lowest_rank_then_patrols_again(cam):
    said = go("goto_preset", {"preset_token": "P3", "preset_name": "Gate", "then": "patrol", "tour_token": "T1", "after_seconds": 0.03}, wait=0.1)
    assert said == "Camera moved to preset Gate; its patrol starts again after 0.03 s"
    assert [(c[1], c[3]) for c in cam.calls] == [("cameras/7/ptz/preset/P3", "integration"), ("cameras/7/ptz/tours/T1/start", "integration")]


def test_ptz_can_be_another_camera_that_sees_the_place(cam):
    go("goto_preset", {"preset_token": "P3", "camera_id": 12, "then": "preset", "return_token": "P1", "after_seconds": 0.02}, ticket={"camera_id": None}, wait=0.08)
    assert [c[1] for c in cam.calls] == ["cameras/12/ptz/preset/P3", "cameras/12/ptz/preset/P1"]


def test_ptz_held_by_a_person_is_said_and_nothing_follows(cam):
    cam.answers[("POST", "cameras/7/ptz/preset/P3")] = aa.ActionFailed("Asha is controlling this camera.")
    said = go("goto_preset", {"preset_token": "P3", "then": "patrol", "tour_token": "T1", "after_seconds": 0.01}, wait=0.05)
    assert said == "Camera was not moved to its preset: Asha is controlling this camera." and len(cam.calls) == 1


def test_bookmark_marks_the_latest_occurrence():
    added = []
    assert "“Panic button”" in go("bookmark", {}, db=NS(add=added.append))
    assert (added[0].timestamp, added[0].camera_id, added[0].organization_id) == (200.0, 7, "org")
    assert go("bookmark", {"label": "Look here"}, db=NS(add=added.append)) and added[1].label == "Look here"
    assert go("bookmark", {}, ticket={"camera_id": None}, db=NS(add=added.append)).endswith("this alarm has no camera")


STREAMS = {"profiles": [{"encoder_token": "sub", "relayed": False, "current": {"framerate_limit": 5}},
                        {"encoder_token": "main", "relayed": True, "current": {"framerate_limit": 12}}]}


def test_frame_rate_goes_up_and_comes_back_once_even_for_two_alarms(cam):
    cam.answers[("GET", "cameras/7/stream-config")] = STREAMS

    async def run():
        t, act = NS(**TICKET), NS(action_type="camera_settings", params={"framerate_limit": 25, "restore_seconds": 0.08})
        await aa.run(act, t, None)
        STREAMS["profiles"][1]["current"]["framerate_limit"] = 25      # what the camera now reports
        await asyncio.sleep(0.05)
        await aa.run(act, t, None)                                      # a second alarm extends it
        await asyncio.sleep(0.05)
        assert not [c for c in cam.calls if c[2] == {"framerate_limit": 12}], "put back while the second alarm runs"
        await asyncio.sleep(0.1)
    asyncio.run(run())
    puts = [c[2] for c in cam.calls if c[0] == "PUT"]
    assert puts == [{"framerate_limit": 25}, {"framerate_limit": 25}, {"framerate_limit": 12}]


def test_image_profile_puts_back_only_what_it_changed(cam):
    cam.answers.update({("GET", "cameras/7/imaging"): {"settings": {"Brightness": 50, "Contrast": 40, "IrCutFilter": "AUTO"}},
                        ("POST", "imaging-profiles/3/apply"): [{"camera_id": 7, "ok": True}],
                        ("GET", "imaging-profiles/3"): {"settings": {"Brightness": 90}}})
    said = go("camera_settings", {"imaging_profile_id": 3, "imaging_profile_name": "Night", "restore_seconds": 0.03}, wait=0.1)
    assert said == "Camera set to image profile Night for 0.03 s"
    assert cam.calls[-1][:3] == ("PATCH", "cameras/7/imaging", {"Brightness": 50})


def test_a_refused_profile_is_said(cam):
    cam.answers.update({("GET", "cameras/7/imaging"): {}, ("POST", "imaging-profiles/3/apply"): [{"camera_id": 7, "ok": False, "error": "Camera timed out"}]})
    assert "Camera timed out" in go("camera_settings", {"imaging_profile_id": 3})


def test_nothing_escapes(cam):
    cam.answers[("POST", RELAY)] = ZeroDivisionError()
    assert go("actuate_relay", {"output_token": "R1"}) == "Relay output was not switched: ZeroDivisionError"
    for kind in aa.ACTIONS:
        assert go(kind, {}, ticket={"camera_id": None}, db=NS(add=lambda _: None)).startswith(aa._FAILED[kind])
