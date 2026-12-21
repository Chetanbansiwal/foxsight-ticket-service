"""What an escalation level does besides notifying people.

Each action returns one sentence saying what happened, which goes into the
ticket's timeline: an operator must be able to see that the siren was switched
on — or that it was not, and why. Nothing here raises into the escalation loop.
"""

import asyncio
import os
import re
import time
from typing import Any, Dict, Optional

import httpx
import structlog

import gateway_assertion

logger = structlog.get_logger()

CAMERA_MANAGEMENT_URL = os.getenv("SERVICE_CAMERA_MANAGEMENT_URL", "http://camera-management:8000")
MAX_PULSE_SECONDS = 60          # see release_later
MAX_RETURN_SECONDS = 3600
ACTIONS = ("actuate_relay", "webhook", "goto_preset", "bookmark", "camera_settings")


class ActionFailed(Exception):
    """Said to the operator as it is."""


def _headers(role: str = "administrator") -> Dict[str, str]:
    # The tenant the escalation loop pinned: camera-management answers for it.
    from database import current_tenant
    return gateway_assertion.identity_headers("0", role, "escalation-engine", current_tenant.get())


async def _camera(method: str, path: str, body=None, role: str = "administrator", timeout: float = 15.0) -> Any:
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.request(method, f"{CAMERA_MANAGEMENT_URL}/{path}", json=body, headers=_headers(role))
    except httpx.HTTPError as e:
        raise ActionFailed(f"the camera service did not answer ({type(e).__name__})")
    if r.status_code >= 400:
        try:
            why = r.json().get("detail")
        except Exception:
            why = None
        raise ActionFailed(str(why or f"error {r.status_code}")[:200])
    return r.json() if r.content else None


def _seconds(value, ceiling: int) -> float:
    try:
        return max(0.0, min(float(value or 0), ceiling))
    except (TypeError, ValueError):
        return 0.0


def _later(seconds: float, what: str, coro_fn) -> None:
    """Run `coro_fn` after `seconds`. Not awaited: the escalation loop must not sit
    out a pulse. If the service restarts inside the window it does not happen —
    why the ceilings are small, and why the screen says so."""
    async def run():
        await asyncio.sleep(seconds)
        try:
            await coro_fn()
        except Exception as e:
            logger.warning("follow-up of an alarm action failed", what=what, error=str(e))
    asyncio.create_task(run())


async def actuate_relay(ticket, p: Dict[str, Any], _db) -> str:
    token = p.get("output_token") or p.get("token")
    if not token:
        raise ActionFailed("no output is chosen")
    if ticket.camera_id is None:
        raise ActionFailed("this alarm has no camera")
    path = f"cameras/{ticket.camera_id}/relay-outputs/{token}"
    state = p.get("state", "active")
    await _camera("POST", path, {"state": state}, timeout=10.0)
    on = state in (True, "active", "on", "activate", "1", 1)
    pulse = _seconds(p.get("pulse_seconds"), MAX_PULSE_SECONDS) if on else 0
    if pulse:
        _later(pulse, "release relay", lambda: _camera("POST", path, {"state": "inactive"}))
    return f"Relay output {token} switched {'on' if on else 'off'}" + (f" for {pulse:g} s" if pulse else "")


async def webhook(ticket, p: Dict[str, Any], _db) -> str:
    url = p.get("url")
    if not url:
        raise ActionFailed("no address is set")
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(url, json=summary(ticket))
    except httpx.HTTPError as e:
        raise ActionFailed(f"no answer ({type(e).__name__})")
    if r.status_code >= 400:
        raise ActionFailed(f"it answered {r.status_code}")
    host = re.sub(r"^https?://([^/@]*@)?([^/:?#]+).*$", r"\2", url)
    return f"Webhook to {host} delivered"


async def goto_preset(ticket, p: Dict[str, Any], _db) -> str:
    """Move a PTZ camera: the one that raised the alarm, or a named one that can
    see the place. Asked with the lowest rank, so it never takes a camera from a
    person who is driving it."""
    camera = int(p.get("camera_id") or 0) or ticket.camera_id
    preset = str(p.get("preset_token") or "")
    if not preset:
        raise ActionFailed("no preset is chosen")
    if camera is None:
        raise ActionFailed("this alarm has no camera")
    await _camera("POST", f"cameras/{camera}/ptz/preset/{preset}", role="integration")
    back, after = p.get("then") or "stay", _seconds(p.get("after_seconds"), MAX_RETURN_SECONDS)
    name = p.get("preset_name") or preset
    if back == "patrol" and p.get("tour_token"):
        _later(after or 30, "restart patrol", lambda: _camera(
            "POST", f"cameras/{camera}/ptz/tours/{p['tour_token']}/start", role="integration"))
        return f"Camera moved to preset {name}; its patrol starts again after {after or 30:g} s"
    if back == "preset" and p.get("return_token"):
        _later(after or 30, "return to preset", lambda: _camera(
            "POST", f"cameras/{camera}/ptz/preset/{p['return_token']}", role="integration"))
        return f"Camera moved to preset {name}; it goes back after {after or 30:g} s"
    return f"Camera moved to preset {name}"


async def bookmark(ticket, p: Dict[str, Any], db) -> str:
    import uuid
    from models import Bookmark
    if ticket.camera_id is None:
        raise ActionFailed("this alarm has no camera")
    label = (str(p.get("label") or "").strip() or ticket.title or "Alarm")[:200]
    db.add(Bookmark(id=str(uuid.uuid4()), camera_id=ticket.camera_id,
                    timestamp=ticket.last_occurred_at or ticket.created_at or time.time(), label=label,
                    note=f"Made automatically by alarm {ticket.ticket_number}", color="#ef4444",
                    organization_id=ticket.organization_id, created_at=time.time()))
    return f"Bookmark “{label}” added to the recording"


# Camera settings to put back, by camera. A second alarm inside the window extends
# it and must not record the raised values as the ones to return to.
_restores: Dict[int, Dict[str, Any]] = {}


async def camera_settings(ticket, p: Dict[str, Any], _db) -> str:
    """Raise the frame rate or apply an image profile, and put it back later."""
    camera = ticket.camera_id
    if camera is None:
        raise ActionFailed("this alarm has no camera")
    keep = _seconds(p.get("restore_seconds"), MAX_RETURN_SECONDS) or 60
    done, undo = [], []
    if p.get("framerate_limit"):
        config = await _camera("GET", f"cameras/{camera}/stream-config")
        encoder = _main_encoder(config)
        if not encoder:
            raise ActionFailed("the camera does not report its stream settings")
        fps, before = int(p["framerate_limit"]), (encoder.get("current") or {}).get("framerate_limit")
        path = f"cameras/{camera}/stream-config/{encoder['encoder_token']}"
        await _camera("PUT", path, {"framerate_limit": fps}, timeout=20.0)
        done.append(f"{fps} frames a second")
        if before:
            undo.append(("PUT", path, {"framerate_limit": int(before)}))
    if p.get("imaging_profile_id"):
        before = await _camera("GET", f"cameras/{camera}/imaging")
        result = await _camera("POST", f"imaging-profiles/{int(p['imaging_profile_id'])}/apply", {"camera_ids": [camera]}, timeout=20.0)
        first = (result or [{}])[0]
        if not first.get("ok"):
            raise ActionFailed(f"the image profile was refused: {first.get('error') or 'unknown reason'}")
        done.append(f"image profile {p.get('imaging_profile_name') or p['imaging_profile_id']}")
        # Only what the profile changes is put back: a camera refuses a request
        # that names a field it does not have.
        profile = await _camera("GET", f"imaging-profiles/{int(p['imaging_profile_id'])}")
        now = (before or {}).get("settings") or {}
        back = {k: now[k] for k in ((profile or {}).get("settings") or {}) if now.get(k) is not None}
        if back:
            undo.append(("PATCH", f"cameras/{camera}/imaging", back))
    if not done:
        raise ActionFailed("nothing to change is chosen")
    pending = _restores.get(camera)
    if pending:
        pending["until"] = time.time() + keep
    elif undo:
        _restores[camera] = {"until": time.time() + keep, "undo": undo}
        _later(keep, "restore camera settings", lambda: _restore(camera))
    return f"Camera set to {' and '.join(done)} for {keep:g} s"


def _main_encoder(config) -> Optional[Dict[str, Any]]:
    """The stream Foxsight records and shows, from GET stream-config."""
    profiles = config if isinstance(config, list) else (config or {}).get("profiles") or []
    usable = [p for p in profiles if p.get("encoder_token")]
    return next((p for p in usable if p.get("relayed")), usable[0] if usable else None)


async def _restore(camera: int) -> None:
    while (left := _restores[camera]["until"] - time.time()) > 0:
        await asyncio.sleep(left)
    for method, path, body in _restores.pop(camera)["undo"]:
        try:
            await _camera(method, path, body, timeout=20.0)
        except ActionFailed as e:
            logger.warning("camera settings not restored", camera_id=camera, path=path, error=str(e))


def summary(ticket) -> Dict[str, Any]:
    """An alarm as other systems see it (webhook, MQTT, SNMP)."""
    return {"ticket_id": ticket.id, "ticket_number": ticket.ticket_number, "title": ticket.title,
            "description": ticket.description, "severity": ticket.severity, "status": ticket.status,
            "alarm_type": ticket.alarm_type, "camera_id": ticket.camera_id,
            "escalation_level": ticket.escalation_level, "created_at": ticket.created_at,
            "last_occurred_at": ticket.last_occurred_at}


_RUN = {"actuate_relay": actuate_relay, "webhook": webhook, "goto_preset": goto_preset,
        "bookmark": bookmark, "camera_settings": camera_settings}
_FAILED = {"actuate_relay": "Relay output was not switched", "webhook": "Webhook was not delivered",
           "goto_preset": "Camera was not moved to its preset", "bookmark": "Bookmark was not added",
           "camera_settings": "Camera settings were not changed"}


LABELS = {"actuate_relay": "Switch relay output", "webhook": "Call webhook", "goto_preset": "Move camera to preset",
          "bookmark": "Add bookmark", "camera_settings": "Change camera settings"}


def failed(said: str) -> bool:
    return any(said.startswith(f) for f in _FAILED.values())


async def run(action, ticket, db) -> str:
    """Do it; the sentence for the timeline, whatever happened."""
    try:
        said = await _RUN[action.action_type](ticket, action.params or {}, db)
        logger.info("alarm action done", action=action.action_type, ticket_id=ticket.id, said=said)
        return said
    except ActionFailed as e:
        said = f"{_FAILED[action.action_type]}: {e}"
    except Exception as e:
        said = f"{_FAILED[action.action_type]}: {type(e).__name__}"
        logger.warning("alarm action error", action=action.action_type, ticket_id=ticket.id, error=str(e))
    logger.warning("alarm action failed", action=action.action_type, ticket_id=ticket.id, said=said)
    return said
