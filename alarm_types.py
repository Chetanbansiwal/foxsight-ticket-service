"""Alarm types as the site describes them, and the results a ticket can end with.

Built-in kinds are named in the web client (utils/alarmTypes.ts); here is only
what an administrator adds: work instructions and a category for any kind, and
whole new kinds ("Fire door open") for manual alarms and other systems.
"""

import json
import re
import time
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

import site_settings
from audit import client_ip_from_headers, record_audit
from auth import get_current_user_flexible
from database import get_db
from models import AlarmSource, AlarmTypeSetting, User

router = APIRouter()
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_RESULTS = ["Real incident", "False alarm", "Test", "No action needed"]
_KEY = re.compile(r"^[a-z][a-z0-9_]{1,49}$")


class TypeInput(BaseModel):
    label: Optional[str] = Field(None, max_length=100)
    category: Optional[str] = Field(None, max_length=60)
    instructions: Optional[str] = Field(None, max_length=4000)
    severity: Optional[str] = None


class ResultsInput(BaseModel):
    results: List[str]


def slug(label: str) -> str:
    """"Fire door open" → custom_fire_door_open. Prefixed, so a new built-in kind
    can never collide with one a site made up."""
    return ("custom_" + re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_"))[:50].rstrip("_")


def _out(t: AlarmTypeSetting) -> dict:
    return {"alarm_type": t.alarm_type, "is_custom": t.is_custom, "label": t.label, "category": t.category,
            "instructions": t.instructions, "severity": t.severity}


def _admin(user: User) -> User:
    if str(getattr(user.role, "value", user.role)) not in ("administrator", "org_admin", "platform_admin"):
        raise HTTPException(status_code=403, detail="Administrator access is required")
    return user


async def results(db: AsyncSession, organization_id: Optional[str]) -> List[str]:
    raw = await site_settings.read(db, site_settings.key("alarm.results", organization_id))
    return json.loads(raw) if raw else list(DEFAULT_RESULTS)


async def setting_for(db: AsyncSession, alarm_type: Optional[str]) -> Optional[AlarmTypeSetting]:
    if not alarm_type:
        return None
    return (await db.execute(select(AlarmTypeSetting).where(AlarmTypeSetting.alarm_type == alarm_type))).scalars().first()


async def _audit(request: Request, user: User, detail: str) -> None:
    await record_audit(action="alarm_types_changed", user_id=user.id, username=user.username, role=user.role,
                       resource_type="settings", detail=detail, client_ip=client_ip_from_headers(request),
                       user_agent=request.headers.get("user-agent"), source_service="ticket-service")


@router.get("/api/alarm-types")
async def list_types(user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AlarmTypeSetting).order_by(AlarmTypeSetting.label))).scalars().all()
    return {"types": [_out(t) for t in rows], "results": await results(db, user.organization_id)}


@router.post("/api/alarm-types")
async def add_type(body: TypeInput, request: Request, user: User = Depends(get_current_user_flexible),
                   db: AsyncSession = Depends(get_db)):
    _admin(user)
    label = (body.label or "").strip()
    alarm_type = slug(label)
    if len(label) < 2 or not _KEY.match(alarm_type) or alarm_type == "custom":
        raise HTTPException(status_code=422, detail="Enter a name with letters or digits")
    if body.severity not in SEVERITIES:
        raise HTTPException(status_code=422, detail="Choose a severity")
    if await setting_for(db, alarm_type):
        raise HTTPException(status_code=409, detail=f"There is already an alarm type like “{label}”")
    row = AlarmTypeSetting(id=str(uuid.uuid4()), organization_id=user.organization_id, alarm_type=alarm_type,
                           is_custom=True, label=label, category=(body.category or "").strip() or None,
                           instructions=(body.instructions or "").strip() or None, severity=body.severity, updated_at=time.time())
    db.add(row)
    await db.commit()
    await _audit(request, user, f"Added alarm type {label}")
    return _out(row)


@router.put("/api/alarm-types/{alarm_type}")
async def change_type(alarm_type: str, body: TypeInput, request: Request,
                      user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    """Instructions and category for any kind; name and severity only for the site's own."""
    _admin(user)
    if not _KEY.match(alarm_type):
        raise HTTPException(status_code=422, detail="Unknown alarm type")
    row = await setting_for(db, alarm_type)
    if row is None:
        row = AlarmTypeSetting(id=str(uuid.uuid4()), organization_id=user.organization_id, alarm_type=alarm_type, is_custom=False)
        db.add(row)
    given = body.model_dump(exclude_unset=True)
    for name in ("category", "instructions"):
        if name in given:
            setattr(row, name, (given[name] or "").strip() or None)
    if row.is_custom:
        if (given.get("label") or "").strip():
            row.label = given["label"].strip()
        if given.get("severity") in SEVERITIES:
            row.severity = given["severity"]
    row.updated_at = time.time()
    await db.commit()
    await _audit(request, user, f"Changed alarm type {row.label or alarm_type}")
    return _out(row)


@router.delete("/api/alarm-types/{alarm_type}")
async def remove_type(alarm_type: str, request: Request, user: User = Depends(get_current_user_flexible),
                      db: AsyncSession = Depends(get_db)):
    _admin(user)
    row = await setting_for(db, alarm_type)
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    used = (await db.execute(select(AlarmSource.name).where(AlarmSource.alarm_type == alarm_type))).scalars().first() if row.is_custom else None
    if used:
        raise HTTPException(status_code=409, detail=f"“{used}” raises this alarm type. Change that connection first")
    await db.execute(delete(AlarmTypeSetting).where(AlarmTypeSetting.id == row.id))
    await db.commit()
    await _audit(request, user, f"Removed alarm type {row.label or alarm_type}")
    return {"removed": alarm_type}


@router.put("/api/alarm-results")
async def set_results(body: ResultsInput, request: Request, user: User = Depends(get_current_user_flexible),
                      db: AsyncSession = Depends(get_db)):
    """The list to choose from when a ticket is resolved. Old tickets keep theirs."""
    _admin(user)
    seen, clean = set(), []
    for r in body.results:
        r = " ".join(str(r).split())[:60]
        if r and r.lower() not in seen:
            seen.add(r.lower())
            clean.append(r)
    if len(clean) > 20:
        raise HTTPException(status_code=422, detail="Keep the list to 20 results")
    await site_settings.write(db, site_settings.key("alarm.results", user.organization_id),
                              json.dumps(clean, ensure_ascii=False) if clean else None)
    await db.commit()
    await _audit(request, user, "Changed the list of ticket results")
    return {"results": clean or DEFAULT_RESULTS}
