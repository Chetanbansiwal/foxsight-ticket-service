"""Problems people report about the VMS itself, from the Help panel.

An ordinary ticket with no alarm type, so it never sounds an alarm or runs the
escalation steps, and no camera, so it shows for administrators. `alert_data`
says what it is, who reported it and from which page. The person who reported it
follows it in the Help panel and can say that it is still not solved.
"""

import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from auth import get_current_user_flexible
from database import get_db
from models import Ticket, TicketComment, TicketStateHistory, User

router = APIRouter()
KIND = "software_problem"
SEVERITY = {"question": "low", "problem": "medium", "stopped": "high"}
SOLVED = ("resolved", "closed")


class Report(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field("", max_length=4000)
    impact: str = "problem"
    page: str = Field("", max_length=200)
    browser: str = Field("", max_length=300)


class StillThere(BaseModel):
    note: str = Field(min_length=3, max_length=2000)


def _is_admin(user: User) -> bool:
    return str(getattr(user.role, "value", user.role)) in ("administrator", "org_admin", "platform_admin")


def _out(t: Ticket, answer: str = None) -> dict:
    d = t.alert_data or {}
    return {"id": t.id, "ticket_number": t.ticket_number, "title": t.title, "description": t.description,
            "status": t.status, "solved": str(t.status).lower() in SOLVED, "answer": answer,
            "reported_by": d.get("reported_by"), "page": d.get("page"), "created_at": t.created_at, "updated_at": t.updated_at}


@router.post("/api/help-tickets")
async def report(body: Report, request: Request, user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    if body.impact not in SEVERITY:
        raise HTTPException(status_code=422, detail="Choose how much this affects you")
    now, tid = time.time(), str(uuid.uuid4())
    t = Ticket(id=tid, ticket_number=f"HELP-{int(now)}-{tid[:4]}", title=body.title.strip(), description=body.description.strip() or None,
               severity=SEVERITY[body.impact], status="open", organization_id=user.organization_id, alarm_type=None, is_latched=False,
               alert_data={"kind": KIND, "reported_by": user.username, "reported_by_id": user.id, "page": body.page, "browser": body.browser},
               detection_count=0, created_at=now, updated_at=now, last_occurred_at=now)
    db.add(t)
    await db.flush()
    db.add(TicketStateHistory(id=str(uuid.uuid4()), ticket_id=tid, from_status="", to_status="open", changed_by_user_id=user.id, changed_at=now))
    await db.commit()
    return _out(t)


@router.get("/api/help-tickets")
async def reports(user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    """The caller's own reports, newest first; an administrator sees everybody's."""
    data = cast(Ticket.alert_data, JSONB)
    q = select(Ticket).where(data["kind"].astext == KIND)
    if user.organization_id:
        q = q.where(Ticket.organization_id == user.organization_id)
    if not _is_admin(user):
        q = q.where(data["reported_by_id"].astext == str(user.id))
    found = list((await db.execute(q.order_by(Ticket.created_at.desc()).limit(50))).scalars())
    # The latest word on it; what was written when resolving is a comment too.
    answers = {c.ticket_id: c.comment_text for c in (await db.execute(
        select(TicketComment).where(TicketComment.ticket_id.in_([t.id for t in found]), TicketComment.is_internal.is_not(True))
        .order_by(TicketComment.created_at))).scalars()} if found else {}
    return {"tickets": [_out(t, answers.get(t.id)) for t in found]}


@router.post("/api/help-tickets/{ticket_id}/not-solved")
async def not_solved(ticket_id: str, body: StillThere, user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    t = (await db.execute(select(Ticket).where(Ticket.id == ticket_id))).scalar_one_or_none()
    d = (t.alert_data or {}) if t else {}
    if d.get("kind") != KIND or (d.get("reported_by_id") != user.id and not _is_admin(user)) or (
            user.organization_id and t.organization_id != user.organization_id):
        raise HTTPException(status_code=404, detail="Report not found")
    if str(t.status).lower() not in SOLVED:
        raise HTTPException(status_code=409, detail="This report is still open")
    now, before = time.time(), t.status
    t.status, t.updated_at, t.resolved_at, t.closed_at = "open", now, None, None
    db.add(TicketStateHistory(id=str(uuid.uuid4()), ticket_id=t.id, from_status=before, to_status="open", changed_by_user_id=user.id,
                              reason="Reported as not solved", changed_at=now))
    db.add(TicketComment(id=str(uuid.uuid4()), ticket_id=t.id, user_id=user.id, comment_text=f"Not solved: {body.note.strip()}", created_at=now))
    await db.commit()
    return _out(t)
