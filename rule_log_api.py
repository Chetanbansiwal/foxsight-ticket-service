"""The rule log: what each alarm rule did, and each message to a person, with the result."""

import asyncio
import time
from typing import Optional

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

import rule_log
from auth import get_current_user_flexible
from database import as_tenant, db_manager, get_db, organisation_ids
from models import User
from zone_scoping import resolve_user_zone_ids

logger = structlog.get_logger()
router = APIRouter()
CHANNELS = {"email": "Email", "sms": "SMS", "whatsapp": "WhatsApp", "toast": "On screen", "popup": "On screen (pop-up)", "in_app": "On screen"}


def _role(user) -> str:
    return str(getattr(user.role, "value", user.role))


@router.get("/rule-log")
async def rule_runs(hours: int = Query(24, ge=1, le=24 * 30), outcome: Optional[str] = Query(None, pattern="^(done|failed|skipped)$"),
                    ticket_id: Optional[str] = None, user: User = Depends(get_current_user_flexible), db: AsyncSession = Depends(get_db)):
    if _role(user) not in ("administrator", "org_admin", "platform_admin", "supervisor"):
        raise HTTPException(status_code=403, detail="Supervisor access is required")
    zones = await resolve_user_zone_ids(user, db)
    since = time.time() - hours * 3600
    where, args = ["x.at >= :since"], {"since": since}
    if outcome:
        where.append("x.outcome = :o"); args["o"] = outcome
    if ticket_id:
        where.append("x.ticket_id = :t"); args["t"] = ticket_id
    if zones is not None:
        # Rows about cameras this person may not see are left out, and so are rows about no camera.
        where.append("x.camera_id IN (SELECT id FROM cameras WHERE zone_id = ANY(:z))"); args["z"] = list(zones)
    rows = (await db.execute(text(f"""
        SELECT * FROM (
          SELECT r.at, r.kind, r.rule, r.step, r.outcome, r.detail, r.ticket_id, r.camera_id FROM rule_runs r
          UNION ALL
          SELECT coalesce(n.sent_at, n.failed_at, n.created_at), 'message', 'Escalation message',
                 n.channel_type || ' to ' || coalesce(u.full_name, u.username, '?'),
                 CASE n.status WHEN 'sent' THEN 'done' WHEN 'failed' THEN 'failed' ELSE 'skipped' END,
                 CASE n.status WHEN 'pending' THEN 'Waiting to be sent' || CASE WHEN n.retry_count > 0 THEN ' (tried ' || n.retry_count || ' times)' ELSE '' END
                               ELSE n.error_message END,
                 n.ticket_id, t.camera_id
          FROM notification_logs n JOIN tickets t ON t.id = n.ticket_id LEFT JOIN users u ON u.id = n.user_id
        ) x WHERE {' AND '.join(where)} ORDER BY x.at DESC LIMIT 500"""), args)).mappings().all()
    tickets = {r["ticket_id"] for r in rows if r["ticket_id"]}
    numbers = dict((await db.execute(text("SELECT id, ticket_number FROM tickets WHERE id = ANY(:i)"), {"i": list(tickets)})).all()) if tickets else {}
    cams = {r["camera_id"] for r in rows if r["camera_id"]}
    names = dict((await db.execute(text("SELECT id, name FROM cameras WHERE id = ANY(:i)"), {"i": list(cams)})).all()) if cams else {}
    out = []
    for r in rows:
        step = r["step"]
        if r["kind"] == "message":
            ch, _, who = step.partition(" to ")
            step = f"{CHANNELS.get(ch, ch)} to {who}"
        out.append({**dict(r), "step": step, "ticket_number": numbers.get(r["ticket_id"]), "camera_name": names.get(r["camera_id"])})
    return {"runs": out, "hours": hours, "limited": len(out) == 500, "kept_days": rule_log.KEEP_DAYS}


async def prune_loop() -> None:
    await asyncio.sleep(60)
    while True:
        try:
            orgs = await organisation_ids()
        except Exception as e:
            logger.warning("rule log prune: organisations not listed", error=str(e)); orgs = []
        for org in orgs:
            with as_tenant(org):
                try:
                    async with db_manager.get_session() as db:
                        gone = await rule_log.prune(db)
                    if gone:
                        logger.info("rule log pruned", rows=gone, organization=org)
                except Exception as e:
                    logger.warning("rule log prune failed", error=str(e))
        await asyncio.sleep(3600)
