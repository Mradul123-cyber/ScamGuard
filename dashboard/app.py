"""
Moderator dashboard — FastAPI application.

Endpoints:
  GET  /                        — HTML dashboard (recent detections)
  GET  /api/events              — JSON: paginated detection events
  GET  /api/stats               — JSON: aggregate stats (all guilds or ?guild_id=X)
  POST /api/events/{id}/fp      — Mark event as false positive
  GET  /api/config/{guild_id}   — Retrieve server config
  PATCH /api/config/{guild_id}  — Update server config
"""
from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

import db.repository as repository
from config import settings

_TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


def _verify_secret(x_dashboard_secret: str = Header(default="")) -> None:
    """Simple shared-secret auth for API routes."""
    if not settings.dashboard_secret or x_dashboard_secret != settings.dashboard_secret:
        raise HTTPException(status_code=403, detail="Invalid dashboard secret")


def create_app() -> FastAPI:
    app = FastAPI(title="ScamGuard Dashboard", docs_url=None, redoc_url=None)

    # ── HTML routes ───────────────────────────────────────────────────────────

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        events = await repository.get_recent_events(limit=50)
        return templates.TemplateResponse(
            "index.html", {"request": request, "events": events}
        )

    # ── API routes (secret-protected) ─────────────────────────────────────────

    @app.get("/api/events", dependencies=[Depends(_verify_secret)])
    async def api_events(
        guild_id: int | None = Query(default=None),
        limit: int = Query(default=50, le=200),
        offset: int = Query(default=0),
    ):
        events = await repository.get_recent_events(
            guild_id=guild_id, limit=limit, offset=offset
        )
        return [
            {
                "id": e.id,
                "guild_id": e.guild_id,
                "channel_id": e.channel_id,
                "user_id": e.user_id,
                "message_id": e.message_id,
                "is_scam": e.is_scam,
                "confidence": e.confidence,
                "risk_level": e.risk_level,
                "category": e.category,
                "indicators": e.indicators,
                "action_taken": e.action_taken,
                "is_false_positive": e.is_false_positive,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]

    @app.get("/api/stats", dependencies=[Depends(_verify_secret)])
    async def api_stats(guild_id: int | None = Query(default=None)):
        if guild_id:
            return await repository.get_guild_stats(guild_id)
        # Aggregate across all guilds
        from sqlalchemy import func, select
        from db.engine import AsyncSessionLocal
        from db.models import DetectionEvent
        async with AsyncSessionLocal() as session:
            total = await session.scalar(
                select(func.count(DetectionEvent.id)).where(DetectionEvent.is_scam == True)
            )
            fp = await session.scalar(
                select(func.count(DetectionEvent.id)).where(
                    DetectionEvent.is_false_positive == True
                )
            )
        return {"total_detections": total or 0, "false_positives": fp or 0}

    @app.post("/api/events/{event_id}/fp", dependencies=[Depends(_verify_secret)])
    async def api_false_positive(event_id: int, reviewer_id: int = Query(...)):
        event = await repository.get_event_by_id(event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="Event not found")
        await repository.mark_false_positive(event_id, reviewer_id)
        return {"ok": True}

    @app.get("/api/config/{guild_id}", dependencies=[Depends(_verify_secret)])
    async def api_get_config(guild_id: int):
        cfg = await repository.get_server_config(guild_id)
        if cfg is None:
            raise HTTPException(status_code=404, detail="No config for this guild")
        return {
            "guild_id": cfg.guild_id,
            "enabled": cfg.enabled,
            "log_channel_id": cfg.log_channel_id,
            "confidence_threshold": cfg.confidence_threshold,
            "auto_delete_threshold": cfg.auto_delete_threshold,
            "auto_timeout_threshold": cfg.auto_timeout_threshold,
            "strikes_before_ban": cfg.strikes_before_ban,
            "ignored_channel_ids": cfg.ignored_channel_ids,
            "mod_role_ids": cfg.mod_role_ids,
        }

    @app.patch("/api/config/{guild_id}", dependencies=[Depends(_verify_secret)])
    async def api_patch_config(guild_id: int, body: dict):
        allowed = {
            "enabled", "log_channel_id", "confidence_threshold",
            "auto_delete_threshold", "auto_timeout_threshold",
            "strikes_before_ban", "ignored_channel_ids", "mod_role_ids",
        }
        updates = {k: v for k, v in body.items() if k in allowed}
        cfg = await repository.upsert_server_config(guild_id, **updates)
        return {"ok": True, "guild_id": cfg.guild_id}

    return app
