from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from db.engine import AsyncSessionLocal
from db.models import (
    ActionTaken,
    DetectionEvent,
    KnownBadHash,
    ScamCategory,
    ServerConfig,
    UserStrike,
)


# ── Server Config ──────────────────────────────────────────────────────────────

async def get_server_config(guild_id: int) -> ServerConfig | None:
    async with AsyncSessionLocal() as session:
        result = await session.get(ServerConfig, guild_id)
        return result


async def upsert_server_config(guild_id: int, **kwargs: Any) -> ServerConfig:
    async with AsyncSessionLocal() as session:
        config = await session.get(ServerConfig, guild_id)
        if config is None:
            config = ServerConfig(guild_id=guild_id, **kwargs)
            session.add(config)
        else:
            for key, value in kwargs.items():
                setattr(config, key, value)
        await session.commit()
        await session.refresh(config)
        return config


# ── Detection Events ───────────────────────────────────────────────────────────

async def create_detection_event(
    guild_id: int,
    channel_id: int,
    message_id: int,
    user_id: int,
    image_url: str,
    md5_hash: str,
    phash: str,
    is_scam: bool,
    confidence: float,
    risk_level: str,
    category: str,
    indicators: list[str],
    reasoning: str,
    action_taken: str = ActionTaken.NONE,
) -> DetectionEvent:
    async with AsyncSessionLocal() as session:
        event = DetectionEvent(
            guild_id=guild_id,
            channel_id=channel_id,
            message_id=message_id,
            user_id=user_id,
            image_url=image_url,
            md5_hash=md5_hash,
            phash=phash,
            is_scam=is_scam,
            confidence=confidence,
            risk_level=risk_level,
            category=category,
            indicators=indicators,
            reasoning=reasoning,
            action_taken=action_taken,
        )
        session.add(event)
        await session.commit()
        await session.refresh(event)
        return event


async def update_event_action(event_id: int, action: str) -> None:
    async with AsyncSessionLocal() as session:
        await session.execute(
            update(DetectionEvent)
            .where(DetectionEvent.id == event_id)
            .values(action_taken=action)
        )
        await session.commit()


async def mark_false_positive(event_id: int, reviewer_id: int) -> None:
    async with AsyncSessionLocal() as session:
        await session.execute(
            update(DetectionEvent)
            .where(DetectionEvent.id == event_id)
            .values(is_false_positive=True, reviewed_by=reviewer_id)
        )
        await session.commit()


async def get_recent_events(
    guild_id: int | None = None, limit: int = 50, offset: int = 0
) -> list[DetectionEvent]:
    async with AsyncSessionLocal() as session:
        q = select(DetectionEvent).order_by(DetectionEvent.created_at.desc())
        if guild_id is not None:
            q = q.where(DetectionEvent.guild_id == guild_id)
        q = q.offset(offset).limit(limit)
        result = await session.execute(q)
        return list(result.scalars())


async def get_event_by_id(event_id: int) -> DetectionEvent | None:
    async with AsyncSessionLocal() as session:
        return await session.get(DetectionEvent, event_id)


# ── Guild Statistics ───────────────────────────────────────────────────────────

async def get_guild_stats(guild_id: int) -> dict[str, Any]:
    async with AsyncSessionLocal() as session:
        total = await session.scalar(
            select(func.count(DetectionEvent.id)).where(
                DetectionEvent.guild_id == guild_id, DetectionEvent.is_scam == True
            )
        )
        today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        today = await session.scalar(
            select(func.count(DetectionEvent.id)).where(
                DetectionEvent.guild_id == guild_id,
                DetectionEvent.is_scam == True,
                DetectionEvent.created_at >= today_start,
            )
        )
        fp = await session.scalar(
            select(func.count(DetectionEvent.id)).where(
                DetectionEvent.guild_id == guild_id,
                DetectionEvent.is_false_positive == True,
            )
        )
        return {"total_detections": total or 0, "today": today or 0, "false_positives": fp or 0}


# ── User Activity ──────────────────────────────────────────────────────────────

async def get_recent_image_count(guild_id: int, user_id: int, since: datetime) -> int:
    async with AsyncSessionLocal() as session:
        count = await session.scalar(
            select(func.count(DetectionEvent.id)).where(
                DetectionEvent.guild_id == guild_id,
                DetectionEvent.user_id == user_id,
                DetectionEvent.created_at >= since,
            )
        )
        return count or 0


async def is_first_message_with_image(guild_id: int, user_id: int, current_message_id: int) -> bool:
    """Return True if the user has no prior detection events in this guild."""
    async with AsyncSessionLocal() as session:
        count = await session.scalar(
            select(func.count(DetectionEvent.id)).where(
                DetectionEvent.guild_id == guild_id,
                DetectionEvent.user_id == user_id,
                DetectionEvent.message_id != current_message_id,
            )
        )
        return (count or 0) == 0


# ── User Strikes ───────────────────────────────────────────────────────────────

async def get_user_strikes(guild_id: int, user_id: int) -> UserStrike | None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(UserStrike).where(
                UserStrike.guild_id == guild_id, UserStrike.user_id == user_id
            )
        )
        return result.scalar_one_or_none()


async def increment_user_strikes(guild_id: int, user_id: int) -> UserStrike:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(UserStrike).where(
                UserStrike.guild_id == guild_id, UserStrike.user_id == user_id
            )
        )
        strike = result.scalar_one_or_none()
        if strike is None:
            strike = UserStrike(guild_id=guild_id, user_id=user_id, strike_count=1)
            session.add(strike)
        else:
            strike.strike_count += 1
            strike.last_strike_at = datetime.utcnow()
        await session.commit()
        await session.refresh(strike)
        return strike


async def set_user_banned(guild_id: int, user_id: int) -> None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(UserStrike).where(
                UserStrike.guild_id == guild_id, UserStrike.user_id == user_id
            )
        )
        strike = result.scalar_one_or_none()
        if strike:
            strike.is_banned = True
            await session.commit()


# ── Known Bad Hashes ───────────────────────────────────────────────────────────

async def get_known_bad_hash(md5_hash: str) -> KnownBadHash | None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(KnownBadHash).where(KnownBadHash.md5_hash == md5_hash)
        )
        return result.scalar_one_or_none()


async def add_known_bad_hash(md5_hash: str, phash: str, category: str) -> None:
    async with AsyncSessionLocal() as session:
        stmt = sqlite_insert(KnownBadHash).values(
            md5_hash=md5_hash, phash=phash, category=category
        ).on_conflict_do_nothing(index_elements=["md5_hash"])
        await session.execute(stmt)
        await session.commit()


async def load_all_known_bad_hashes() -> list[KnownBadHash]:
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(KnownBadHash))
        return list(result.scalars())
