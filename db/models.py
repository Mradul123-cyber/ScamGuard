from __future__ import annotations

import enum
from datetime import datetime

from sqlalchemy import (
    BigInteger, Boolean, DateTime, Enum, Float,
    Integer, JSON, String, Text, func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class RiskLevel(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ScamCategory(str, enum.Enum):
    CRYPTO_PROMO = "CRYPTO_PROMO"
    GAMBLING = "GAMBLING"
    INVESTMENT_SCHEME = "INVESTMENT_SCHEME"
    REFERRAL_SPAM = "REFERRAL_SPAM"
    FAKE_PROFITS = "FAKE_PROFITS"
    TRADING_SIGNALS = "TRADING_SIGNALS"
    AIRDROP_SCAM = "AIRDROP_SCAM"
    CLEAN = "CLEAN"


class ActionTaken(str, enum.Enum):
    NONE = "NONE"
    LOGGED = "LOGGED"
    ALERTED = "ALERTED"
    DELETED = "DELETED"
    DELETED_WARNED = "DELETED_WARNED"
    DELETED_TIMEDOUT = "DELETED_TIMEDOUT"
    DELETED_BANNED = "DELETED_BANNED"


class DetectionEvent(Base):
    """One record per image that was analysed."""

    __tablename__ = "detection_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    guild_id: Mapped[int] = mapped_column(BigInteger, index=True, nullable=False)
    channel_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    message_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    user_id: Mapped[int] = mapped_column(BigInteger, index=True, nullable=False)

    image_url: Mapped[str] = mapped_column(Text, nullable=False)
    md5_hash: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    phash: Mapped[str] = mapped_column(String(64), nullable=True)

    is_scam: Mapped[bool] = mapped_column(Boolean, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(
        Enum(RiskLevel), nullable=False, default=RiskLevel.LOW
    )
    category: Mapped[str] = mapped_column(
        Enum(ScamCategory), nullable=False, default=ScamCategory.CLEAN
    )
    indicators: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    reasoning: Mapped[str] = mapped_column(Text, nullable=True)

    action_taken: Mapped[str] = mapped_column(
        Enum(ActionTaken), nullable=False, default=ActionTaken.NONE
    )
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    reviewed_by: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )


class ServerConfig(Base):
    """Per-guild configuration stored by server admins via slash commands."""

    __tablename__ = "server_configs"

    guild_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    log_channel_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    mod_role_ids: Mapped[list] = mapped_column(JSON, default=list)

    # Thresholds (0.0 – 1.0)
    confidence_threshold: Mapped[float] = mapped_column(Float, default=0.75)
    auto_delete_threshold: Mapped[float] = mapped_column(Float, default=0.85)
    auto_timeout_threshold: Mapped[float] = mapped_column(Float, default=0.95)

    # Which scam categories to act on (empty list = all)
    monitored_categories: Mapped[list] = mapped_column(JSON, default=list)

    # Channels to ignore (e.g., bot-testing)
    ignored_channel_ids: Mapped[list] = mapped_column(JSON, default=list)

    # Strikes before auto-ban
    strikes_before_ban: Mapped[int] = mapped_column(Integer, default=3)

    updated_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class UserStrike(Base):
    """Tracks moderation strikes per user per guild."""

    __tablename__ = "user_strikes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    guild_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    strike_count: Mapped[int] = mapped_column(Integer, default=0)
    last_strike_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    is_banned: Mapped[bool] = mapped_column(Boolean, default=False)


class KnownBadHash(Base):
    """Persisted cache of confirmed-scam image hashes for instant matching."""

    __tablename__ = "known_bad_hashes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    md5_hash: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    phash: Mapped[str] = mapped_column(String(64), nullable=True)
    category: Mapped[str] = mapped_column(Enum(ScamCategory), nullable=False)
    added_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )
