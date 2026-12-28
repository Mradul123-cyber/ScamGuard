"""
Executes moderation actions in response to detection results.

Action matrix by risk level:
  LOW      → log to DB only, no visible Discord action
  MEDIUM   → send alert embed to mod channel; message kept
  HIGH     → delete message + DM user warning + mod alert + record strike
  CRITICAL → delete + DM + timeout 10 min + mod alert + record strike
             (ban if user has hit the guild's strike limit)
"""
from __future__ import annotations

from datetime import datetime, timedelta

import discord
import structlog

import db.repository as repository
from db.models import ActionTaken, RiskLevel, ScamCategory, ServerConfig

log = structlog.get_logger()

_RISK_COLORS = {
    RiskLevel.LOW: discord.Color.light_grey(),
    RiskLevel.MEDIUM: discord.Color.yellow(),
    RiskLevel.HIGH: discord.Color.orange(),
    RiskLevel.CRITICAL: discord.Color.red(),
}

_RISK_EMOJI = {
    RiskLevel.LOW: "🟡",
    RiskLevel.MEDIUM: "🟠",
    RiskLevel.HIGH: "🔴",
    RiskLevel.CRITICAL: "🚨",
}


def _build_alert_embed(
    message: discord.Message,
    event_id: int,
    confidence: float,
    risk: RiskLevel,
    category: ScamCategory,
    indicators: list[str],
    from_cache: bool,
) -> discord.Embed:
    emoji = _RISK_EMOJI[risk]
    embed = discord.Embed(
        title=f"{emoji} Scam Detected — {category.replace('_', ' ').title()}",
        color=_RISK_COLORS[risk],
        timestamp=datetime.utcnow(),
    )
    embed.add_field(
        name="User",
        value=f"{message.author.mention} (`{message.author}` · ID {message.author.id})",
        inline=False,
    )
    embed.add_field(name="Channel", value=message.channel.mention, inline=True)
    embed.add_field(name="Risk Level", value=risk.value, inline=True)
    embed.add_field(name="Confidence", value=f"{confidence:.0%}", inline=True)

    if indicators:
        indicator_text = "\n• ".join(indicators[:6])
        embed.add_field(name="Indicators", value=f"• {indicator_text}", inline=False)

    source = "hash cache match" if from_cache else "OCR + visual analysis"
    embed.set_footer(
        text=f"Event #{event_id} · {source} · /scamguard fp {event_id} to mark false positive"
    )
    return embed


async def execute(
    message: discord.Message,
    config: ServerConfig,
    event_id: int,
    is_scam: bool,
    confidence: float,
    risk: RiskLevel,
    category: ScamCategory,
    indicators: list[str],
    from_cache: bool,
) -> str:
    """
    Carry out the appropriate action and return the ActionTaken enum value.
    """
    if not is_scam or risk == RiskLevel.LOW:
        return ActionTaken.LOGGED

    embed = _build_alert_embed(
        message, event_id, confidence, risk, category, indicators, from_cache
    )
    action = ActionTaken.ALERTED

    # ── HIGH / CRITICAL: delete the message ───────────────────────────────────
    if risk in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        try:
            await message.delete()
            action = ActionTaken.DELETED_WARNED
            log.info("message_deleted", event_id=event_id, guild_id=message.guild.id)
        except discord.Forbidden:
            log.warning("delete_forbidden", event_id=event_id)
        except discord.NotFound:
            pass  # already deleted (e.g. by another bot or mod)

        # DM the user
        try:
            await message.author.send(
                f"Your message in **{message.guild.name}** was removed because it matched "
                f"scam content patterns (category: *{category.replace('_', ' ').lower()}*).\n\n"
                "If you believe this is a mistake, please contact a server moderator and "
                f"reference **Event #{event_id}**."
            )
        except discord.Forbidden:
            pass  # DMs disabled

        # Record strike and check for ban threshold
        strike = await repository.increment_user_strikes(message.guild.id, message.author.id)
        embed.add_field(
            name="Strike count",
            value=f"{strike.strike_count} / {config.strikes_before_ban}",
            inline=True,
        )

        # ── CRITICAL: timeout user ────────────────────────────────────────────
        if risk == RiskLevel.CRITICAL:
            member = message.guild.get_member(message.author.id)
            if member:
                try:
                    await member.timeout(
                        timedelta(minutes=10),
                        reason=(
                            f"ScamGuard auto-timeout: {category} "
                            f"(confidence {confidence:.0%}, event #{event_id})"
                        ),
                    )
                    action = ActionTaken.DELETED_TIMEDOUT
                    log.info("user_timedout", event_id=event_id, user_id=message.author.id)
                except discord.Forbidden:
                    log.warning("timeout_forbidden", user_id=message.author.id)

        # Auto-ban on strike limit
        if strike.strike_count >= config.strikes_before_ban:
            member = message.guild.get_member(message.author.id)
            if member:
                try:
                    await message.guild.ban(
                        member,
                        reason=(
                            f"ScamGuard auto-ban: {strike.strike_count} strikes reached "
                            f"(latest event #{event_id})"
                        ),
                        delete_message_days=1,
                    )
                    action = ActionTaken.DELETED_BANNED
                    await repository.set_user_banned(message.guild.id, message.author.id)
                    log.info("user_banned", event_id=event_id, user_id=message.author.id)
                except discord.Forbidden:
                    log.warning("ban_forbidden", user_id=message.author.id)

    # ── Send alert to mod log channel ─────────────────────────────────────────
    if config.log_channel_id:
        log_channel = message.guild.get_channel(config.log_channel_id)
        if isinstance(log_channel, discord.TextChannel):
            try:
                await log_channel.send(embed=embed)
            except discord.Forbidden:
                log.warning("log_channel_forbidden", channel_id=config.log_channel_id)

    return action
