"""
Discord event handlers — ingests images from messages and enqueues analysis jobs.
"""
from __future__ import annotations

from datetime import datetime, timezone

import aiohttp
import discord
import structlog

import bot.moderation as moderation
import db.repository as repository
from db.models import ActionTaken
from detection.pipeline import AnalysisJob, DetectionResult
from detection.queue_worker import image_queue

log = structlog.get_logger()

_IMAGE_MIME_PREFIXES = ("image/jpeg", "image/png", "image/gif", "image/webp")
_MAX_IMAGE_BYTES = 20 * 1024 * 1024  # 20 MB hard cap


def setup(bot: discord.Client) -> None:
    """Register event listeners on the bot instance."""

    @bot.event
    async def on_ready() -> None:
        # Copy global commands into each guild tree then sync — instant, no 1hr delay
        for guild in bot.guilds:
            try:
                bot.tree.copy_global_to(guild=guild)
                await bot.tree.sync(guild=guild)
                log.info("guild_synced", guild_id=guild.id, guild_name=guild.name)
            except Exception as exc:
                log.warning("guild_sync_failed", guild_id=guild.id, error=repr(exc))
        log.info("bot_ready", user=str(bot.user), guilds=len(bot.guilds))

    @bot.event
    async def on_message(message: discord.Message) -> None:
        if message.author.bot:
            return
        if not message.guild:
            return
        if not message.attachments:
            return

        config = await repository.get_server_config(message.guild.id)
        if config is None or not config.enabled:
            return

        # Skip channels the server admin has excluded
        if message.channel.id in (config.ignored_channel_ids or []):
            return

        # Moderators / admins are never analysed
        if _sender_is_mod(message.author, config):
            return

        async with aiohttp.ClientSession() as session:
            for attachment in message.attachments:
                if not _is_image(attachment):
                    continue
                if attachment.size > _MAX_IMAGE_BYTES:
                    log.warning(
                        "attachment_too_large",
                        size=attachment.size,
                        guild_id=message.guild.id,
                    )
                    continue

                image_bytes = await _download(session, attachment.url)
                if image_bytes is None:
                    continue

                is_first = await repository.is_first_message_with_image(
                    message.guild.id, message.author.id, message.id
                )

                created_at = message.author.created_at.replace(tzinfo=None)
                joined_at = (
                    message.author.joined_at.replace(tzinfo=None)
                    if message.author.joined_at
                    else datetime.utcnow()
                )

                job = AnalysisJob(
                    guild_id=message.guild.id,
                    channel_id=message.channel.id,
                    message_id=message.id,
                    user_id=message.author.id,
                    image_bytes=image_bytes,
                    image_url=attachment.url,
                    account_created_at=created_at,
                    joined_guild_at=joined_at,
                    is_first_image=is_first,
                    on_result=_make_callback(message, config),
                )

                enqueued = await image_queue.enqueue(job)
                if not enqueued:
                    log.warning("queue_full_dropped", guild_id=message.guild.id)


def _is_image(attachment: discord.Attachment) -> bool:
    if attachment.content_type and attachment.content_type.startswith(_IMAGE_MIME_PREFIXES):
        return True
    return attachment.filename.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".webp"))


def _sender_is_mod(member: discord.Member, config) -> bool:
    if member.guild_permissions.administrator:
        return True
    if config.mod_role_ids:
        member_role_ids = {r.id for r in member.roles}
        if member_role_ids & set(config.mod_role_ids):
            return True
    return False


async def _download(session: aiohttp.ClientSession, url: str) -> bytes | None:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status != 200:
                return None
            return await resp.read()
    except Exception as exc:
        log.warning("image_download_failed", url=url, error=repr(exc))
        return None


def _make_callback(message: discord.Message, config):
    async def on_result(result: DetectionResult) -> None:
        action = await moderation.execute(
            message=message,
            config=config,
            event_id=result.event_id,
            is_scam=result.is_scam,
            confidence=result.confidence,
            risk=result.risk_level,
            category=result.category,
            indicators=result.indicators,
            from_cache=result.from_cache,
        )
        await repository.update_event_action(result.event_id, action)

    return on_result
