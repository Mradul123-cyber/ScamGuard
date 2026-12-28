"""
Slash commands for server administrators.

/scamguard setup     — enable bot and set log channel
/scamguard disable   — disable bot in this server
/scamguard config    — view or change detection thresholds
/scamguard stats     — show detection statistics for this server
/scamguard fp        — mark a detection event as false positive
/scamguard strikes   — view a user's strike count
"""
from __future__ import annotations

from datetime import datetime, timedelta

import aiohttp
import discord
from discord import app_commands
from discord.ext import commands

import db.repository as repository
from config import settings
from db.models import RiskLevel, ServerConfig


class ScamGuard(commands.GroupCog, name="scamguard"):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    # ── /scamguard setup ──────────────────────────────────────────────────────

    @app_commands.command(name="setup", description="Enable ScamGuard and set the mod-log channel.")
    @app_commands.describe(log_channel="Channel where flagged images are reported")
    @app_commands.checks.has_permissions(administrator=True)
    async def setup(
        self,
        interaction: discord.Interaction,
        log_channel: discord.TextChannel,
    ) -> None:
        await repository.upsert_server_config(
            interaction.guild_id,
            enabled=True,
            log_channel_id=log_channel.id,
        )
        await interaction.response.send_message(
            f"✅ ScamGuard enabled. Flagged images will be reported to {log_channel.mention}.",
            ephemeral=True,
        )

    # ── /scamguard disable ────────────────────────────────────────────────────

    @app_commands.command(name="disable", description="Disable ScamGuard in this server.")
    @app_commands.checks.has_permissions(administrator=True)
    async def disable(self, interaction: discord.Interaction) -> None:
        await repository.upsert_server_config(interaction.guild_id, enabled=False)
        await interaction.response.send_message("⏸ ScamGuard disabled.", ephemeral=True)

    # ── /scamguard config ─────────────────────────────────────────────────────

    @app_commands.command(name="config", description="View or update detection thresholds.")
    @app_commands.describe(
        confidence="Minimum confidence to flag (0.0–1.0, default 0.75)",
        auto_delete="Confidence to auto-delete (0.0–1.0, default 0.85)",
        auto_timeout="Confidence to auto-timeout user (0.0–1.0, default 0.95)",
        strikes="Strikes before auto-ban (default 3)",
    )
    @app_commands.checks.has_permissions(administrator=True)
    async def config(
        self,
        interaction: discord.Interaction,
        confidence: float | None = None,
        auto_delete: float | None = None,
        auto_timeout: float | None = None,
        strikes: int | None = None,
    ) -> None:
        updates: dict = {}
        if confidence is not None:
            if not 0.0 <= confidence <= 1.0:
                await interaction.response.send_message(
                    "❌ Confidence must be between 0.0 and 1.0.", ephemeral=True
                )
                return
            updates["confidence_threshold"] = confidence
        if auto_delete is not None:
            updates["auto_delete_threshold"] = auto_delete
        if auto_timeout is not None:
            updates["auto_timeout_threshold"] = auto_timeout
        if strikes is not None:
            updates["strikes_before_ban"] = strikes

        cfg = await repository.upsert_server_config(interaction.guild_id, **updates)

        embed = discord.Embed(title="ScamGuard Configuration", color=discord.Color.blurple())
        embed.add_field(name="Enabled", value="✅" if cfg.enabled else "⏸", inline=True)
        embed.add_field(
            name="Log Channel",
            value=f"<#{cfg.log_channel_id}>" if cfg.log_channel_id else "not set",
            inline=True,
        )
        embed.add_field(name="Flag Threshold", value=f"{cfg.confidence_threshold:.0%}", inline=True)
        embed.add_field(name="Auto-Delete", value=f"{cfg.auto_delete_threshold:.0%}", inline=True)
        embed.add_field(name="Auto-Timeout", value=f"{cfg.auto_timeout_threshold:.0%}", inline=True)
        embed.add_field(name="Strikes → Ban", value=str(cfg.strikes_before_ban), inline=True)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    # ── /scamguard ignore ─────────────────────────────────────────────────────

    @app_commands.command(name="ignore", description="Toggle a channel on/off the ignore list.")
    @app_commands.describe(channel="Channel to ignore or un-ignore")
    @app_commands.checks.has_permissions(administrator=True)
    async def ignore(
        self, interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        cfg = await repository.get_server_config(interaction.guild_id)
        ignored = list(cfg.ignored_channel_ids) if cfg and cfg.ignored_channel_ids else []

        if channel.id in ignored:
            ignored.remove(channel.id)
            msg = f"✅ {channel.mention} removed from ignore list — now monitored."
        else:
            ignored.append(channel.id)
            msg = f"✅ {channel.mention} added to ignore list — will not be monitored."

        await repository.upsert_server_config(interaction.guild_id, ignored_channel_ids=ignored)
        await interaction.response.send_message(msg, ephemeral=True)

    # ── /scamguard stats ──────────────────────────────────────────────────────

    @app_commands.command(name="stats", description="Show detection statistics for this server.")
    async def stats(self, interaction: discord.Interaction) -> None:
        stats = await repository.get_guild_stats(interaction.guild_id)
        embed = discord.Embed(title="ScamGuard Statistics", color=discord.Color.green())
        embed.add_field(name="Total Detections", value=str(stats["total_detections"]), inline=True)
        embed.add_field(name="Today", value=str(stats["today"]), inline=True)
        embed.add_field(name="False Positives", value=str(stats["false_positives"]), inline=True)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    # ── /scamguard fp ─────────────────────────────────────────────────────────

    @app_commands.command(
        name="fp", description="Mark a detection event as a false positive."
    )
    @app_commands.describe(event_id="Event ID shown in the mod-log alert footer")
    @app_commands.checks.has_permissions(manage_messages=True)
    async def false_positive(self, interaction: discord.Interaction, event_id: int) -> None:
        event = await repository.get_event_by_id(event_id)
        if event is None or event.guild_id != interaction.guild_id:
            await interaction.response.send_message("❌ Event not found.", ephemeral=True)
            return
        await repository.mark_false_positive(event_id, interaction.user.id)
        await interaction.response.send_message(
            f"✅ Event #{event_id} marked as false positive. Thank you — this improves accuracy.",
            ephemeral=True,
        )

    # ── /scamguard strikes ────────────────────────────────────────────────────

    @app_commands.command(name="strikes", description="Check a user's moderation strike count.")
    @app_commands.describe(username="Username to check (e.g. vegeta3683)")
    @app_commands.checks.has_permissions(manage_messages=True)
    async def strikes(self, interaction: discord.Interaction, username: str) -> None:
        await interaction.response.defer(ephemeral=True)

        username_lower = username.lower().lstrip("@")
        member = next(
            (
                m for m in interaction.guild.members
                if m.name.lower() == username_lower
                or m.display_name.lower() == username_lower
            ),
            None,
        )
        if member is None:
            await interaction.followup.send(
                f"❌ No member found matching `{username}`.", ephemeral=True
            )
            return

        strike = await repository.get_user_strikes(interaction.guild_id, member.id)
        cfg = await repository.get_server_config(interaction.guild_id)
        limit = cfg.strikes_before_ban if cfg else 3

        if strike is None or strike.strike_count == 0:
            await interaction.followup.send(
                f"✅ `{member}` has no strikes.", ephemeral=True
            )
            return

        await interaction.followup.send(
            f"⚠️ `{member}` has **{strike.strike_count}** / {limit} strike(s). "
            f"{'🚫 **Banned**' if strike.is_banned else ''}",
            ephemeral=True,
        )

    # ── /scamguard test ───────────────────────────────────────────────────────

    @app_commands.command(
        name="test",
        description="Manually test an image against the scam detector (bypasses mod exemption).",
    )
    @app_commands.describe(attachment="Image file to analyse")
    @app_commands.checks.has_permissions(administrator=True)
    async def test(
        self, interaction: discord.Interaction, attachment: discord.Attachment
    ) -> None:
        await interaction.response.defer(ephemeral=True, thinking=True)

        # Download the image
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(attachment.url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        await interaction.followup.send("❌ Could not download the image.", ephemeral=True)
                        return
                    image_bytes = await resp.read()
        except Exception as exc:
            await interaction.followup.send(f"❌ Download failed: {exc}", ephemeral=True)
            return

        # Run image analysis in thread pool
        import asyncio
        from concurrent.futures import ThreadPoolExecutor
        import detection.image_analyzer as image_analyzer
        import detection.behavioral_scorer as behavioral_scorer
        from detection.pipeline import _fuse_scores, _risk_level, _SCAM_THRESHOLD

        loop = asyncio.get_event_loop()
        executor = ThreadPoolExecutor(max_workers=1)
        analysis = await loop.run_in_executor(executor, image_analyzer.analyze, image_bytes)

        now = datetime.utcnow()
        bscore, b_indicators = await behavioral_scorer.score(
            guild_id=interaction.guild_id,
            user_id=interaction.user.id,
            account_created_at=now - timedelta(days=365),  # treat tester as trusted
            joined_guild_at=now - timedelta(days=365),
            is_first_image=False,
        )

        confidence = _fuse_scores(analysis.ocr_score, analysis.visual_score, bscore)
        is_scam = confidence >= _SCAM_THRESHOLD
        risk = _risk_level(confidence) if is_scam else RiskLevel.LOW

        _COLORS = {
            RiskLevel.LOW: discord.Color.light_grey(),
            RiskLevel.MEDIUM: discord.Color.yellow(),
            RiskLevel.HIGH: discord.Color.orange(),
            RiskLevel.CRITICAL: discord.Color.red(),
        }

        embed = discord.Embed(
            title=f"🔬 Test Result — {'SCAM DETECTED' if is_scam else 'Clean'}",
            color=_COLORS[risk],
        )
        embed.add_field(name="Confidence", value=f"{confidence:.0%}", inline=True)
        embed.add_field(name="Risk Level", value=risk.value, inline=True)
        embed.add_field(name="Category", value=analysis.detected_category.replace("_", " ").title(), inline=True)
        embed.add_field(name="OCR Score", value=f"{analysis.ocr_score:.0%}", inline=True)
        embed.add_field(name="Visual Score", value=f"{analysis.visual_score:.0%}", inline=True)
        embed.add_field(name="QR Code", value="Yes ⚠️" if analysis.qr_code_found else "No", inline=True)

        all_indicators = analysis.indicators
        if all_indicators:
            embed.add_field(
                name=f"Indicators ({len(all_indicators)})",
                value="\n• ".join([""] + all_indicators[:6]),
                inline=False,
            )

        if analysis.ocr_text.strip():
            embed.add_field(
                name="Text extracted from image (OCR)",
                value=f"```{analysis.ocr_text[:300]}```",
                inline=False,
            )

        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── /scamguard scan ───────────────────────────────────────────────────────

    @app_commands.command(
        name="scan",
        description="Scan message history for scam images (up to 14 days back).",
    )
    @app_commands.describe(
        channel="Channel to scan (defaults to current channel)",
        days="How many days back to scan (1-14, default 7)",
    )
    @app_commands.checks.has_permissions(administrator=True)
    async def scan(
        self,
        interaction: discord.Interaction,
        channel: discord.TextChannel | None = None,
        days: int = 7,
    ) -> None:
        import asyncio
        import time
        from concurrent.futures import ThreadPoolExecutor
        import detection.image_analyzer as image_analyzer
        import detection.behavioral_scorer as behavioral_scorer
        from detection.pipeline import _fuse_scores, _risk_level, _SCAM_THRESHOLD
        from detection.deduplicator import deduplicator

        await interaction.response.defer(ephemeral=True)
        days = max(1, min(days, 14))
        target = channel or interaction.channel
        after = datetime.utcnow() - timedelta(days=days)

        cfg = await repository.get_server_config(interaction.guild_id)
        if not cfg:
            await interaction.followup.send("❌ Run `/scamguard setup` first.", ephemeral=True)
            return

        # ── Phase 1: collect all image jobs ──────────────────────────────────
        status = await interaction.followup.send(
            "📋 Collecting messages from history...", ephemeral=True
        )

        _IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".webp")
        jobs: list[tuple[discord.Message, discord.Attachment]] = []
        async for msg in target.history(limit=None, after=after, oldest_first=True):
            if msg.author.bot:
                continue
            for att in msg.attachments:
                ct = att.content_type or ""
                if ct.startswith("image/") or att.filename.lower().endswith(_IMAGE_EXTS):
                    jobs.append((msg, att))

        total = len(jobs)
        if total == 0:
            await status.edit(content=f"✅ No images found in `#{target.name}` for the last {days} day(s).")
            return

        await status.edit(content=(
            f"🔍 Found **{total}** image(s) in `#{target.name}`.\n"
            f"Starting parallel scan (5 at a time)...\n"
            f"`[░░░░░░░░░░░░░░░░░░░░]` 0% (0/{total})"
        ))

        # ── Progress bar helper ───────────────────────────────────────────────
        def progress_bar(done: int) -> str:
            pct = int(done / total * 100) if total else 100
            filled = pct // 5
            bar = "█" * filled + "░" * (20 - filled)
            return f"`[{bar}]` {pct}% ({done}/{total})"

        # ── Per-image worker ──────────────────────────────────────────────────
        executor = ThreadPoolExecutor(max_workers=5)
        loop = asyncio.get_event_loop()

        async def analyse_one(msg: discord.Message, att: discord.Attachment) -> str:
            """Returns 'deleted' | 'flagged' | 'clean' | 'error'."""
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(att.url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                        if resp.status != 200:
                            return "error"
                        image_bytes = await resp.read()
            except Exception:
                return "error"

            try:
                md5, phash_str = await loop.run_in_executor(executor, image_analyzer.compute_hashes, image_bytes)
                cached = deduplicator.check_md5(md5)
                phash_hit, phash_cat = deduplicator.check_phash(phash_str)

                if cached == "clean":
                    return "clean"

                if cached == "bad" or phash_hit:
                    confidence, category, indicators = 1.0, phash_cat, ["Hash match against known scam"]
                    is_scam = True
                else:
                    analysis = await loop.run_in_executor(executor, image_analyzer.analyze, image_bytes)
                    now = datetime.utcnow()
                    joined = msg.author.joined_at
                    b_score, _ = await behavioral_scorer.score(
                        guild_id=interaction.guild_id,
                        user_id=msg.author.id,
                        account_created_at=msg.author.created_at.replace(tzinfo=None),
                        joined_guild_at=joined.replace(tzinfo=None) if joined else now,
                        is_first_image=False,
                    )
                    confidence = _fuse_scores(analysis.ocr_score, analysis.visual_score, b_score)
                    is_scam = confidence >= _SCAM_THRESHOLD
                    category = analysis.detected_category
                    indicators = analysis.indicators

                if not is_scam:
                    deduplicator.mark_clean(md5)
                    return "clean"

                risk = _risk_level(confidence)
                await repository.create_detection_event(
                    guild_id=interaction.guild_id,
                    channel_id=target.id,
                    message_id=msg.id,
                    user_id=msg.author.id,
                    image_url=att.url,
                    md5_hash=md5,
                    phash=phash_str,
                    is_scam=True,
                    confidence=confidence,
                    risk_level=risk,
                    category=category or "CLEAN",
                    indicators=indicators,
                    reasoning=f"Historical scan — confidence {confidence:.2f}",
                    action_taken="DELETED",
                )

                # Delete the message only — no strikes, no DM, no ban for historical scans
                outcome = "flagged"
                try:
                    await msg.delete()
                    outcome = "deleted"
                    await deduplicator.mark_bad(md5, phash_str, category)
                except (discord.Forbidden, discord.NotFound):
                    pass

                if cfg.log_channel_id:
                    log_ch = interaction.guild.get_channel(cfg.log_channel_id)
                    if log_ch:
                        embed = discord.Embed(
                            title="🔍 Historical Scan — Scam Removed",
                            color=discord.Color.orange(),
                        )
                        embed.add_field(name="User", value=f"`{msg.author}` ({msg.author.id})", inline=True)
                        embed.add_field(name="Confidence", value=f"{confidence:.0%}", inline=True)
                        embed.add_field(name="Risk", value=risk.value, inline=True)
                        embed.add_field(
                            name="Sent on",
                            value=msg.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                            inline=False,
                        )
                        await log_ch.send(embed=embed)

                return outcome

            except Exception:
                return "error"

        # ── Phase 2: parallel batches of 5 ───────────────────────────────────
        BATCH = 5
        processed = flagged = deleted = errors = 0
        last_edit = time.monotonic()

        for i in range(0, total, BATCH):
            batch = jobs[i : i + BATCH]
            results = await asyncio.gather(*[analyse_one(m, a) for m, a in batch])

            for r in results:
                processed += 1
                if r == "deleted":
                    flagged += 1
                    deleted += 1
                elif r == "flagged":
                    flagged += 1
                elif r == "error":
                    errors += 1

            now = time.monotonic()
            if now - last_edit >= 2.0 or processed == total:
                await status.edit(content=(
                    f"🔍 Scanning `#{target.name}` — last {days} day(s)\n"
                    f"{progress_bar(processed)}\n"
                    f"Scams found: **{flagged}** · Deleted: **{deleted}** · Errors: **{errors}**"
                ))
                last_edit = now

        await status.edit(content=(
            f"✅ **Scan complete** — `#{target.name}` (last {days} day(s))\n"
            f"{progress_bar(total)}\n\n"
            f"- Images scanned: **{processed}**\n"
            f"- Scams found: **{flagged}**\n"
            f"- Messages deleted: **{deleted}**\n"
            f"- Errors: **{errors}**"
        ))

    # ── /scamguard unblock ────────────────────────────────────────────────────

    @app_commands.command(
        name="unblock",
        description="Remove timeout and reset strikes for a member still in the server.",
    )
    @app_commands.describe(username="Username of the member to unblock (e.g. vegeta3683)")
    @app_commands.checks.has_permissions(administrator=True)
    async def unblock(self, interaction: discord.Interaction, username: str) -> None:
        await interaction.response.defer(ephemeral=True)

        username_lower = username.lower().lstrip("@")
        member = next(
            (
                m for m in interaction.guild.members
                if m.name.lower() == username_lower
                or m.display_name.lower() == username_lower
            ),
            None,
        )
        if member is None:
            await interaction.followup.send(
                f"❌ No member found matching `{username}`. Use `/scamguard banlist` if they were banned.",
                ephemeral=True,
            )
            return

        actions: list[str] = []
        try:
            await member.timeout(None, reason="ScamGuard unblock by admin")
            actions.append("timeout removed")
        except discord.Forbidden:
            pass
        except Exception:
            pass

        from db.engine import AsyncSessionLocal
        from db.models import UserStrike
        from sqlalchemy import update as sa_update
        async with AsyncSessionLocal() as session:
            await session.execute(
                sa_update(UserStrike)
                .where(UserStrike.guild_id == interaction.guild_id, UserStrike.user_id == member.id)
                .values(strike_count=0, is_banned=False)
            )
            await session.commit()
        actions.append("strikes reset to 0")

        await interaction.followup.send(
            f"✅ `{member}` unblocked — {', '.join(actions)}.", ephemeral=True
        )

    @app_commands.command(
        name="unban",
        description="Unban a user by username and reset their strikes.",
    )
    @app_commands.describe(username="Username to unban (e.g. vegeta3683)")
    @app_commands.checks.has_permissions(administrator=True)
    async def unban(self, interaction: discord.Interaction, username: str) -> None:
        await interaction.response.defer(ephemeral=True)

        username_lower = username.lower().lstrip("@")
        matched_user = None

        async for ban_entry in interaction.guild.bans():
            u = ban_entry.user
            # Match against username, display name, or user#discrim
            if (
                u.name.lower() == username_lower
                or (u.display_name and u.display_name.lower() == username_lower)
                or str(u).lower() == username_lower
            ):
                matched_user = u
                break

        if matched_user is None:
            await interaction.followup.send(
                f"❌ No banned user found matching `{username}`. Check the spelling.",
                ephemeral=True,
            )
            return

        try:
            await interaction.guild.unban(matched_user, reason="ScamGuard unban by admin")
        except discord.Forbidden:
            await interaction.followup.send("❌ Bot lacks ban permissions.", ephemeral=True)
            return

        from db.engine import AsyncSessionLocal
        from db.models import UserStrike
        from sqlalchemy import update as sa_update
        async with AsyncSessionLocal() as session:
            await session.execute(
                sa_update(UserStrike)
                .where(
                    UserStrike.guild_id == interaction.guild_id,
                    UserStrike.user_id == matched_user.id,
                )
                .values(strike_count=0, is_banned=False)
            )
            await session.commit()

        await interaction.followup.send(
            f"✅ `{matched_user}` unbanned and strikes reset.", ephemeral=True
        )

    # ── /scamguard banlist ────────────────────────────────────────────────────

    @app_commands.command(name="banlist", description="Show all banned users in this server.")
    @app_commands.checks.has_permissions(administrator=True)
    async def banlist(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        bans = [entry async for entry in interaction.guild.bans()]
        if not bans:
            await interaction.followup.send("No banned users.", ephemeral=True)
            return
        lines = [f"`{e.user.name}` (ID: `{e.user.id}`)" for e in bans]
        embed = discord.Embed(
            title=f"Banned Users ({len(bans)})",
            description="\n".join(lines[:20]),
            color=discord.Color.red(),
        )
        await interaction.followup.send(embed=embed, ephemeral=True)

    # ── Error handler ─────────────────────────────────────────────────────────

    async def cog_app_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        if isinstance(error, app_commands.MissingPermissions):
            await interaction.response.send_message(
                "❌ You don't have permission to use this command.", ephemeral=True
            )
        else:
            raise error


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ScamGuard(bot))
