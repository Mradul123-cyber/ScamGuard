"""
Discord bot client — configures intents, registers cogs, and manages lifecycle.
"""
from __future__ import annotations

import discord
from discord.ext import commands

import bot.events as events
from detection.deduplicator import deduplicator
from detection.queue_worker import image_queue


class ScamGuardBot(commands.Bot):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.message_content = True   # required to read message attachments
        intents.members = True           # required to check join date and roles
        super().__init__(command_prefix="!", intents=intents)

    async def setup_hook(self) -> None:
        await deduplicator.load_from_db()
        await image_queue.start()
        await self.load_extension("bot.commands")
        events.setup(self)


    async def close(self) -> None:
        await image_queue.stop()
        await super().close()
