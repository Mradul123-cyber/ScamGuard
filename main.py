"""
Entry point — starts the Discord bot and the moderator dashboard concurrently.
"""
from __future__ import annotations

import asyncio
import logging

import structlog
import uvicorn
from dotenv import load_dotenv

from bot.client import ScamGuardBot
from config import settings
from dashboard.app import create_app
from db import init_db

load_dotenv()

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
    logger_factory=structlog.PrintLoggerFactory(),
)
log = structlog.get_logger()


async def main() -> None:
    if not settings.discord_token:
        raise RuntimeError("DISCORD_TOKEN is not set. Copy .env.example → .env and fill it in.")

    await init_db()
    log.info("database_ready")

    bot = ScamGuardBot()
    dashboard = create_app()

    uv_config = uvicorn.Config(
        dashboard,
        host=settings.dashboard_host,
        port=settings.dashboard_port,
        log_level="warning",
    )
    server = uvicorn.Server(uv_config)

    async with bot:
        bot_task = asyncio.create_task(bot.start(settings.discord_token), name="discord-bot")
        dash_task = asyncio.create_task(server.serve(), name="dashboard")
        log.info(
            "services_started",
            dashboard=f"http://{settings.dashboard_host}:{settings.dashboard_port}",
        )
        try:
            await asyncio.gather(bot_task, dash_task)
        except (KeyboardInterrupt, asyncio.CancelledError):
            log.info("shutdown_requested")
        finally:
            bot_task.cancel()
            dash_task.cancel()
            await asyncio.gather(bot_task, dash_task, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main())
