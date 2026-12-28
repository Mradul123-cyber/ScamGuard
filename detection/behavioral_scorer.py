"""
Scores risk based purely on user behavioral signals — no image analysis.

Signals considered:
  - Discord account age (new accounts are higher risk)
  - Time since joining the guild
  - Whether this is the user's first image in the guild
  - Images posted per hour (rate)
"""
from __future__ import annotations

from datetime import datetime, timedelta

import db.repository as repository


async def score(
    guild_id: int,
    user_id: int,
    account_created_at: datetime,
    joined_guild_at: datetime,
    is_first_image: bool,
) -> tuple[float, list[str]]:
    """
    Returns (score 0.0–1.0, list of human-readable indicator strings).
    """
    total = 0.0
    indicators: list[str] = []
    now = datetime.utcnow()

    # Account age
    account_age_days = (now - account_created_at).total_seconds() / 86_400
    if account_age_days < 1:
        total += 0.50
        indicators.append("Discord account less than 1 day old")
    elif account_age_days < 7:
        total += 0.30
        indicators.append("Discord account less than 7 days old")
    elif account_age_days < 30:
        total += 0.10
        indicators.append("Discord account less than 30 days old")

    # Guild tenure
    guild_age_days = (now - joined_guild_at).total_seconds() / 86_400
    if guild_age_days < 1:
        total += 0.30
        indicators.append("Joined this server less than 24 hours ago")
    elif guild_age_days < 3:
        total += 0.15
        indicators.append("Joined this server less than 3 days ago")

    # First image ever posted in this guild
    if is_first_image:
        total += 0.20
        indicators.append("First image posted in this server")

    # Posting rate — images in the last hour (spam bursts)
    since = now - timedelta(hours=1)
    recent_count = await repository.get_recent_image_count(guild_id, user_id, since)
    if recent_count > 5:
        total += 0.30
        indicators.append(f"Posted {recent_count} images in the last hour (rate spike)")
    elif recent_count > 2:
        total += 0.10

    return min(total, 1.0), indicators
