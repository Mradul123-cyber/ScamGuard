"""Run the resized repost path locally. No Discord account or network needed."""
import asyncio
from datetime import datetime, timedelta
from io import BytesIO
import os

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"

from PIL import Image, ImageDraw
from db import init_db
from db.engine import engine
from db.models import ScamCategory
from detection.image_analyzer import compute_hashes
from detection.pipeline import AnalysisJob, deduplicator, process


def png(image):
    out = BytesIO()
    image.save(out, format="PNG")
    return out.getvalue()


async def main():
    await init_db()
    poster = Image.new("RGB", (640, 400), "midnightblue")
    draw = ImageDraw.Draw(poster)
    draw.rectangle((42, 30, 520, 134), fill="royalblue")
    draw.ellipse((440, 170, 574, 304), fill="gold")
    draw.text((60, 62), "Sample giveaway", fill="white", font_size=30)
    draw.text((60, 180), "Test image", fill="white", font_size=24)
    original, fingerprint = compute_hashes(png(poster))
    await deduplicator.mark_bad(original, fingerprint, ScamCategory.GAMBLING)
    resized = png(poster.resize((320, 200)))
    print("Original manually flagged. Checking a half-size repost.")
    print("Exact file match:", compute_hashes(resized)[0] == original)

    async def report(result):
        print("Risk:", result.risk_level.value)
        print("Evidence:", *result.indicators)

    now = datetime.utcnow()
    await process(AnalysisJob(
        guild_id=1, channel_id=2, message_id=3, user_id=4,
        image_bytes=resized, image_url="https://example.invalid/sample.png",
        account_created_at=now - timedelta(days=120),
        joined_guild_at=now - timedelta(days=40),
        is_first_image=False, on_result=report,
    ))


async def run():
    try:
        await main()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(run())
