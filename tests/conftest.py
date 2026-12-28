from __future__ import annotations

import io
import os

import pytest
import pytest_asyncio
from PIL import Image, ImageDraw, ImageFont

# Use an in-memory SQLite database for tests
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("DISCORD_TOKEN", "test-token")


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    from db import init_db
    await init_db()
    yield


def make_image_bytes(
    width: int = 400,
    height: int = 400,
    text: str = "",
    bg_color: tuple = (255, 255, 255),
) -> bytes:
    """Create a minimal PNG image with optional text overlay."""
    img = Image.new("RGB", (width, height), bg_color)
    if text:
        draw = ImageDraw.Draw(img)
        draw.text((10, 10), text, fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
