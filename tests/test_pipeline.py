"""
Integration tests for detection/pipeline.py.

Tests the full detection flow: hash check → image analysis → behavioral scoring
→ score fusion → DB persistence.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from db.models import RiskLevel, ScamCategory
from detection.deduplicator import Deduplicator
from detection.pipeline import AnalysisJob, DetectionResult, process, _fuse_scores, _risk_level
from tests.conftest import make_image_bytes


# ── Score fusion unit tests ────────────────────────────────────────────────────

def test_fuse_scores_all_zero():
    assert _fuse_scores(0.0, 0.0, 0.0) == 0.0


def test_fuse_scores_weighted():
    # OCR=1.0 should dominate (weight 0.50)
    score = _fuse_scores(1.0, 0.0, 0.0)
    assert abs(score - 0.50) < 0.01


def test_fuse_scores_amplified_when_both_ocr_and_behavioral_elevated():
    base = _fuse_scores(0.5, 0.0, 0.5)
    amplified = _fuse_scores(0.5, 0.0, 0.5)
    # When ocr > 0.30 and behavioral > 0.30, result is multiplied by 1.15
    expected_base = 0.5 * 0.50 + 0.5 * 0.30  # = 0.40
    assert amplified == pytest.approx(min(expected_base * 1.15, 1.0), abs=0.01)


def test_fuse_scores_capped_at_one():
    assert _fuse_scores(1.0, 1.0, 1.0) == 1.0


# ── Risk level thresholds ──────────────────────────────────────────────────────

@pytest.mark.parametrize("confidence,expected_risk", [
    (0.95, RiskLevel.CRITICAL),
    (0.80, RiskLevel.HIGH),
    (0.60, RiskLevel.MEDIUM),
    (0.30, RiskLevel.LOW),
])
def test_risk_level_thresholds(confidence, expected_risk):
    assert _risk_level(confidence) == expected_risk


# ── Full pipeline (mocked image analyzer for speed) ───────────────────────────

@pytest.mark.asyncio
async def test_pipeline_clean_image_not_stored_as_scam():
    results: list[DetectionResult] = []

    async def capture(result: DetectionResult):
        results.append(result)

    now = datetime.utcnow()
    job = AnalysisJob(
        guild_id=111,
        channel_id=222,
        message_id=333,
        user_id=444,
        image_bytes=make_image_bytes(200, 200, text="hello beautiful day"),
        image_url="https://example.com/img.png",
        account_created_at=now - timedelta(days=365),  # old account
        joined_guild_at=now - timedelta(days=90),       # long member
        is_first_image=False,
        on_result=capture,
    )

    await process(job)

    assert len(results) == 1
    result = results[0]
    # Clean image from trusted user → should not be HIGH/CRITICAL
    assert result.risk_level in (RiskLevel.LOW, RiskLevel.MEDIUM)


@pytest.mark.asyncio
async def test_pipeline_known_bad_hash_returns_immediately():
    """If the MD5 hash is in the dedup cache as 'bad', pipeline fast-paths."""
    from detection import deduplicator as dedup_module

    # Craft image bytes
    image_bytes = make_image_bytes(200, 200)

    import hashlib
    import imagehash
    import io
    from PIL import Image
    md5 = hashlib.md5(image_bytes).hexdigest()
    ph = str(imagehash.phash(Image.open(io.BytesIO(image_bytes))))

    # Pre-seed the deduplicator
    test_dedup = Deduplicator(max_cache_size=100, phash_threshold=8)
    test_dedup._md5_cache[md5] = "bad"

    results: list[DetectionResult] = []

    async def capture(r: DetectionResult):
        results.append(r)

    now = datetime.utcnow()
    job = AnalysisJob(
        guild_id=111,
        channel_id=222,
        message_id=999,
        user_id=555,
        image_bytes=image_bytes,
        image_url="https://example.com/known_bad.png",
        account_created_at=now - timedelta(days=1),
        joined_guild_at=now - timedelta(hours=1),
        is_first_image=True,
        on_result=capture,
    )

    # Patch the module-level deduplicator
    with patch("detection.pipeline.deduplicator", test_dedup):
        await process(job)

    assert len(results) == 1
    assert results[0].from_cache is True
    assert results[0].confidence == 1.0
    assert results[0].risk_level == RiskLevel.CRITICAL


@pytest.mark.asyncio
async def test_pipeline_new_account_elevates_score():
    """A brand-new account posting their first image should receive higher behavioral score."""
    results: list[DetectionResult] = []

    async def capture(r: DetectionResult):
        results.append(r)

    now = datetime.utcnow()
    job = AnalysisJob(
        guild_id=222,
        channel_id=333,
        message_id=444,
        user_id=555,
        image_bytes=make_image_bytes(300, 300, text="join now earn daily passive income"),
        image_url="https://example.com/promo.png",
        account_created_at=now - timedelta(hours=2),  # very new account
        joined_guild_at=now - timedelta(minutes=30),   # just joined
        is_first_image=True,
        on_result=capture,
    )

    await process(job)

    assert len(results) == 1
    # With suspicious behavior + scam text, confidence should be elevated
    assert results[0].confidence > 0.30
