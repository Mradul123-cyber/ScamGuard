"""
Detection pipeline — orchestrates all analysis stages for a single image:

  Stage 1 — Hash check       (instant, from in-memory cache / DB)
  Stage 2 — Image analysis   (OCR + visual, runs in thread-pool)
  Stage 3 — Behavioral score (async DB queries)
  Stage 4 — Score fusion     (weighted combination → risk level)
  Stage 5 — DB persistence   (store event, update hash cache)
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Awaitable, Callable

import structlog

import db.repository as repository
import detection.behavioral_scorer as behavioral_scorer
import detection.image_analyzer as image_analyzer
from db.models import ActionTaken, RiskLevel, ScamCategory
from detection.deduplicator import deduplicator

log = structlog.get_logger()

# Thread-pool for CPU-bound OCR + OpenCV work (keeps the event loop free)
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="img-analyzer")

# ── Score fusion weights ───────────────────────────────────────────────────────
_W_OCR = 0.50        # OCR keyword matching — most reliable signal
_W_VISUAL = 0.20     # Visual heuristics — supplementary
_W_BEHAVIORAL = 0.30 # Behavioral signals — important but not image-specific

_SCAM_THRESHOLD = 0.50  # Minimum combined score to be considered a scam


def _fuse_scores(ocr: float, visual: float, behavioral: float) -> float:
    base = ocr * _W_OCR + visual * _W_VISUAL + behavioral * _W_BEHAVIORAL
    # Amplify when both image content AND behavior are independently suspicious
    if ocr > 0.30 and behavioral > 0.30:
        base = min(base * 1.15, 1.0)
    return round(base, 4)


def _risk_level(confidence: float) -> RiskLevel:
    if confidence >= 0.90:
        return RiskLevel.CRITICAL
    if confidence >= 0.75:
        return RiskLevel.HIGH
    if confidence >= 0.55:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


# ── Public types ───────────────────────────────────────────────────────────────

@dataclass
class AnalysisJob:
    guild_id: int
    channel_id: int
    message_id: int
    user_id: int
    image_bytes: bytes
    image_url: str
    account_created_at: datetime
    joined_guild_at: datetime
    is_first_image: bool
    on_result: Callable[["DetectionResult"], Awaitable[None]]


@dataclass
class DetectionResult:
    event_id: int
    is_scam: bool
    confidence: float
    risk_level: RiskLevel
    category: ScamCategory
    indicators: list[str] = field(default_factory=list)
    from_cache: bool = False


# ── Pipeline entry point ───────────────────────────────────────────────────────

async def process(job: AnalysisJob) -> None:
    """Process one image job end-to-end and invoke job.on_result."""
    log_ctx = log.bind(
        guild_id=job.guild_id,
        channel_id=job.channel_id,
        user_id=job.user_id,
    )

    # ── Stage 1: fast hash check ──────────────────────────────────────────────
    loop = asyncio.get_event_loop()
    md5, phash_str = await loop.run_in_executor(
        _executor, image_analyzer.compute_hashes, job.image_bytes
    )

    md5_status = deduplicator.check_md5(md5)
    if md5_status == "clean":
        log_ctx.debug("hash_cache_clean")
        return  # Known-clean image — skip silently

    if md5_status == "bad":
        log_ctx.info("hash_cache_hit_bad", md5=md5)
        event = await repository.create_detection_event(
            guild_id=job.guild_id,
            channel_id=job.channel_id,
            message_id=job.message_id,
            user_id=job.user_id,
            image_url=job.image_url,
            md5_hash=md5,
            phash=phash_str,
            is_scam=True,
            confidence=1.0,
            risk_level=RiskLevel.CRITICAL,
            category=ScamCategory.CLEAN,  # will be overwritten below if we know it
            indicators=["Exact hash match against confirmed-scam image database"],
            reasoning="MD5 matched known-bad hash",
        )
        result = DetectionResult(
            event_id=event.id,
            is_scam=True,
            confidence=1.0,
            risk_level=RiskLevel.CRITICAL,
            category=ScamCategory.CLEAN,
            indicators=event.indicators,
            from_cache=True,
        )
        await job.on_result(result)
        return

    # pHash fuzzy check — catches resized/re-encoded versions of the same spam
    phash_hit, phash_category = deduplicator.check_phash(phash_str)
    if phash_hit and phash_category:
        log_ctx.info("phash_cache_hit", category=phash_category)
        event = await repository.create_detection_event(
            guild_id=job.guild_id,
            channel_id=job.channel_id,
            message_id=job.message_id,
            user_id=job.user_id,
            image_url=job.image_url,
            md5_hash=md5,
            phash=phash_str,
            is_scam=True,
            confidence=0.97,
            risk_level=RiskLevel.CRITICAL,
            category=phash_category,
            indicators=["Near-duplicate of confirmed-scam image (perceptual hash match)"],
            reasoning="pHash within similarity threshold of known-bad image",
        )
        result = DetectionResult(
            event_id=event.id,
            is_scam=True,
            confidence=0.97,
            risk_level=RiskLevel.CRITICAL,
            category=phash_category,
            indicators=event.indicators,
            from_cache=True,
        )
        await job.on_result(result)
        return

    # ── Stage 2: image analysis (CPU-bound, offloaded to thread pool) ─────────
    analysis = await loop.run_in_executor(
        _executor, image_analyzer.analyze, job.image_bytes
    )
    log_ctx.debug(
        "image_analyzed",
        ocr_score=analysis.ocr_score,
        visual_score=analysis.visual_score,
        category=analysis.detected_category,
    )

    # ── Stage 3: behavioral scoring ───────────────────────────────────────────
    behavioral_score, behavioral_indicators = await behavioral_scorer.score(
        guild_id=job.guild_id,
        user_id=job.user_id,
        account_created_at=job.account_created_at,
        joined_guild_at=job.joined_guild_at,
        is_first_image=job.is_first_image,
    )

    # ── Stage 4: fuse scores → risk level ────────────────────────────────────
    confidence = _fuse_scores(
        analysis.ocr_score, analysis.visual_score, behavioral_score
    )
    is_scam = confidence >= _SCAM_THRESHOLD
    risk = _risk_level(confidence) if is_scam else RiskLevel.LOW

    all_indicators = analysis.indicators + behavioral_indicators
    reasoning = (
        f"OCR={analysis.ocr_score:.2f} Visual={analysis.visual_score:.2f} "
        f"Behavioral={behavioral_score:.2f} → combined={confidence:.2f}"
    )

    log_ctx.info(
        "detection_result",
        is_scam=is_scam,
        confidence=confidence,
        risk=risk,
        category=analysis.detected_category,
    )

    # ── Stage 5: persist result ───────────────────────────────────────────────
    event = await repository.create_detection_event(
        guild_id=job.guild_id,
        channel_id=job.channel_id,
        message_id=job.message_id,
        user_id=job.user_id,
        image_url=job.image_url,
        md5_hash=md5,
        phash=phash_str,
        is_scam=is_scam,
        confidence=confidence,
        risk_level=risk,
        category=analysis.detected_category,
        indicators=all_indicators,
        reasoning=reasoning,
    )

    # Update dedup cache — HIGH/CRITICAL results seed the hash cache
    if is_scam and risk in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        await deduplicator.mark_bad(md5, phash_str, analysis.detected_category)
    elif not is_scam:
        deduplicator.mark_clean(md5)

    result = DetectionResult(
        event_id=event.id,
        is_scam=is_scam,
        confidence=confidence,
        risk_level=risk,
        category=analysis.detected_category,
        indicators=all_indicators,
    )
    await job.on_result(result)
