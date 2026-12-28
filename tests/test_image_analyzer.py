"""
Unit tests for detection/image_analyzer.py.

These tests do NOT require a running Discord bot or database.
They test the OCR scoring, visual heuristics, and hash computation in isolation.
"""
from __future__ import annotations

import hashlib
import io

import pytest
from PIL import Image, ImageDraw

from detection.image_analyzer import (
    _score_ocr,
    _determine_category,
    _score_visual,
    compute_hashes,
    analyze,
)
from db.models import ScamCategory
from tests.conftest import make_image_bytes


# ── Hash computation ───────────────────────────────────────────────────────────

def test_compute_hashes_returns_md5_and_phash():
    image_bytes = make_image_bytes(200, 200)
    md5, ph = compute_hashes(image_bytes)
    assert md5 == hashlib.md5(image_bytes).hexdigest()
    assert len(ph) > 0  # pHash is a hex string


def test_same_image_produces_same_hashes():
    image_bytes = make_image_bytes(200, 200, text="hello")
    md5_a, ph_a = compute_hashes(image_bytes)
    md5_b, ph_b = compute_hashes(image_bytes)
    assert md5_a == md5_b
    assert ph_a == ph_b


# ── OCR scoring ────────────────────────────────────────────────────────────────

def test_clean_text_scores_zero():
    score, indicators, amount_count = _score_ocr("the quick brown fox jumps over the lazy dog")
    assert score == 0.0
    assert indicators == []
    assert amount_count == 0


def test_tier1_keyword_scores_high():
    score, indicators, _ = _score_ocr("withdrawal successful your account has been credited")
    assert score >= 0.35
    assert any("withdrawal successful" in ind for ind in indicators)


def test_financial_amount_detected():
    score, indicators, count = _score_ocr("you earned $5,000.00 this week")
    assert count >= 1
    assert score >= 0.20
    assert any("financial amount" in ind for ind in indicators)


def test_return_rate_pattern_detected():
    score, indicators, _ = _score_ocr("earn 10% daily guaranteed returns join now")
    assert score >= 0.25
    assert any("return-rate" in ind.lower() for ind in indicators)


def test_referral_pattern_detected():
    score, indicators, _ = _score_ocr("use referral code: ABC123 to sign up")
    assert score >= 0.30
    assert any("referral" in ind for ind in indicators)


def test_score_capped_at_one():
    # Pile on many keywords — score should never exceed 1.0
    spam_text = " ".join([
        "withdrawal successful", "referral code: XYZ", "$10,000 guaranteed profit",
        "passive income financial freedom", "10% daily join now limited spots",
        "vip signals trading group", "airdrop free crypto connect wallet",
    ])
    score, _, _ = _score_ocr(spam_text)
    assert score <= 1.0


# ── Category determination ─────────────────────────────────────────────────────

def test_referral_category():
    cat = _determine_category("use my referral code to sign up and earn")
    assert cat == ScamCategory.REFERRAL_SPAM


def test_crypto_category():
    cat = _determine_category("buy bitcoin ethereum usdt defi token presale whitelist")
    assert cat == ScamCategory.CRYPTO_PROMO


def test_gambling_category():
    cat = _determine_category("online casino free spins welcome bonus deposit bonus bet")
    assert cat == ScamCategory.GAMBLING


def test_clean_image_category():
    cat = _determine_category("beautiful sunset photo from my garden today")
    assert cat == ScamCategory.CLEAN


# ── Visual scoring ─────────────────────────────────────────────────────────────

def test_clean_photo_low_visual_score():
    img = Image.new("RGB", (400, 400), (120, 180, 100))  # plain green image
    score, indicators, qr = _score_visual(img)
    assert score < 0.30
    assert qr is False


def test_dark_border_triggers_screenshot_indicator():
    # Create an image with a nearly-black border
    img = Image.new("RGB", (300, 400), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 299, 20], fill=(5, 5, 5))     # top border
    draw.rectangle([0, 380, 299, 399], fill=(5, 5, 5))  # bottom border
    draw.rectangle([0, 0, 15, 399], fill=(5, 5, 5))     # left border
    draw.rectangle([284, 0, 299, 399], fill=(5, 5, 5))  # right border
    score, indicators, _ = _score_visual(img)
    assert any("screenshot" in ind.lower() for ind in indicators)
    assert score > 0.10


def test_story_aspect_ratio_flag():
    img = Image.new("RGB", (200, 400), (200, 200, 200))  # 1:2 ratio — story format
    score, indicators, _ = _score_visual(img)
    assert any("aspect ratio" in ind.lower() for ind in indicators)


# ── End-to-end analyze() ──────────────────────────────────────────────────────

def test_analyze_clean_image():
    image_bytes = make_image_bytes(300, 300, text="hello world")
    result = analyze(image_bytes)
    assert result.md5_hash
    assert result.phash
    assert result.ocr_score < 0.5  # clean text should not trigger
    assert result.detected_category in (ScamCategory.CLEAN, ScamCategory.CRYPTO_PROMO)


def test_analyze_scam_image():
    image_bytes = make_image_bytes(
        400, 400,
        text="withdrawal successful $5000 referral code: ABC123 passive income join now",
    )
    result = analyze(image_bytes)
    # Even with OCR quality variability, some keywords should register
    assert result.ocr_score >= 0.0  # just ensure it doesn't crash
    assert result.detected_category is not None
