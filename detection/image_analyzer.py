"""
Offline image analysis — no external API calls.

Pipeline per image:
  1. Compute MD5 + pHash fingerprints.
  2. Run Tesseract OCR, score extracted text against tiered keyword lists
     and regex patterns (financial amounts, return-rate claims, referral codes).
  3. Run OpenCV visual heuristics: QR code detection, text-region density,
     screenshot-border detection, and aspect-ratio check.
  4. Combine OCR score + visual score and determine the most likely scam category.
"""
from __future__ import annotations

import hashlib
import io
import re
from collections import defaultdict
from dataclasses import dataclass, field

import cv2
import imagehash
import numpy as np
import pytesseract
from PIL import Image

import platform
if platform.system() == "Windows":
    pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
# On Linux (Railway/Docker) tesseract is in PATH — no path needed

from db.models import ScamCategory

# ── Tiered keyword lists ───────────────────────────────────────────────────────
# Each tier carries a different score increment per matched keyword.

_TIER1: list[str] = [
    # Definitive scam language (+0.35 each)
    "withdrawal successful", "withdrawal confirmed", "withdrawal success",
    "payment received", "payment successful",
    "referral code", "invite code", "use code", "use my code", "my referral",
    "guaranteed profit", "guaranteed returns", "guaranteed daily",
    "passive income", "financial freedom", "double your money",
    "free crypto", "claim airdrop", "connect your wallet", "seed phrase",
    "trading signals", "vip signals", "100% accurate",
    "dm me to join", "dm for info", "message me to start",
    # Celebrity giveaway + casino pattern
    "crypto casino", "my own crypto casino", "launch of my",
    "giving away", "giving away $", "giving away usdt",
    "claim your reward", "claim your bonus",
    "everyone who registers", "anyone who registers",
    "special promo code", "activate code for bonus",
    "enter the promo code", "enter the special",
    "how to claim", "steps to claim",
]

_TIER2: list[str] = [
    # Strong indicators (+0.15 each)
    "join now", "sign up today", "register now", "invest now",
    "limited time", "limited spots", "exclusive offer", "don't miss",
    "earn daily", "daily earnings", "weekly payout", "monthly income",
    "buy crypto", "buy bitcoin", "buy ethereum",
    "telegram group", "whatsapp group", "signal group",
    "casino bonus", "free spins", "welcome bonus", "deposit bonus",
    "presale", "whitelist", "nft drop", "token launch",
    "trading group", "forex signals", "crypto signals",
    "profits", "withdrawal", "payout", "cashout",
    # Casino UI / promo flow keywords
    "promo code", "activate code", "activate bonus",
    "rakeback", "exclusive bonus", "claim bonus",
    "register and get", "sign up and get",
    "go to", "visit our", "click here to",
    "i'm excited to announce", "excited to announce",
]

_TIER3: list[str] = [
    # Contextual (+0.07 each)
    "bonus", "earn", "income", "profit",
    "bitcoin", "ethereum", "usdt", "usdc", "bnb", "solana", "xrp", "doge",
    "crypto", "blockchain", "defi", "nft", "token", "coin",
    "investment", "invest", "trade", "trading", "forex",
    "withdraw", "deposit", "wallet",
    "referral", "affiliate", "commission",
    "guarantee", "risk free",
    "casino", "bet", "gambling",
    "airdrop", "giveaway",
    # Common in celebrity scam screenshots
    "activate", "claim", "register", "reward", "promo",
    "rakeback", "bonuses", "transactions",
    "followers", "following",  # Twitter profile context
]

# ── Regex patterns ─────────────────────────────────────────────────────────────

_AMOUNT_RE = re.compile(
    r"\$[\d,]+(?:\.\d{1,2})?"                             # $1,234.56
    r"|[\d,]+\s*(?:USD|USDT|USDC|BTC|ETH|BNB)\b"         # 500 USDT
    r"|\d+(?:\.\d+)?\s*(?:bitcoin|ethereum|btc|eth)\b",   # 0.5 bitcoin
    re.IGNORECASE,
)

_RETURN_RATE_RE = re.compile(
    r"\d+\s*%\s*(?:daily|weekly|monthly|roi|return|profit)"
    r"|(?:10|20|50|100|1000)x\b"
    r"|(?:earn|make|get)\s+\$[\d,]+",
    re.IGNORECASE,
)

_REFERRAL_RE = re.compile(
    r"(?:referral|invite|promo|ref|discount)\s*(?:code|link|url)?[\s:]+\S+"
    r"|(?:use|enter|apply)\s+(?:code|my code|referral)",
    re.IGNORECASE,
)

_GIVEAWAY_RE = re.compile(
    r"giving away\s+\$?[\d,]+"
    r"|giving away\s+\d+\s*(?:usdt|btc|eth|crypto)"
    r"|(?:everyone|anyone)\s+who\s+(?:register|sign|join)"
    r"|(?:launch|launching)\s+(?:my|our)\s+(?:own\s+)?crypto",
    re.IGNORECASE,
)

_PROMO_CODE_RE = re.compile(
    r"(?:enter|use|apply|activate)\s+(?:the\s+)?(?:promo|special|bonus|invite)?\s*code[\s:]+[A-Za-z0-9]+"
    r"|code[\s:]+[A-Z]{3,12}\b"   # uppercase code like CENAT, TRUMP100
    r"|promo\s*code[\s:]+\S+",
    re.IGNORECASE,
)

_DOMAIN_RE = re.compile(
    r"(?:go to|visit|at)\s+\w+\.(com|net|io|gg|xyz|vip|cc)\b"
    r"|\bwww\.\w+\.(com|net|io|gg|xyz|vip|cc)\b",
    re.IGNORECASE,
)

# ── Category signal keywords ───────────────────────────────────────────────────

_CATEGORY_SIGNALS: dict[ScamCategory, list[str]] = {
    ScamCategory.REFERRAL_SPAM: [
        "referral code", "invite code", "use code", "use my code",
        "referral link", "join with", "sign up with my",
    ],
    ScamCategory.FAKE_PROFITS: [
        "withdrawal successful", "withdrawal confirmed", "payment received",
        "earned", "profits", "payout",
    ],
    ScamCategory.CRYPTO_PROMO: [
        "bitcoin", "ethereum", "usdt", "bnb", "crypto", "token",
        "defi", "presale", "whitelist", "nft",
    ],
    ScamCategory.GAMBLING: [
        "casino", "crypto casino", "bet", "betting", "gambling",
        "free spins", "welcome bonus", "deposit bonus",
        "rakeback", "activate code", "promo code", "bonuses",
        "giving away", "claim your reward",
    ],
    ScamCategory.TRADING_SIGNALS: [
        "signals", "trading group", "forex", "vip signals",
        "accurate signals",
    ],
    ScamCategory.INVESTMENT_SCHEME: [
        "passive income", "financial freedom", "guaranteed returns",
        "double your money", "invest now", "limited spots",
    ],
    ScamCategory.AIRDROP_SCAM: [
        "airdrop", "claim", "free crypto", "connect wallet",
        "seed phrase", "giveaway",
    ],
}


@dataclass
class ImageAnalysis:
    md5_hash: str
    phash: str
    ocr_text: str
    ocr_score: float
    visual_score: float
    detected_category: ScamCategory
    indicators: list[str] = field(default_factory=list)
    qr_code_found: bool = False
    financial_amount_count: int = 0


# ── Hash computation ───────────────────────────────────────────────────────────

def compute_hashes(image_bytes: bytes) -> tuple[str, str]:
    md5 = hashlib.md5(image_bytes).hexdigest()
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    ph = str(imagehash.phash(img))
    return md5, ph


# ── OCR stage ─────────────────────────────────────────────────────────────────

def _upscale(img: Image.Image, max_dim: int = 2000) -> Image.Image:
    w, h = img.size
    if max(w, h) < max_dim:
        scale = max_dim / max(w, h)
        img = img.resize((int(w * scale), int(h * scale)), Image.LANCZOS)
    return img


def _preprocess_standard(img: Image.Image) -> np.ndarray:
    """Standard grayscale — works well for light-background promotional images."""
    arr = np.array(_upscale(img).convert("L"))
    return arr


def _preprocess_adaptive(img: Image.Image) -> np.ndarray:
    """
    Adaptive threshold — essential for dark-background screenshots
    (casino sites, Twitter dark mode, phone screenshots).
    Inverts dark text so Tesseract reads it correctly.
    """
    arr = np.array(_upscale(img).convert("L"))
    # Invert dark images so text becomes dark-on-white
    if arr.mean() < 128:
        arr = cv2.bitwise_not(arr)
    adaptive = cv2.adaptiveThreshold(
        arr, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 15, 4
    )
    return adaptive


def _run_ocr(img: Image.Image) -> str:
    """
    Two-pass OCR: standard grayscale (PSM 11) + adaptive threshold (PSM 3).
    PSM 11 = sparse text  → promotional overlays, few lines of text
    PSM 3  = full auto    → dense UI screenshots (casino sites, Twitter)
    Results are merged so neither pass's findings are lost.
    """
    collected: list[str] = []
    passes = [
        (_preprocess_standard(img),  "--psm 11"),
        (_preprocess_adaptive(img),  "--psm 3"),
        (_preprocess_adaptive(img),  "--psm 6"),
    ]
    for arr, config in passes:
        try:
            text = pytesseract.image_to_string(arr, config=config).strip()
            if text:
                collected.append(text.lower())
        except Exception:
            pass
    return " ".join(collected)


def _score_ocr(text: str) -> tuple[float, list[str], int]:
    """Return (score 0-1, human-readable indicators, financial amount count)."""
    score = 0.0
    indicators: list[str] = []

    for kw in _TIER1:
        if kw in text:
            score += 0.35
            indicators.append(f'High-risk phrase: "{kw}"')

    for kw in _TIER2:
        if kw in text:
            score += 0.15
            indicators.append(f'Scam phrase: "{kw}"')

    for kw in _TIER3:
        if kw in text:
            score += 0.07

    amounts = _AMOUNT_RE.findall(text)
    if amounts:
        score += 0.20
        indicators.append(f"{len(amounts)} financial amount(s) in image text")

    if _RETURN_RATE_RE.search(text):
        score += 0.25
        indicators.append("Return-rate claim detected (e.g. '10x', '5% daily')")

    if _REFERRAL_RE.search(text):
        score += 0.30
        indicators.append("Referral code/link pattern in text")

    if _GIVEAWAY_RE.search(text):
        score += 0.35
        indicators.append("Celebrity/influencer giveaway pattern detected")

    if _PROMO_CODE_RE.search(text):
        score += 0.30
        indicators.append("Promo/activation code pattern detected")

    if _DOMAIN_RE.search(text):
        score += 0.20
        indicators.append("External domain/URL found in image text")

    return min(score, 1.0), indicators, len(amounts)


# ── Visual heuristics stage ────────────────────────────────────────────────────

def _score_visual(img: Image.Image) -> tuple[float, list[str], bool]:
    """Return (score 0-1, indicators, qr_found)."""
    score = 0.0
    indicators: list[str] = []

    img_rgb = np.array(img.convert("RGB"))
    img_bgr = cv2.cvtColor(img_rgb, cv2.COLOR_RGB2BGR)

    # QR code — often used to embed referral/phishing links
    detector = cv2.QRCodeDetector()
    data, bbox, _ = detector.detectAndDecode(img_bgr)
    qr_found = bool(data) or (bbox is not None)
    if qr_found:
        score += 0.50
        indicators.append("QR code detected (likely referral or phishing link)")

    # Text-region density via morphological analysis
    gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (20, 5))
    dilated = cv2.dilate(thresh, kernel, iterations=1)
    contours, _ = cv2.findContours(dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    text_area = sum(cv2.contourArea(c) for c in contours)
    total_area = img.width * img.height
    density = text_area / total_area if total_area else 0.0
    if density > 0.40:
        score += 0.20
        indicators.append(f"Very high text density ({density:.0%}) — typical of promotional graphics")
    elif density > 0.25:
        score += 0.10
        indicators.append(f"Elevated text density ({density:.0%})")

    # Screenshot-border detection: dark uniform border → fabricated "proof" image
    arr = np.array(img.convert("RGB"))
    border = 15
    if arr.shape[0] > 2 * border and arr.shape[1] > 2 * border:
        edges = np.concatenate([
            arr[:border, :].flatten(),
            arr[-border:, :].flatten(),
            arr[:, :border].flatten(),
            arr[:, -border:].flatten(),
        ])
        if edges.mean() < 25:
            score += 0.15
            indicators.append("Dark screenshot border detected (fabricated proof-of-payment pattern)")

    # Story/banner aspect ratio (≥9:16) — common for promotional templates
    ratio = img.height / img.width if img.width else 1.0
    if ratio >= 1.6:
        score += 0.05
        indicators.append("Story-format aspect ratio (common in promotional image templates)")

    return min(score, 1.0), indicators, qr_found


# ── Category determination ────────────────────────────────────────────────────

def _determine_category(text: str) -> ScamCategory:
    scores: dict[ScamCategory, int] = defaultdict(int)
    for cat, keywords in _CATEGORY_SIGNALS.items():
        for kw in keywords:
            if kw in text:
                scores[cat] += 1
    if not scores:
        return ScamCategory.CLEAN
    return max(scores, key=lambda c: scores[c])


# ── Public entry point ────────────────────────────────────────────────────────

def analyze(image_bytes: bytes) -> ImageAnalysis:
    """
    Synchronous — run this in a thread-pool executor from async code:
        await loop.run_in_executor(executor, analyze, image_bytes)
    """
    md5, ph = compute_hashes(image_bytes)
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")

    ocr_text = _run_ocr(img)
    ocr_score, ocr_indicators, amount_count = _score_ocr(ocr_text)
    visual_score, visual_indicators, qr_found = _score_visual(img)
    category = _determine_category(ocr_text)

    return ImageAnalysis(
        md5_hash=md5,
        phash=ph,
        ocr_text=ocr_text[:2000],
        ocr_score=ocr_score,
        visual_score=visual_score,
        detected_category=category,
        indicators=ocr_indicators + visual_indicators,
        qr_code_found=qr_found,
        financial_amount_count=amount_count,
    )
