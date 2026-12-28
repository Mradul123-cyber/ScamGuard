"""
Two-level image deduplication:

  Level 1 — MD5 exact match:  O(1) dict lookup, catches identical bytes.
  Level 2 — pHash fuzzy match: O(n) scan of known-bad hashes,
             catches resized/re-encoded/slightly-cropped variants of the same
             promotional image (Hamming distance ≤ threshold).

Both levels are seeded from the DB on startup and updated at runtime when
new confirmed-scam images are added.
"""
from __future__ import annotations

from collections import OrderedDict

import imagehash

import db.repository as repository
from db.models import ScamCategory


class Deduplicator:
    def __init__(self, max_cache_size: int = 10_000, phash_threshold: int = 8) -> None:
        # MD5 → "bad" | "clean"
        self._md5_cache: OrderedDict[str, str] = OrderedDict()
        # list of (pHash object, ScamCategory) for confirmed-bad images
        self._bad_phashes: list[tuple[imagehash.ImageHash, ScamCategory]] = []
        self._max_size = max_cache_size
        self._threshold = phash_threshold

    async def load_from_db(self) -> None:
        """Call once at startup to warm the in-memory cache from persistent DB."""
        rows = await repository.load_all_known_bad_hashes()
        for row in rows:
            self._md5_cache[row.md5_hash] = "bad"
            if row.phash:
                try:
                    ph = imagehash.hex_to_hash(row.phash)
                    self._bad_phashes.append((ph, row.category))
                except Exception:
                    pass

    # ── Query interface ────────────────────────────────────────────────────────

    def check_md5(self, md5: str) -> str | None:
        """Returns 'bad', 'clean', or None (not yet seen)."""
        return self._md5_cache.get(md5)

    def check_phash(self, phash_str: str) -> tuple[bool, ScamCategory | None]:
        """Returns (is_near_duplicate_of_known_bad, category_or_None)."""
        try:
            ph = imagehash.hex_to_hash(phash_str)
        except Exception:
            return False, None

        for known_ph, category in self._bad_phashes:
            if ph - known_ph <= self._threshold:
                return True, category
        return False, None

    # ── Update interface ───────────────────────────────────────────────────────

    async def mark_bad(
        self, md5: str, phash_str: str, category: ScamCategory
    ) -> None:
        """Mark a hash as confirmed-bad in memory and persist to DB."""
        self._evict_if_full()
        self._md5_cache[md5] = "bad"
        try:
            ph = imagehash.hex_to_hash(phash_str)
            self._bad_phashes.append((ph, category))
        except Exception:
            pass
        await repository.add_known_bad_hash(md5, phash_str, category)

    def mark_clean(self, md5: str) -> None:
        """Cache a clean result so we don't re-analyze known-good images."""
        self._evict_if_full()
        self._md5_cache[md5] = "clean"

    # ── Internal ──────────────────────────────────────────────────────────────

    def _evict_if_full(self) -> None:
        while len(self._md5_cache) >= self._max_size:
            self._md5_cache.popitem(last=False)  # LRU eviction


# Module-level singleton — shared by the queue worker and pipeline
deduplicator = Deduplicator()
