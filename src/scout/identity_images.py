"""Perceptual avatar/photo hashing (dHash) for identity correlation.

Canonical storage key on ``EntityNode.attributes`` is ``avatar_dhash``
(legacy keys ``photo_dhash`` and ``avatar_hash`` are also read).  Hashes are
64-bit difference hashes rendered as 16 lowercase hexadecimal characters.
"""

from __future__ import annotations

import io
import re
from typing import Any, cast

from PIL import Image, UnidentifiedImageError

AVATAR_DHASH_KEY = "avatar_dhash"
AVATAR_DHASH_KEYS: tuple[str, ...] = ("avatar_dhash", "photo_dhash", "avatar_hash")
MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000
MIN_PIXEL_CONTRAST = 8
_DHASH_RE = re.compile(r"^[0-9a-f]{16}$")
_ALLOWED_FORMATS = frozenset({"JPEG", "PNG", "WEBP", "GIF", "BMP", "TIFF"})
_DEGENERATE_HASHES = frozenset({"0" * 16, "f" * 16})


class AvatarHashError(ValueError):
    """Base error for avatar image/hash processing."""


class InvalidImageDataError(AvatarHashError):
    """Raised when bytes are missing, oversized, or not a decodable raster image."""


class DegenerateImageError(AvatarHashError):
    """Raised when an image is a solid/near-uniform placeholder."""


def is_dhash_format(value: object) -> bool:
    """Return True when ``value`` is a well-formed 16-hex-character hash."""

    return isinstance(value, str) and _DHASH_RE.fullmatch(value.strip().lower()) is not None


def is_degenerate_dhash(value: str) -> bool:
    normalized = value.strip().lower()
    return normalized in _DEGENERATE_HASHES


def validate_dhash(value: object, *, allow_degenerate: bool = False) -> str:
    """Validate a stored dHash string and return its normalized lowercase form."""

    if not isinstance(value, str):
        raise AvatarHashError("avatar hash must be a 16-character hex string")
    normalized = value.strip().lower()
    if _DHASH_RE.fullmatch(normalized) is None:
        raise AvatarHashError("avatar hash must be exactly 16 hexadecimal characters")
    if not allow_degenerate and is_degenerate_dhash(normalized):
        raise AvatarHashError("avatar hash is degenerate (all-zero or all-one placeholder)")
    return normalized


def is_valid_dhash(value: object) -> bool:
    """Return True for a valid, non-degenerate 16-hex-character dHash."""

    try:
        validate_dhash(value)
    except AvatarHashError:
        return False
    return True


def _load_image(data: bytes) -> Image.Image:
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidImageDataError("image data must be bytes")
    content = bytes(data)
    if not content:
        raise InvalidImageDataError("image data is empty")
    if len(content) > MAX_IMAGE_BYTES:
        raise InvalidImageDataError(f"image exceeds maximum size of {MAX_IMAGE_BYTES} bytes")
    try:
        with Image.open(io.BytesIO(content)) as opened:
            image_format = (opened.format or "").upper()
            if image_format not in _ALLOWED_FORMATS:
                raise InvalidImageDataError(
                    f"unsupported image format: {image_format or 'unknown'}"
                )
            width, height = opened.size
            if width <= 0 or height <= 0:
                raise InvalidImageDataError("image has invalid dimensions")
            if width * height > MAX_IMAGE_PIXELS:
                raise InvalidImageDataError("image dimensions exceed the safety limit")
            opened.load()
            return opened.convert("L").copy()
    except InvalidImageDataError:
        raise
    except (
        UnidentifiedImageError,
        Image.DecompressionBombError,
        OSError,
        ValueError,
    ) as exc:
        raise InvalidImageDataError(f"could not decode image: {exc}") from exc


def dhash_from_image(image: Image.Image, *, size: int = 8) -> str:
    """Compute a 64-bit difference hash from an already-decoded image."""

    if size < 2:
        raise ValueError("dHash size must be at least 2")
    grayscale = image.convert("L")
    histogram = grayscale.histogram()
    populated = [index for index, count in enumerate(histogram) if count > 0]
    if len(populated) < 2 or populated[-1] - populated[0] < MIN_PIXEL_CONTRAST:
        raise DegenerateImageError(
            "image is near-uniform/placeholder (insufficient pixel contrast)"
        )
    resized = grayscale.resize((size + 1, size), Image.Resampling.LANCZOS)
    pixels = resized.load()
    if pixels is None:
        raise InvalidImageDataError("could not read image pixels")
    bits = 0
    for y in range(size):
        for x in range(size):
            left = cast(int, pixels[x, y])
            right = cast(int, pixels[x + 1, y])
            bits = (bits << 1) | (1 if left > right else 0)
    digest = f"{bits:0{size * size // 4}x}"
    if is_degenerate_dhash(digest):
        raise DegenerateImageError(
            "image produced a degenerate perceptual hash (all-zero or all-one)"
        )
    return digest


def dhash_from_bytes(data: bytes, *, size: int = 8) -> str:
    """Decode image bytes safely and return a 16-hex-character dHash."""

    image = _load_image(data)
    try:
        return dhash_from_image(image, size=size)
    finally:
        image.close()


def hamming_distance(left: str, right: str) -> int:
    """Return the Hamming distance between two validated dHash values."""

    normalized_left = validate_dhash(left, allow_degenerate=True)
    normalized_right = validate_dhash(right, allow_degenerate=True)
    return (int(normalized_left, 16) ^ int(normalized_right, 16)).bit_count()


def extract_entity_dhash(entity: Any) -> str | None:
    """Read a validated dHash from ``entity.attributes`` (canonical avatar_dhash)."""

    attributes = getattr(entity, "attributes", None)
    if not isinstance(attributes, dict):
        return None
    for key in AVATAR_DHASH_KEYS:
        raw = attributes.get(key)
        if isinstance(raw, str):
            lowered = raw.strip().lower()
            if is_valid_dhash(lowered):
                return lowered
    return None


# Common aliases for callers that prefer short/verb-style names.
dhash = dhash_from_bytes
compute_dhash = dhash_from_bytes
validate_hash = validate_dhash
is_valid_hash = is_valid_dhash
extract_entity_hash = extract_entity_dhash
