from __future__ import annotations

import io
from typing import Any

import pytest
from PIL import Image

from scout.domain.base import Actor
from scout.domain.research_map import EntityNode, EntityType
from scout.identity_images import (
    MAX_IMAGE_BYTES,
    AvatarHashError,
    DegenerateImageError,
    InvalidImageDataError,
    dhash_from_bytes,
    dhash_from_image,
    extract_entity_dhash,
    hamming_distance,
    is_degenerate_dhash,
    is_dhash_format,
    is_valid_dhash,
    validate_dhash,
)


def make_pattern_png(seed: int = 0, size: tuple[int, int] = (64, 64)) -> bytes:
    image = Image.new("L", size)
    pixels = image.load()
    assert pixels is not None
    for y in range(size[1]):
        for x in range(size[0]):
            pixels[x, y] = (x * 37 + y * 53 + seed * 11) % 256
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def make_solid_png(value: int = 128, size: tuple[int, int] = (32, 32)) -> bytes:
    image = Image.new("L", size, value)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _entity(attributes: dict[str, Any]) -> EntityNode:
    return EntityNode(
        id="ent_avatar",
        case_id="case_x",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PROFILE,
        name="Avatar Test",
        attributes=attributes,
    )


def test_dhash_from_bytes_is_deterministic_16_hex_and_similar_for_variants() -> None:
    first = make_pattern_png(seed=0)
    second = make_pattern_png(seed=1)
    hash_first = dhash_from_bytes(first)
    assert is_dhash_format(hash_first)
    assert len(hash_first) == 16
    assert int(hash_first, 16) >= 0
    assert hash_first == dhash_from_bytes(first)
    assert is_valid_dhash(hash_first)
    hash_second = dhash_from_bytes(second)
    assert hash_first != hash_second
    assert 0 < hamming_distance(hash_first, hash_second) <= 64

    image = Image.open(io.BytesIO(first))
    try:
        assert dhash_from_image(image) == hash_first
    finally:
        image.close()


def test_dhash_rejects_degenerate_placeholder_and_invalid_images() -> None:
    with pytest.raises(DegenerateImageError):
        dhash_from_bytes(make_solid_png(128))
    with pytest.raises(DegenerateImageError):
        dhash_from_bytes(make_solid_png(255))
    near_uniform = Image.new("L", (32, 32), 128)
    pixels = near_uniform.load()
    assert pixels is not None
    pixels[5, 5] = 129
    buffer = io.BytesIO()
    near_uniform.save(buffer, format="PNG")
    with pytest.raises(DegenerateImageError):
        dhash_from_bytes(buffer.getvalue())
    with pytest.raises(InvalidImageDataError):
        dhash_from_bytes(b"")
    with pytest.raises(InvalidImageDataError):
        dhash_from_bytes(b"not an image at all")
    with pytest.raises(InvalidImageDataError):
        dhash_from_bytes(b"x" * (MAX_IMAGE_BYTES + 1))
    with pytest.raises(InvalidImageDataError):
        dhash_from_bytes(make_pattern_png()[:16])


def test_dhash_validation_hamming_and_entity_extraction() -> None:
    valid = "241293900948a446"
    assert is_dhash_format(valid)
    assert is_dhash_format(valid.upper())
    assert is_valid_dhash(valid)
    assert validate_dhash(valid.upper()) == valid
    assert not is_dhash_format("xyz")
    assert not is_dhash_format("0" * 15)
    assert not is_valid_dhash("0" * 16)
    assert not is_valid_dhash("f" * 16)
    assert is_degenerate_dhash("0" * 16)
    with pytest.raises(AvatarHashError):
        validate_dhash("not-a-hash")
    with pytest.raises(AvatarHashError):
        validate_dhash("0" * 16)
    assert validate_dhash("0" * 16, allow_degenerate=True) == "0" * 16

    assert hamming_distance("0000000000000000", "000000000000000f") == 4
    assert hamming_distance(valid, valid) == 0
    with pytest.raises(ValueError):
        hamming_distance("bad", valid)

    assert extract_entity_dhash(_entity({})) is None
    assert extract_entity_dhash(_entity({"avatar_dhash": "bad"})) is None
    assert extract_entity_dhash(_entity({"avatar_dhash": "0" * 16})) is None
    assert extract_entity_dhash(_entity({"photo_dhash": valid})) == valid
    assert extract_entity_dhash(_entity({"avatar_hash": valid.upper()})) == valid
    assert (
        extract_entity_dhash(
            _entity(
                {
                    "avatar_dhash": "00ff00ff00ff00ff",
                    "photo_dhash": valid,
                }
            )
        )
        == "00ff00ff00ff00ff"
    )
