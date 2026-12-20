from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scout.osint_tools import OsintToolError, photo_metadata, reverse_image_links


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _public_resolver(hostname: str) -> list[str]:
    assert hostname == "images.example.com"
    return ["93.184.216.34"]


def _rationals(*pairs: tuple[int, int]) -> bytes:
    return b"".join(
        numerator.to_bytes(4, "little") + denominator.to_bytes(4, "little")
        for numerator, denominator in pairs
    )


def _serialize_ifds(
    ifds: list[list[tuple[int, int, int, Any]]],
) -> bytes:
    sizes = [2 + 12 * len(entries) + 4 for entries in ifds]
    offsets = [8, 8 + sizes[0], 8 + sizes[0] + sizes[1]]
    extra_start = offsets[2] + sizes[2]
    extra = bytearray()

    def resolve_payload(payload: Any) -> bytes:
        if isinstance(payload, tuple) and payload and payload[0] == "ifd":
            return offsets[int(payload[1])].to_bytes(4, "little")
        assert isinstance(payload, bytes)
        return payload

    encoded_ifds: list[bytes] = []
    for entries in ifds:
        encoded = bytearray()
        encoded += len(entries).to_bytes(2, "little")
        for tag, value_type, count, payload in entries:
            raw = resolve_payload(payload)
            if len(raw) <= 4:
                field = raw.ljust(4, b"\x00")
            else:
                offset = extra_start + len(extra)
                extra.extend(raw)
                if len(extra) % 2:
                    extra.append(0)
                field = offset.to_bytes(4, "little")
            encoded += tag.to_bytes(2, "little")
            encoded += value_type.to_bytes(2, "little")
            encoded += count.to_bytes(4, "little")
            encoded += field
        encoded += (0).to_bytes(4, "little")
        assert len(encoded) == sizes[len(encoded_ifds)]
        encoded_ifds.append(bytes(encoded))
    data = bytearray(b"II" + (42).to_bytes(2, "little") + offsets[0].to_bytes(4, "little"))
    for encoded_ifd in encoded_ifds:
        data.extend(encoded_ifd)
    data.extend(extra)
    return bytes(data)


def _synthetic_tiff() -> bytes:
    ifd0 = [
        (0x010F, 2, 8, b"AcmeCam\x00"),
        (0x0110, 2, 8, b"Model X\x00"),
        (0x0131, 2, 15, b"ScoutTest 1.0\x00"),
        (0x0132, 2, 20, b"2024:01:02 03:04:05\x00"),
        (0x0112, 3, 1, (1).to_bytes(2, "little")),
        (0x8769, 4, 1, ("ifd", 1)),
        (0x8825, 4, 1, ("ifd", 2)),
    ]
    exif_ifd = [
        (0x9003, 2, 20, b"2024:01:02 03:04:05\x00"),
        (0x829A, 5, 1, _rationals((1, 250))),
        (0x829D, 5, 1, _rationals((28, 10))),
        (0x8827, 3, 1, (100).to_bytes(2, "little")),
        (0x920A, 5, 1, _rationals((500, 10))),
        (0xA434, 2, 12, b"Lens 24-70\x00"),
        (0xA002, 4, 1, (640).to_bytes(4, "little")),
        (0xA003, 4, 1, (480).to_bytes(4, "little")),
    ]
    gps_ifd = [
        (0x0001, 2, 2, b"N\x00"),
        (0x0002, 5, 3, _rationals((37, 1), (46, 1), (30, 1))),
        (0x0003, 2, 2, b"W\x00"),
        (0x0004, 5, 3, _rationals((122, 1), (25, 1), (0, 1))),
        (0x0005, 1, 1, b"\x00"),
        (0x0006, 5, 1, _rationals((10, 1))),
        (0x001D, 2, 11, b"2024:01:02\x00"),
        (0x0007, 5, 3, _rationals((3, 1), (4, 1), (5, 1))),
    ]
    return _serialize_ifds([ifd0, exif_ifd, gps_ifd])


def _synthetic_jpeg() -> bytes:
    tiff = _synthetic_tiff()
    app1_payload = b"Exif\x00\x00" + tiff
    app1 = b"\xff\xe1" + (len(app1_payload) + 2).to_bytes(2, "big") + app1_payload
    app0 = b"\xff\xe0" + (16).to_bytes(2, "big") + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof_payload = (
        bytes([8]) + (480).to_bytes(2, "big") + (640).to_bytes(2, "big") + bytes([1, 1, 0x11, 0])
    )
    sof = b"\xff\xc0" + (len(sof_payload) + 2).to_bytes(2, "big") + sof_payload
    return b"\xff\xd8" + app0 + app1 + sof + b"\xff\xd9"


def _synthetic_png(width: int = 320, height: int = 200) -> bytes:
    ihdr_payload = width.to_bytes(4, "big") + height.to_bytes(4, "big") + b"\x08\x02\x00\x00\x00"
    ihdr = len(ihdr_payload).to_bytes(4, "big") + b"IHDR" + ihdr_payload + b"\x00\x00\x00\x00"
    iend = (0).to_bytes(4, "big") + b"IEND" + b"\x00\x00\x00\x00"
    return b"\x89PNG\r\n\x1a\n" + ihdr + iend


def test_reverse_image_links_build_expected_urls_without_network() -> None:
    image_url = "https://images.example.com/path/photo.jpg?size=large"
    result = reverse_image_links(image_url)
    assert result["source"] == "reverse_image_links"
    assert result["network"] is False
    assert result["image_url"] == image_url
    assert result["link_count"] == 4
    engines = {link["engine"]: link for link in result["links"]}
    assert set(engines) == {"google_lens", "yandex", "tineye", "bing"}
    encoded = "https%3A%2F%2Fimages.example.com%2Fpath%2Fphoto.jpg%3Fsize%3Dlarge"
    assert engines["google_lens"]["url"] == f"https://lens.google.com/uploadbyurl?url={encoded}"
    assert engines["yandex"]["url"] == (
        f"https://yandex.com/images/search?rpt=imageview&url={encoded}"
    )
    assert engines["tineye"]["url"] == f"https://tineye.com/search?url={encoded}"
    assert engines["bing"]["url"] == (
        f"https://www.bing.com/images/searchbyimage/upload?cbir=sbi&imgurl={encoded}"
    )
    assert "sent no request" in result["note"]


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "ftp://example.com/image.jpg",
        "http://localhost/image.jpg",
        "http://127.0.0.1/image.jpg",
        "http://192.168.1.10/image.jpg",
        "http://service.internal/image.jpg",
        "http://printer.local/image.jpg",
        "https://user:pass@example.com/image.jpg",
        "https://example.com/im age.jpg",
        "https://example.com/" + "a" * 2050,
    ],
)
def test_reverse_image_links_rejects_non_public_or_invalid_urls(invalid: str) -> None:
    with pytest.raises(OsintToolError):
        reverse_image_links(invalid)


def test_photo_metadata_extracts_jpeg_exif_gps_and_request_details() -> None:
    jpeg = _synthetic_jpeg()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.method == "GET"
        assert request.url.host == "images.example.com"
        assert request.url.path == "/photo.jpg"
        assert request.headers["user-agent"].startswith("ScoutOSINT/")
        return httpx.Response(200, headers={"content-type": "image/jpeg"}, content=jpeg)

    result = photo_metadata(
        "https://images.example.com/photo.jpg",
        client=_client(handler),
        resolver=_public_resolver,
    )
    assert len(seen) == 1
    assert result["source"] == "photo_metadata"
    assert result["found"] is True
    assert result["format"] == "jpeg"
    assert result["width"] == 640
    assert result["height"] == 480
    assert result["size_bytes"] == len(jpeg)
    assert result["sha256"] == hashlib.sha256(jpeg).hexdigest()
    assert result["content_type"] == "image/jpeg"
    assert result["exif_error"] is None
    exif = result["exif"]
    assert exif["make"] == "AcmeCam"
    assert exif["model"] == "Model X"
    assert exif["software"] == "ScoutTest 1.0"
    assert exif["datetime"] == "2024:01:02 03:04:05"
    assert exif["datetime_original"] == "2024:01:02 03:04:05"
    assert exif["lens_model"] == "Lens 24-70"
    assert exif["orientation"] == 1
    assert exif["exposure_time_seconds"] == pytest.approx(0.004)
    assert exif["f_number"] == pytest.approx(2.8)
    assert exif["iso"] == 100
    assert exif["focal_length_mm"] == pytest.approx(50.0)
    assert exif["pixel_x"] == 640
    assert exif["pixel_y"] == 480
    gps = result["gps"]
    assert gps["latitude"] == pytest.approx(37.775)
    assert gps["longitude"] == pytest.approx(-122.4166667)
    assert gps["altitude_m"] == 10.0
    assert gps["timestamp"] == "2024:01:02 03:04:05"


def test_photo_metadata_png_without_exif() -> None:
    png = _synthetic_png()
    result = photo_metadata(
        "https://images.example.com/image.png",
        client=_client(
            lambda request: httpx.Response(200, headers={"content-type": "image/png"}, content=png)
        ),
        resolver=_public_resolver,
    )
    assert result["format"] == "png"
    assert result["width"] == 320
    assert result["height"] == 200
    assert result["exif"] is None
    assert result["gps"] is None
    assert result["exif_error"] is None


def test_photo_metadata_blocks_ssrf_private_dns_and_literal_ips() -> None:
    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, content=_synthetic_png())

    with pytest.raises(OsintToolError, match="public IP"):
        photo_metadata("http://10.0.0.1/image.png", client=_client(should_not_call))
    with pytest.raises(OsintToolError, match="local/internal"):
        photo_metadata("http://localhost/image.png", client=_client(should_not_call))
    with pytest.raises(OsintToolError, match="non-public address"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(should_not_call),
            resolver=lambda hostname: ["192.168.1.20"],
        )
    with pytest.raises(OsintToolError, match="resolver returned invalid"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(should_not_call),
            resolver=lambda hostname: ["not-an-ip"],
        )
    assert called is False


def test_photo_metadata_rejects_redirects_non_images_and_oversize() -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://127.0.0.1/private.jpg"})

    with pytest.raises(OsintToolError, match="redirects are not followed"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(redirect),
            resolver=_public_resolver,
        )

    with pytest.raises(OsintToolError, match="content-type: text/html"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(
                lambda request: httpx.Response(
                    200, headers={"content-type": "text/html"}, content=b"<html></html>"
                )
            ),
            resolver=_public_resolver,
        )

    with pytest.raises(OsintToolError, match="not a supported image format"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(
                lambda request: httpx.Response(
                    200, headers={"content-type": "image/jpeg"}, content=b"not really an image"
                )
            ),
            resolver=_public_resolver,
        )

    big = b"\xff\xd8" + b"a" * 200
    with pytest.raises(OsintToolError, match="exceeded 50 byte limit"):
        photo_metadata(
            "https://images.example.com/photo.jpg",
            client=_client(lambda request: httpx.Response(200, content=big)),
            resolver=_public_resolver,
            max_bytes=50,
        )

    with pytest.raises(OsintToolError, match="HTTP 404"):
        photo_metadata(
            "https://images.example.com/missing.jpg",
            client=_client(lambda request: httpx.Response(404, json={"error": "missing"})),
            resolver=_public_resolver,
        )


def test_photo_metadata_rejects_invalid_parameters() -> None:
    with pytest.raises(OsintToolError, match="timeout must be positive"):
        photo_metadata("https://images.example.com/a.jpg", timeout=0, resolver=_public_resolver)
    with pytest.raises(OsintToolError, match="max_bytes must be positive"):
        photo_metadata("https://images.example.com/a.jpg", max_bytes=0, resolver=_public_resolver)
