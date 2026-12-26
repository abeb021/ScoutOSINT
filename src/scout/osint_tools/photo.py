"""Photo OSINT helpers: local reverse-image links and bounded EXIF/GPS extraction.

``reverse_image_links`` is purely local URL generation (no network). It builds
Google Lens, Yandex, TinEye, and Bing reverse-image search URLs after validating
that the image URL is a public http(s) URL.

``photo_metadata`` fetches a public image URL with SSRF-oriented validation
(public URL syntax plus DNS resolution checks on every resolved address),
bounded response size, a hard timeout, and no redirect following. It extracts
basic format/dimension/hash metadata and EXIF/GPS fields with a small
pure-Python TIFF/EXIF reader; it never executes scripts or writes files.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import httpx

from ..dns_tools import USER_AGENT
from ..security.pinned_http import PinnedHTTPTransport
from ..security.url_safety import (
    DEFAULT_ALLOWED_PORTS,
    validate_allowed_port,
    validate_url_port,
)
from .errors import OsintToolError
from .http_apis import DEFAULT_TIMEOUT, _short, _status_error

MAX_IMAGE_URL_LENGTH = 2048
MAX_PHOTO_BYTES = 5_000_000
DNS_TIMEOUT = 4.0
MAX_EXIF_IFD_ENTRIES = 512
MAX_EXIF_VALUE_BYTES = 65_536
_ALLOWED_PORTS = DEFAULT_ALLOWED_PORTS
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home",
    ".lan",
    ".localdomain",
)
_BLOCKED_HOSTNAMES = {
    "localhost",
    "local",
    "internal",
    "ip6-localhost",
    "ip6-loopback",
    "localhost.localdomain",
}
_JPEG_SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}
_TIFF_TYPE_SIZES = {
    1: 1,
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 1,
    7: 1,
    8: 2,
    9: 4,
    10: 8,
    11: 4,
    12: 8,
}
_TAG_MAKE = 0x010F
_TAG_MODEL = 0x0110
_TAG_ORIENTATION = 0x0112
_TAG_SOFTWARE = 0x0131
_TAG_DATETIME = 0x0132
_TAG_EXIF_IFD = 0x8769
_TAG_GPS_IFD = 0x8825
_TAG_EXPOSURE_TIME = 0x829A
_TAG_FNUMBER = 0x829D
_TAG_ISO = 0x8827
_TAG_DATETIME_ORIGINAL = 0x9003
_TAG_DATETIME_DIGITIZED = 0x9004
_TAG_FOCAL_LENGTH = 0x920A
_TAG_LENS_MODEL = 0xA434
_TAG_PIXEL_X = 0xA002
_TAG_PIXEL_Y = 0xA003
_TAG_GPS_LAT_REF = 0x0001
_TAG_GPS_LAT = 0x0002
_TAG_GPS_LON_REF = 0x0003
_TAG_GPS_LON = 0x0004
_TAG_GPS_ALT_REF = 0x0005
_TAG_GPS_ALT = 0x0006
_TAG_GPS_TIMESTAMP = 0x0007
_TAG_GPS_DATESTAMP = 0x001D


def _is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_reserved
        and not address.is_multicast
        and not address.is_unspecified
    )


def _validate_public_image_url(value: str) -> tuple[str, str]:
    raw = value.strip() if isinstance(value, str) else ""
    if not raw or len(raw) > MAX_IMAGE_URL_LENGTH:
        raise OsintToolError(
            f"image_url must be a public http(s) URL (1-{MAX_IMAGE_URL_LENGTH} characters)"
        )
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw):
        raise OsintToolError("image_url must not contain whitespace or control characters")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise OsintToolError(f"invalid image URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise OsintToolError("invalid image URL: expected a public http(s) URL")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OsintToolError("image_url must not include userinfo credentials")
    try:
        validate_url_port(parsed.scheme, port, field="image_url")
    except ValueError as exc:
        raise OsintToolError(str(exc)) from exc
    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        raise OsintToolError("invalid image URL: missing host")
    if "%" in hostname:
        raise OsintToolError("image_url must not use percent-encoded hosts")
    if any(ord(ch) > 127 for ch in hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise OsintToolError("image_url has an invalid internationalized host") from exc
    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_HOST_SUFFIXES):
        raise OsintToolError("image_url must point to a public host, not a local/internal host")
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None and not _is_public_ip(literal):
        raise OsintToolError("image_url must point to a public IP address")
    return raw, hostname


def _default_resolver(hostname: str, *, timeout: float = DNS_TIMEOUT) -> list[str]:
    result: dict[str, Any] = {}

    def resolve() -> None:
        try:
            result["infos"] = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except Exception as exc:
            result["error"] = exc

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise OsintToolError(f"DNS resolution timed out for {hostname} after {timeout:g}s")
    if "error" in result:
        raise OsintToolError(f"DNS resolution failed for {hostname}: {result['error']}")
    infos = result.get("infos") or []
    addresses: list[str] = []
    for info in infos:
        if not isinstance(info, tuple) or len(info) < 5:
            continue
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = sockaddr[0]
        if isinstance(address, str) and address not in addresses:
            addresses.append(address)
    if not addresses:
        raise OsintToolError(f"DNS resolution returned no addresses for {hostname}")
    return addresses


def _resolve_public_addresses(
    hostname: str,
    *,
    resolver: Callable[[str], list[str]] | None,
    timeout: float,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public_ip(literal):
            raise OsintToolError("image_url must point to a public IP address")
        return [literal]
    resolve = resolver or (lambda host: _default_resolver(host, timeout=min(timeout, DNS_TIMEOUT)))
    try:
        raw_addresses = resolve(hostname)
    except OsintToolError:
        raise
    except OSError as exc:
        raise OsintToolError(f"DNS resolution failed for {hostname}: {exc}") from exc
    except Exception as exc:
        raise OsintToolError(f"DNS resolution failed for {hostname}: {exc}") from exc
    if not raw_addresses:
        raise OsintToolError(f"DNS resolution returned no addresses for {hostname}")
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for raw in raw_addresses:
        candidate = str(raw).strip()
        if "%" in candidate:
            candidate = candidate.split("%", 1)[0]
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise OsintToolError(
                f"resolver returned invalid IP address for {hostname}: {raw}"
            ) from exc
        if not _is_public_ip(address):
            raise OsintToolError(
                f"image_url host {hostname} resolves to a non-public address ({address}); "
                "refusing to fetch"
            )
        addresses.append(address)
    return addresses


def _check_public_dns(
    hostname: str,
    *,
    resolver: Callable[[str], list[str]] | None,
    timeout: float,
) -> None:
    _resolve_public_addresses(hostname, resolver=resolver, timeout=timeout)


@contextmanager
def _photo_http_scope(
    client: httpx.Client | None,
    timeout: float,
    validator: Callable[[str, int], list[ipaddress.IPv4Address | ipaddress.IPv6Address]],
) -> Iterator[httpx.Client]:
    if client is not None:
        yield client
        return
    owned = httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        transport=PinnedHTTPTransport(validator),
    )
    try:
        yield owned
    finally:
        owned.close()


def reverse_image_links(image_url: str) -> dict[str, Any]:
    """Build reverse-image search links locally; sends no network requests."""

    raw_url, _ = _validate_public_image_url(image_url)
    encoded = quote(raw_url, safe="")
    links = [
        {
            "engine": "google_lens",
            "name": "Google Lens",
            "url": f"https://lens.google.com/uploadbyurl?url={encoded}",
        },
        {
            "engine": "yandex",
            "name": "Yandex Images",
            "url": f"https://yandex.com/images/search?rpt=imageview&url={encoded}",
        },
        {
            "engine": "tineye",
            "name": "TinEye",
            "url": f"https://tineye.com/search?url={encoded}",
        },
        {
            "engine": "bing",
            "name": "Bing Visual Search",
            "url": f"https://www.bing.com/images/searchbyimage/upload?cbir=sbi&imgurl={encoded}",
        },
    ]
    return {
        "source": "reverse_image_links",
        "image_url": raw_url,
        "network": False,
        "link_count": len(links),
        "links": links,
        "note": (
            "These links open third-party reverse-image search pages in a browser; "
            "Scout sent no request. Opening a link submits the image URL to that service."
        ),
    }


# ------------------------------------------------------------------ image bytes


Endian = Literal["little", "big"]


def _read_u16(data: bytes, offset: int, endian: Endian) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValueError("out of bounds")
    return int.from_bytes(data[offset : offset + 2], endian)


def _read_u32(data: bytes, offset: int, endian: Endian) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError("out of bounds")
    return int.from_bytes(data[offset : offset + 4], endian)


def _read_ifd(data: bytes, offset: int, endian: Endian) -> dict[int, Any]:
    tags: dict[int, Any] = {}
    if offset <= 0 or offset + 2 > len(data):
        return tags
    count = _read_u16(data, offset, endian)
    if count > MAX_EXIF_IFD_ENTRIES:
        count = MAX_EXIF_IFD_ENTRIES
    cursor = offset + 2
    for _ in range(count):
        if cursor + 12 > len(data):
            break
        tag = _read_u16(data, cursor, endian)
        value_type = _read_u16(data, cursor + 2, endian)
        value_count = _read_u32(data, cursor + 4, endian)
        type_size = _TIFF_TYPE_SIZES.get(value_type)
        if type_size is None or value_count <= 0:
            cursor += 12
            continue
        byte_count = type_size * value_count
        if byte_count > MAX_EXIF_VALUE_BYTES:
            cursor += 12
            continue
        if byte_count <= 4:
            raw_value = data[cursor + 8 : cursor + 8 + byte_count]
        else:
            value_offset = _read_u32(data, cursor + 8, endian)
            if value_offset + byte_count > len(data):
                cursor += 12
                continue
            raw_value = data[value_offset : value_offset + byte_count]
        value = _decode_tiff_value(raw_value, value_type, value_count, endian)
        if value is not None:
            tags[tag] = value
        cursor += 12
    return tags


def _decode_tiff_value(raw: bytes, value_type: int, count: int, endian: Endian) -> Any:
    if value_type == 2:
        text = raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
        return text or None
    values: list[Any]
    if value_type in {1, 6, 7}:
        values = [int(byte) for byte in raw[:count]]
    elif value_type == 3:
        values = [
            int.from_bytes(raw[i * 2 : i * 2 + 2], endian) for i in range(min(count, len(raw) // 2))
        ]
    elif value_type == 8:
        values = [
            int.from_bytes(raw[i * 2 : i * 2 + 2], endian, signed=True)
            for i in range(min(count, len(raw) // 2))
        ]
    elif value_type in {4, 9}:
        signed = value_type == 9
        values = [
            int.from_bytes(raw[i * 4 : i * 4 + 4], endian, signed=signed)
            for i in range(min(count, len(raw) // 4))
        ]
    elif value_type == 5:
        values = []
        for i in range(min(count, len(raw) // 8)):
            numerator = int.from_bytes(raw[i * 8 : i * 8 + 4], endian)
            denominator = int.from_bytes(raw[i * 8 + 4 : i * 8 + 8], endian)
            values.append((numerator, denominator))
    elif value_type == 10:
        values = []
        for i in range(min(count, len(raw) // 8)):
            numerator = int.from_bytes(raw[i * 8 : i * 8 + 4], endian, signed=True)
            denominator = int.from_bytes(raw[i * 8 + 4 : i * 8 + 8], endian, signed=True)
            values.append((numerator, denominator))
    else:
        return None
    if not values:
        return None
    return values[0] if count == 1 and value_type not in {5, 10} else values


def _rational(value: Any, index: int = 0) -> float | None:
    if isinstance(value, list) and index < len(value):
        value = value[index]
    if isinstance(value, tuple) and len(value) == 2:
        numerator, denominator = value
        if denominator == 0:
            return None
        return float(numerator) / float(denominator)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _rationals(value: Any) -> list[float]:
    if not isinstance(value, list):
        return []
    result: list[float] = []
    for item in value:
        number = _rational(item)
        if number is not None:
            result.append(number)
    return result


def _first_text(value: Any) -> str | None:
    if isinstance(value, list) and value:
        value = value[0]
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned or None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _gps_coordinate(
    values: Any,
    *,
    positive: str,
    negative: str,
    ref: Any,
    maximum: float,
) -> float | None:
    parts = _rationals(values)
    if len(parts) < 3:
        return None
    degrees, minutes, seconds = parts[:3]
    coordinate = degrees + minutes / 60.0 + seconds / 3600.0
    if not 0 <= coordinate <= maximum:
        return None
    ref_text = _first_text(ref)
    if ref_text and ref_text.upper() == negative:
        coordinate = -coordinate
    elif ref_text and ref_text.upper() != positive:
        return None
    return round(coordinate, 7)


def _parse_tiff_exif(
    tiff: bytes,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    if len(tiff) < 8:
        return None, None, "EXIF block is too short"
    order = tiff[:2]
    endian: Endian
    if order == b"II":
        endian = "little"
    elif order == b"MM":
        endian = "big"
    else:
        return None, None, "EXIF block has an unknown byte order"
    try:
        if _read_u16(tiff, 2, endian) != 42:
            return None, None, "EXIF block is not a TIFF header"
        ifd0_offset = _read_u32(tiff, 4, endian)
        ifd0 = _read_ifd(tiff, ifd0_offset, endian)
        exif_ifd: dict[int, Any] = {}
        exif_offset = ifd0.get(_TAG_EXIF_IFD)
        if isinstance(exif_offset, int) and exif_offset > 0:
            exif_ifd = _read_ifd(tiff, exif_offset, endian)
        gps_ifd: dict[int, Any] = {}
        gps_offset = ifd0.get(_TAG_GPS_IFD)
        if isinstance(gps_offset, int) and gps_offset > 0:
            gps_ifd = _read_ifd(tiff, gps_offset, endian)
    except (ValueError, IndexError):
        return None, None, "EXIF block could not be parsed"

    exposure = _rational(exif_ifd.get(_TAG_EXPOSURE_TIME))
    fnumber = _rational(exif_ifd.get(_TAG_FNUMBER))
    focal = _rational(exif_ifd.get(_TAG_FOCAL_LENGTH))
    iso_raw = exif_ifd.get(_TAG_ISO)
    if isinstance(iso_raw, list):
        iso_raw = iso_raw[0] if iso_raw else None
    iso = iso_raw if isinstance(iso_raw, int) and not isinstance(iso_raw, bool) else None
    exif_fields: dict[str, Any] = {
        "make": _first_text(ifd0.get(_TAG_MAKE)),
        "model": _first_text(ifd0.get(_TAG_MODEL)),
        "software": _first_text(ifd0.get(_TAG_SOFTWARE)),
        "orientation": ifd0.get(_TAG_ORIENTATION)
        if isinstance(ifd0.get(_TAG_ORIENTATION), int)
        else None,
        "datetime": _first_text(ifd0.get(_TAG_DATETIME)),
        "datetime_original": _first_text(exif_ifd.get(_TAG_DATETIME_ORIGINAL)),
        "datetime_digitized": _first_text(exif_ifd.get(_TAG_DATETIME_DIGITIZED)),
        "lens_model": _first_text(exif_ifd.get(_TAG_LENS_MODEL)),
        "exposure_time_seconds": round(exposure, 6) if exposure is not None else None,
        "f_number": round(fnumber, 2) if fnumber is not None else None,
        "iso": iso,
        "focal_length_mm": round(focal, 3) if focal is not None else None,
        "pixel_x": exif_ifd.get(_TAG_PIXEL_X)
        if isinstance(exif_ifd.get(_TAG_PIXEL_X), int)
        else None,
        "pixel_y": exif_ifd.get(_TAG_PIXEL_Y)
        if isinstance(exif_ifd.get(_TAG_PIXEL_Y), int)
        else None,
    }
    has_exif = any(value is not None for value in exif_fields.values())

    gps: dict[str, Any] | None = None
    latitude = _gps_coordinate(
        gps_ifd.get(_TAG_GPS_LAT),
        positive="N",
        negative="S",
        ref=gps_ifd.get(_TAG_GPS_LAT_REF),
        maximum=90.0,
    )
    longitude = _gps_coordinate(
        gps_ifd.get(_TAG_GPS_LON),
        positive="E",
        negative="W",
        ref=gps_ifd.get(_TAG_GPS_LON_REF),
        maximum=180.0,
    )
    if latitude is not None and longitude is not None:
        altitude = _rational(gps_ifd.get(_TAG_GPS_ALT))
        alt_ref = gps_ifd.get(_TAG_GPS_ALT_REF)
        if altitude is not None and (alt_ref == 1 or alt_ref == [1]):
            altitude = -altitude
        stamp_date = _first_text(gps_ifd.get(_TAG_GPS_DATESTAMP))
        stamp_time_parts = _rationals(gps_ifd.get(_TAG_GPS_TIMESTAMP))
        stamp_time: str | None = None
        if len(stamp_time_parts) >= 3:
            stamp_time = (
                f"{int(stamp_time_parts[0]):02d}:{int(stamp_time_parts[1]):02d}:"
                f"{int(stamp_time_parts[2]):02d}"
            )
        gps = {
            "latitude": latitude,
            "longitude": longitude,
            "altitude_m": round(altitude, 2) if altitude is not None else None,
            "timestamp": " ".join(part for part in (stamp_date, stamp_time) if part) or None,
        }
    return (exif_fields if has_exif else None), gps, None


def _jpeg_info(data: bytes) -> tuple[str, int | None, int | None, bytes | None]:
    width: int | None = None
    height: int | None = None
    tiff: bytes | None = None
    cursor = 2
    max_segments = 4096
    segments = 0
    while cursor < len(data) and segments < max_segments:
        segments += 1
        if data[cursor] != 0xFF:
            cursor += 1
            continue
        while cursor < len(data) and data[cursor] == 0xFF:
            cursor += 1
        if cursor >= len(data):
            break
        marker = data[cursor]
        cursor += 1
        if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
            if marker == 0xD9:
                break
            continue
        if cursor + 2 > len(data):
            break
        segment_length = int.from_bytes(data[cursor : cursor + 2], "big")
        if segment_length < 2 or cursor + segment_length > len(data):
            break
        payload_start = cursor + 2
        if marker == 0xE1 and tiff is None:
            segment = data[payload_start : cursor + segment_length]
            if segment.startswith(b"Exif\x00\x00"):
                tiff = segment[6:]
        elif marker in _JPEG_SOF_MARKERS and width is None and segment_length >= 7:
            height = int.from_bytes(data[payload_start + 1 : payload_start + 3], "big")
            width = int.from_bytes(data[payload_start + 3 : payload_start + 5], "big")
        elif marker == 0xDA:
            break
        cursor += segment_length
    return "jpeg", width, height, tiff


def _png_info(data: bytes) -> tuple[str, int | None, int | None, bytes | None]:
    width = int.from_bytes(data[16:20], "big") if len(data) >= 24 else None
    height = int.from_bytes(data[20:24], "big") if len(data) >= 24 else None
    tiff: bytes | None = None
    cursor = 8
    chunks = 0
    while cursor + 12 <= len(data) and chunks < 4096:
        chunks += 1
        length = int.from_bytes(data[cursor : cursor + 4], "big")
        chunk_type = data[cursor + 4 : cursor + 8]
        payload_start = cursor + 8
        payload_end = payload_start + length
        if payload_end + 4 > len(data):
            break
        if chunk_type == b"eXIf" and tiff is None:
            tiff = data[payload_start:payload_end]
        if chunk_type == b"IEND":
            break
        cursor = payload_end + 4
    return "png", width, height, tiff


def _webp_info(data: bytes) -> tuple[str, int | None, int | None, bytes | None]:
    width: int | None = None
    height: int | None = None
    tiff: bytes | None = None
    cursor = 12
    chunks = 0
    while cursor + 8 <= len(data) and chunks < 1024:
        chunks += 1
        chunk_type = data[cursor : cursor + 4]
        length = int.from_bytes(data[cursor + 4 : cursor + 8], "little")
        payload_start = cursor + 8
        payload_end = payload_start + length
        if payload_end > len(data):
            break
        payload = data[payload_start:payload_end]
        if chunk_type == b"VP8X" and len(payload) >= 10:
            width = 1 + int.from_bytes(payload[4:7], "little")
            height = 1 + int.from_bytes(payload[7:10], "little")
        elif chunk_type == b"VP8 " and len(payload) >= 10 and width is None:
            if payload[3:6] == b"\x9d\x01\x2a":
                width = int.from_bytes(payload[6:8], "little") & 0x3FFF
                height = int.from_bytes(payload[8:10], "little") & 0x3FFF
        elif chunk_type == b"VP8L" and len(payload) >= 5 and width is None:
            bits = int.from_bytes(payload[1:5], "little")
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
        elif chunk_type == b"EXIF" and tiff is None:
            tiff = payload[6:] if payload.startswith(b"Exif\x00\x00") else payload
        cursor = payload_end + (length % 2)
    return "webp", width, height, tiff


def _tiff_dimensions(tiff: bytes) -> tuple[int | None, int | None]:
    if len(tiff) < 8:
        return None, None
    if tiff[:2] == b"II":
        endian: Endian = "little"
    elif tiff[:2] == b"MM":
        endian = "big"
    else:
        return None, None
    try:
        ifd = _read_ifd(tiff, _read_u32(tiff, 4, endian), endian)
    except (ValueError, IndexError):
        return None, None
    width = ifd.get(256)
    height = ifd.get(257)
    return (
        width if isinstance(width, int) and not isinstance(width, bool) else None,
        height if isinstance(height, int) and not isinstance(height, bool) else None,
    )


def _analyze_image(data: bytes) -> dict[str, Any]:
    if data.startswith(b"\xff\xd8"):
        image_format, width, height, tiff = _jpeg_info(data)
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        image_format, width, height, tiff = _png_info(data)
    elif data[:6] in {b"GIF87a", b"GIF89a"}:
        width = int.from_bytes(data[6:8], "little") if len(data) >= 10 else None
        height = int.from_bytes(data[8:10], "little") if len(data) >= 10 else None
        image_format, tiff = "gif", None
    elif data[:4] == b"RIFF" and len(data) >= 12 and data[8:12] == b"WEBP":
        image_format, width, height, tiff = _webp_info(data)
    elif data[:2] in {b"II", b"MM"} and len(data) >= 8:
        image_format = "tiff"
        width, height = _tiff_dimensions(data)
        tiff = data if width is not None or height is not None or len(data) >= 8 else None
    else:
        raise OsintToolError(
            "fetched content is not a supported image format (JPEG, PNG, GIF, WebP, TIFF)"
        )
    exif_data: dict[str, Any] | None = None
    gps: dict[str, Any] | None = None
    exif_error: str | None = None
    if tiff:
        exif_data, gps, exif_error = _parse_tiff_exif(tiff)
    return {
        "format": image_format,
        "width": width,
        "height": height,
        "exif": exif_data,
        "gps": gps,
        "exif_error": exif_error,
    }


def photo_metadata(
    image_url: str,
    *,
    client: httpx.Client | None = None,
    resolver: Callable[[str], list[str]] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_PHOTO_BYTES,
) -> dict[str, Any]:
    """Fetch a public image URL (bounded, no redirects) and extract metadata/EXIF/GPS."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if max_bytes <= 0:
        raise OsintToolError("max_bytes must be positive")
    limit = min(max_bytes, MAX_PHOTO_BYTES)
    raw_url, hostname = _validate_public_image_url(image_url)
    _check_public_dns(hostname, resolver=resolver, timeout=timeout)

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "image/*,application/octet-stream;q=0.5,*/*;q=0.1",
        "Accept-Encoding": "identity",
    }
    status = 0
    content_type = ""
    body = bytearray()
    started = time.monotonic()

    def validator(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            validate_allowed_port(port, allowed_ports=_ALLOWED_PORTS, field="image_url")
        except ValueError as exc:
            raise OsintToolError(str(exc)) from exc
        return _resolve_public_addresses(host, resolver=resolver, timeout=timeout)

    with _photo_http_scope(client, timeout, validator) as http:
        try:
            with http.stream(
                "GET",
                raw_url,
                headers=headers,
                timeout=timeout,
                follow_redirects=False,
            ) as response:
                status = response.status_code
                content_type = (
                    response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                )
                content_encoding = response.headers.get("content-encoding", "").strip().lower()
                if content_encoding and content_encoding != "identity":
                    raise OsintToolError("compressed image responses are not allowed")
                if 300 <= status < 400:
                    location = response.headers.get("location")
                    target = _short(location, 120) if location else "redirect"
                    raise OsintToolError(
                        f"image_url returned HTTP {status} redirect ({target}); redirects are "
                        "not followed for SSRF safety; provide the final public image URL"
                    )
                if status != 200:
                    error_chunks: list[bytes] = []
                    error_total = 0
                    for chunk in response.iter_bytes():
                        if not chunk:
                            continue
                        error_chunks.append(chunk)
                        error_total += len(chunk)
                        if error_total >= 2048:
                            break
                    raise OsintToolError(
                        _status_error("Image fetch", status, b"".join(error_chunks), None)
                    )
                if content_type and not (
                    content_type.startswith("image/")
                    or content_type in {"application/octet-stream", "binary/octet-stream"}
                ):
                    raise OsintToolError(
                        f"URL did not return an image (content-type: {content_type})"
                    )
                declared_length = response.headers.get("content-length")
                if declared_length and declared_length.isdigit() and int(declared_length) > limit:
                    raise OsintToolError(f"image response exceeded {limit} byte limit")
                for chunk in response.iter_bytes():
                    if not chunk:
                        continue
                    if time.monotonic() - started > timeout:
                        raise OsintToolError(f"image fetch timed out after {timeout:g}s")
                    body.extend(chunk)
                    if len(body) > limit:
                        raise OsintToolError(f"image response exceeded {limit} byte limit")
        except OsintToolError:
            raise
        except httpx.HTTPError as exc:
            raise OsintToolError(
                f"image fetch failed: {_short(str(exc), 240) or type(exc).__name__}"
            ) from exc
    raw_body = bytes(body)
    if not raw_body:
        raise OsintToolError("image fetch returned an empty response")
    info = _analyze_image(raw_body)
    return {
        "source": "photo_metadata",
        "found": True,
        "image_url": raw_url,
        "status_code": status,
        "content_type": content_type or None,
        "format": info["format"],
        "width": info["width"],
        "height": info["height"],
        "size_bytes": len(raw_body),
        "sha256": hashlib.sha256(raw_body).hexdigest(),
        "exif": info["exif"],
        "gps": info["gps"],
        "exif_error": info["exif_error"],
        "truncated": False,
    }
