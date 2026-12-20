"""Passive email-identity lookups: Gravatar profiles and keys.openpgp.org."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from .errors import IntelToolError
from .http import parse_error_hint, parse_json_body, request_bytes
from .validation import (
    DEFAULT_TIMEOUT,
    USER_AGENT,
    bounded_text,
    collapse,
    normalize_email,
    validate_public_url,
)

GRAVATAR_PROFILE_URL = "https://www.gravatar.com"
GRAVATAR_PROFILE_PAGE = "https://gravatar.com"
KEYS_OPENPGP_URL = "https://keys.openpgp.org"
KEYS_OPENPGP_BY_EMAIL = "https://keys.openpgp.org/vks/v1/by-email"
MAX_AVATAR_BYTES = 512 * 1024
MAX_PROFILE_URLS = 10
MAX_PROFILE_ACCOUNTS = 20
MAX_PGP_BYTES = 2_000_000
MAX_PGP_USER_IDS = 20
MAX_USER_ID_CHARS = 256
MAX_PGP_PACKETS = 128

_PGP_ALGORITHMS: dict[int, str] = {
    1: "RSA (Encrypt or Sign)",
    2: "RSA Encrypt-Only",
    3: "RSA Sign-Only",
    16: "ElGamal Encrypt-Only",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    20: "ElGamal",
    21: "Diffie-Hellman",
    22: "EdDSA",
    25: "X25519",
    26: "X448",
    27: "Ed25519",
    28: "Ed448",
}
_UID_EMAIL_RE = re.compile(r"<([^<>@\s]+@[^<>@\s]+)>")
_UID_NAME_RE = re.compile(r"^([^<>]+?)\s*<[^<>]+>$")


def _bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    return None


def _normalize_gravatar_url(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        validated, _ = validate_public_url(value, field="profile URL")
    except IntelToolError:
        return None
    return validated[:2048]


def _normalize_gravatar_urls(value: Any) -> list[dict[str, str]]:
    urls: list[dict[str, str]] = []
    if not isinstance(value, list):
        return urls
    for raw in value[:MAX_PROFILE_URLS]:
        if isinstance(raw, str):
            text = bounded_text(raw, 2048)
            if text is not None:
                urls.append({"title": None or "", "value": text})
            continue
        if not isinstance(raw, dict):
            continue
        title = bounded_text(raw.get("title") or raw.get("label"), 120) or ""
        url_value = raw.get("value") or raw.get("url")
        text = bounded_text(url_value, 2048)
        if text is not None:
            urls.append({"title": title, "value": text})
    return urls


def _normalize_account(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    provider = bounded_text(
        raw.get("shortname") or raw.get("service") or raw.get("name") or raw.get("domain"), 80
    )
    username = bounded_text(raw.get("username") or raw.get("display"), 120)
    url_value = bounded_text(raw.get("url"), 2048)
    verified = _bool_or_none(raw.get("verified") if "verified" in raw else raw.get("isVerified"))
    if not any((provider, username, url_value)):
        return None
    return {
        "provider": provider,
        "username": username,
        "url": url_value,
        "verified": verified,
    }


def _normalize_accounts(value: Any) -> list[dict[str, Any]]:
    accounts: list[dict[str, Any]] = []
    if not isinstance(value, list):
        return accounts
    for raw in value[:MAX_PROFILE_ACCOUNTS]:
        account = _normalize_account(raw)
        if account is not None:
            accounts.append(account)
    return accounts


def _extract_gravatar_profile(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    entry: dict[str, Any] | None = None
    entries = payload.get("entry")
    if isinstance(entries, list):
        for item in entries:
            if isinstance(item, dict):
                entry = item
                break
    else:
        entry = payload
    if entry is None:
        return None

    display_name = bounded_text(
        entry.get("displayName") or entry.get("display_name") or entry.get("name"), 200
    )
    about = bounded_text(
        entry.get("aboutMe")
        or entry.get("about_me")
        or entry.get("about")
        or entry.get("description"),
        500,
    )
    location = bounded_text(
        entry.get("currentLocation") or entry.get("current_location") or entry.get("location"),
        200,
    )
    profile_url = _normalize_gravatar_url(
        entry.get("profileUrl") or entry.get("profile_url") or entry.get("url")
    )
    urls = _normalize_gravatar_urls(entry.get("urls"))
    accounts = _normalize_accounts(entry.get("accounts"))
    extra_verified = _normalize_accounts(entry.get("verifiedAccounts"))
    for account in extra_verified:
        if account["verified"] is None:
            account["verified"] = True
        match = next(
            (
                existing
                for existing in accounts
                if existing["provider"] == account["provider"]
                and existing["username"] == account["username"]
                and (
                    existing["url"] == account["url"]
                    or account["url"] is None
                    or existing["url"] is None
                )
            ),
            None,
        )
        if match is not None:
            match["verified"] = True
        elif len(accounts) < MAX_PROFILE_ACCOUNTS:
            accounts.append(account)
    verified_accounts = [account for account in accounts if account.get("verified") is True][
        :MAX_PROFILE_ACCOUNTS
    ]
    if not any((display_name, about, location, profile_url, urls, accounts)):
        return None
    return {
        "display_name": display_name,
        "about": about,
        "location": location,
        "profile_url": profile_url,
        "urls": urls,
        "accounts": accounts,
        "verified_accounts": verified_accounts,
    }


def gravatar_lookup(
    email: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Check Gravatar profile/avatar presence using a locally hashed email."""

    normalized_email = normalize_email(email)
    digest = hashlib.md5(normalized_email.encode("utf-8"), usedforsecurity=False).hexdigest()
    profile_api_url = f"{GRAVATAR_PROFILE_URL}/{digest}.json"
    avatar_url = f"{GRAVATAR_PROFILE_URL}/avatar/{digest}?d=404&s=256"

    status, _headers, body = request_bytes(
        client,
        "GET",
        profile_api_url,
        provider="Gravatar",
        timeout=timeout,
        headers={"Accept": "application/json"},
    )
    profile: dict[str, Any] | None = None
    has_profile = False
    notes: list[str] = [
        "Only the MD5 hash of the trimmed, lower-cased email was sent to Gravatar; "
        "the plaintext address was not included in the request."
    ]
    if status == 404:
        has_profile = False
    elif status == 429:
        raise IntelToolError("Gravatar rate limit exceeded (HTTP 429); retry later")
    elif status != 200:
        hint = parse_error_hint(body)
        suffix = f": {hint}" if hint else ""
        raise IntelToolError(f"Gravatar returned HTTP {status}{suffix}")
    else:
        payload = parse_json_body(body, provider="Gravatar")
        profile = _extract_gravatar_profile(payload)
        has_profile = profile is not None

    has_avatar: bool | None = False
    avatar_content_type: str | None = None
    avatar_bytes = 0
    try:
        avatar_status, avatar_headers, avatar_body = request_bytes(
            client,
            "GET",
            avatar_url,
            provider="Gravatar",
            timeout=timeout,
            max_bytes=MAX_AVATAR_BYTES,
            headers={"Accept": "image/*"},
        )
    except IntelToolError as exc:
        has_avatar = None
        notes.append(f"Avatar check failed: {exc}")
    else:
        avatar_content_type = bounded_text(avatar_headers.get("content-type"), 120)
        if avatar_status == 200 and avatar_body:
            looks_image = avatar_content_type is None or avatar_content_type.lower().startswith(
                "image/"
            )
            has_avatar = bool(looks_image)
            avatar_bytes = len(avatar_body)
            if not looks_image:
                notes.append("Gravatar avatar endpoint returned a non-image content type.")
        elif avatar_status == 404:
            has_avatar = False
        elif avatar_status == 429:
            has_avatar = None
            notes.append("Gravatar avatar check was rate limited (HTTP 429).")
        else:
            has_avatar = None
            notes.append(f"Gravatar avatar check returned HTTP {avatar_status}.")

    profile_url = (
        profile["profile_url"]
        if profile and profile.get("profile_url")
        else (f"{GRAVATAR_PROFILE_PAGE}/{digest}" if has_profile else None)
    )
    result: dict[str, Any] = {
        "source": "gravatar",
        "email_md5": digest,
        "email_was_hashed_locally": True,
        "has_profile": has_profile,
        "has_avatar": has_avatar,
        "display_name": profile.get("display_name") if profile else None,
        "about": profile.get("about") if profile else None,
        "location": profile.get("location") if profile else None,
        "profile_url": profile_url,
        "urls": profile.get("urls", []) if profile else [],
        "accounts": profile.get("accounts", []) if profile else [],
        "verified_accounts": profile.get("verified_accounts", []) if profile else [],
        "avatar_url": avatar_url,
        "avatar_content_type": avatar_content_type,
        "avatar_bytes": avatar_bytes,
        "profile": profile,
        "error": None,
        "notes": notes,
    }
    return result


# ---------------------------------------------------------------- PGP parsing


def _read_old_length(data: bytes, offset: int, length_type: int) -> tuple[int, int] | None:
    if length_type == 0:
        if offset + 1 > len(data):
            return None
        return data[offset], offset + 1
    if length_type == 1:
        if offset + 2 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if length_type == 2:
        if offset + 4 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    return len(data) - offset, offset


def _read_new_length(data: bytes, offset: int) -> tuple[int, int] | None:
    if offset >= len(data):
        return None
    first = data[offset]
    offset += 1
    if first < 192:
        return first, offset
    if first < 224:
        if offset >= len(data):
            return None
        length = ((first - 192) << 8) + data[offset] + 192
        return length, offset + 1
    if first == 255:
        if offset + 4 > len(data):
            return None
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    # Partial body length: consume chunks until a non-partial header is found.
    chunks: list[bytes] = []
    current = first
    cursor = offset
    total = 0
    while True:
        if current >= 224 and current != 255:
            chunk_len = 1 << (current & 0x1F)
            if cursor + chunk_len > len(data):
                return None
            chunks.append(data[cursor : cursor + chunk_len])
            cursor += chunk_len
            total += chunk_len
        elif current < 192:
            if cursor + current > len(data):
                return None
            chunks.append(data[cursor : cursor + current])
            cursor += current
            total += current
            break
        elif current < 224:
            if cursor >= len(data):
                return None
            length = ((current - 192) << 8) + data[cursor] + 192
            cursor += 1
            if cursor + length > len(data):
                return None
            chunks.append(data[cursor : cursor + length])
            cursor += length
            total += length
            break
        else:
            if cursor + 4 > len(data):
                return None
            length = int.from_bytes(data[cursor : cursor + 4], "big")
            cursor += 4
            if cursor + length > len(data):
                return None
            chunks.append(data[cursor : cursor + length])
            cursor += length
            total += length
            break
        if cursor >= len(data):
            return None
        current = data[cursor]
        cursor += 1
    if total <= 0:
        return None
    return total, cursor


def _iter_packets(data: bytes) -> list[tuple[int, bytes]]:
    packets: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data) and len(packets) < MAX_PGP_PACKETS:
        header = data[offset]
        offset += 1
        if not header & 0x80:
            break
        if header & 0x40:
            tag = header & 0x3F
            length_info = _read_new_length(data, offset)
            if length_info is None:
                break
            length, offset = length_info
        else:
            tag = (header >> 2) & 0x0F
            length_type = header & 0x03
            length_info = _read_old_length(data, offset, length_type)
            if length_info is None:
                break
            length, offset = length_info
        if length < 0 or offset + length > len(data):
            break
        packets.append((tag, data[offset : offset + length]))
        offset += length
    return packets


def _parse_armor(text: str) -> tuple[str | None, bytes] | None:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    begin_index: int | None = None
    begin_line: str | None = None
    end_index: int | None = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if begin_index is None and stripped == "-----BEGIN PGP PUBLIC KEY BLOCK-----":
            begin_index = index
            begin_line = stripped
        elif begin_index is not None and stripped == "-----END PGP PUBLIC KEY BLOCK-----":
            end_index = index
            break
    if begin_index is None:
        return None
    if end_index is None:
        end_index = len(lines)
    cursor = begin_index + 1
    while cursor < end_index and ":" in lines[cursor]:
        cursor += 1
    while cursor < end_index and not lines[cursor].strip():
        cursor += 1
    encoded_lines: list[str] = []
    for line in lines[cursor:end_index]:
        stripped = line.strip()
        if not stripped or stripped.startswith("="):
            continue
        encoded_lines.append(stripped)
    if not encoded_lines:
        return begin_line, b""
    try:
        decoded = base64.b64decode("".join(encoded_lines), validate=False)
    except (binascii.Error, ValueError):
        return begin_line, b""
    return begin_line, decoded


def _parse_primary_key(packets: list[tuple[int, bytes]]) -> dict[str, Any]:
    fingerprint: str | None = None
    key_id: str | None = None
    created_at: str | None = None
    algorithm: str | None = None
    algorithm_id: int | None = None
    for tag, body in packets:
        if tag != 6 or len(body) < 6:
            continue
        version = body[0]
        if version in {4}:
            created_raw = int.from_bytes(body[1:5], "big")
            algorithm_id = body[5]
            digest = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
            fingerprint = digest
            key_id = digest[-16:]
        elif version in {5, 6}:
            created_raw = int.from_bytes(body[1:5], "big")
            algorithm_id = body[5]
            digest = (
                hashlib.sha256(b"\x9a" + len(body).to_bytes(4, "big") + body).hexdigest().upper()
            )
            fingerprint = digest
            key_id = digest[:16]
        else:
            created_raw = int.from_bytes(body[1:5], "big") if len(body) >= 5 else 0
            if version == 3 and len(body) >= 8:
                algorithm_id = body[7]
            else:
                algorithm_id = None
        if algorithm_id is not None:
            algorithm = _PGP_ALGORITHMS.get(algorithm_id, f"algorithm-{algorithm_id}")
        if created_raw:
            try:
                created_at = datetime.fromtimestamp(created_raw, tz=UTC).isoformat()
            except (OverflowError, OSError, ValueError):
                created_at = None
        break
    return {
        "fingerprint": fingerprint,
        "key_id": key_id,
        "created_at": created_at,
        "algorithm": algorithm,
        "algorithm_id": algorithm_id,
    }


def _parse_user_ids(packets: list[tuple[int, bytes]]) -> tuple[list[str], list[str], list[str]]:
    user_ids: list[str] = []
    names: list[str] = []
    emails: list[str] = []
    for tag, body in packets:
        if tag != 13:
            continue
        decoded = body.decode("utf-8", "replace")
        text = bounded_text(decoded, MAX_USER_ID_CHARS)
        if text is None:
            continue
        if text not in user_ids:
            user_ids.append(text)
        match = _UID_EMAIL_RE.search(text)
        if match:
            email = match.group(1).strip().lower()
            if email and email not in emails:
                emails.append(email)
        name_match = _UID_NAME_RE.match(text)
        if name_match:
            name = collapse(name_match.group(1))
            if name and name not in names:
                names.append(name)
        if len(user_ids) >= MAX_PGP_USER_IDS:
            break
    return user_ids, names, emails


def pgp_key_lookup(
    email: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up a verified email's public OpenPGP key via keys.openpgp.org (passive)."""

    normalized_email = normalize_email(email)
    url = f"{KEYS_OPENPGP_BY_EMAIL}/{quote(normalized_email, safe='')}"
    status, headers, body = request_bytes(
        client,
        "GET",
        url,
        provider="keys.openpgp.org",
        timeout=timeout,
        max_bytes=MAX_PGP_BYTES,
        headers={"Accept": "application/pgp-keys, text/plain"},
        secrets=(),
    )
    if status == 404:
        return {
            "source": "keys.openpgp.org",
            "email": normalized_email,
            "found": False,
            "url": url,
            "status_code": 404,
            "key_bytes": 0,
            "decoded_key_bytes": None,
            "armored_header": None,
            "key_fingerprint": None,
            "fingerprint": None,
            "key_id": None,
            "created_at": None,
            "algorithm": None,
            "algorithm_id": None,
            "user_ids": [],
            "user_id_names": [],
            "user_id_emails": [],
            "error": None,
            "notes": [
                "No public key is published for this address on keys.openpgp.org; "
                "keys.openpgp.org only publishes UIDs whose owner verified the email."
            ],
        }
    if status == 429:
        raise IntelToolError("keys.openpgp.org rate limit exceeded (HTTP 429); retry later")
    if status != 200:
        hint = parse_error_hint(body)
        suffix = f": {hint}" if hint else ""
        raise IntelToolError(f"keys.openpgp.org returned HTTP {status}{suffix}")

    notes = [
        "keys.openpgp.org serves only self-published keys with owner-verified email UIDs; "
        "the key is included by reference, not downloaded for trust decisions."
    ]
    armored_header: str | None = None
    decoded: bytes | None = None
    if not body:
        raise IntelToolError("keys.openpgp.org returned an empty key response")
    text = body.decode("utf-8", "replace")
    armor = _parse_armor(text)
    if armor is not None:
        armored_header, decoded = armor
        if not decoded:
            notes.append("The ASCII-armored key block could not be base64-decoded.")
    elif body[:1] and (body[0] & 0x80):
        decoded = body
        armored_header = None
        notes.append("keys.openpgp.org returned binary OpenPGP packets rather than armor.")
    else:
        notes.append("keys.openpgp.org response was not a recognized OpenPGP key block.")

    fingerprint: str | None = None
    key_id: str | None = None
    created_at: str | None = None
    algorithm: str | None = None
    algorithm_id: int | None = None
    user_ids: list[str] = []
    names: list[str] = []
    emails: list[str] = []
    if decoded:
        packets = _iter_packets(decoded)
        if not packets:
            notes.append("No parseable OpenPGP packets were found in the key response.")
        else:
            primary = _parse_primary_key(packets)
            fingerprint = primary["fingerprint"]
            key_id = primary["key_id"]
            created_at = primary["created_at"]
            algorithm = primary["algorithm"]
            algorithm_id = primary["algorithm_id"]
            user_ids, names, emails = _parse_user_ids(packets)
            if fingerprint is None:
                notes.append(
                    "OpenPGP key was present but its primary key packet version could not "
                    "be fingerprinted."
                )

    content_type = bounded_text(headers.get("content-type"), 120)
    return {
        "source": "keys.openpgp.org",
        "email": normalized_email,
        "found": True,
        "url": url,
        "status_code": status,
        "content_type": content_type,
        "key_bytes": len(body),
        "decoded_key_bytes": len(decoded) if decoded is not None else None,
        "armored_header": armored_header,
        "key_fingerprint": fingerprint,
        "fingerprint": fingerprint,
        "key_id": key_id,
        "created_at": created_at,
        "algorithm": algorithm,
        "algorithm_id": algorithm_id,
        "user_ids": user_ids,
        "user_id_names": names,
        "user_id_emails": emails,
        "error": None,
        "notes": notes,
    }


__all__ = [
    "GRAVATAR_PROFILE_PAGE",
    "GRAVATAR_PROFILE_URL",
    "KEYS_OPENPGP_BY_EMAIL",
    "KEYS_OPENPGP_URL",
    "USER_AGENT",
    "gravatar_lookup",
    "pgp_key_lookup",
]
