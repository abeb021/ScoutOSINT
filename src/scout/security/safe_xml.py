"""Bounded, entity-free XML parsing for untrusted public feeds.

Input bytes are decoded using an explicit, allowlisted encoding detected from
BOMs, UTF-16/UTF-32 byte patterns, or the XML declaration.  DTD/entity
declarations are rejected both during a decoded-text scan and at the expat
parser layer (``StartDoctypeDeclHandler``/``EntityDeclHandler``/etc.), so
encoding tricks cannot hide declarations from the parser.
"""

from __future__ import annotations

import codecs
import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from typing import Any

DEFAULT_MAX_XML_BYTES = 2_000_000
DEFAULT_MAX_XML_ELEMENTS = 10_000

_DECLARATION_RE = re.compile(
    r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b",
    re.IGNORECASE,
)
_XML_ENCODING_RE = re.compile(
    rb"<\?xml\b[^>]*\bencoding\s*=\s*[\"']([A-Za-z0-9._-]+)[\"']",
    re.IGNORECASE,
)
_DECLARED_ENCODING_RE = re.compile(
    r"^\ufeff?\s*<\?xml\b[^>]*\bencoding\s*=\s*[\"']([A-Za-z0-9._-]+)[\"']",
    re.IGNORECASE,
)
_ALLOWED_CODECS: frozenset[str] = frozenset(
    {
        "utf-8",
        "utf-8-sig",
        "utf-16",
        "utf-16-le",
        "utf-16-be",
        "utf-32",
        "utf-32-le",
        "utf-32-be",
        "ascii",
        "iso8859-1",
        "cp1252",
    }
)


class SafeXMLError(ValueError):
    """Raised when XML input is too large, too complex, or unsafe to parse."""


def _canonical_codec(name: str) -> str:
    try:
        info = codecs.lookup(name)
    except LookupError as exc:
        raise SafeXMLError(f"unsupported XML encoding: {name}") from exc
    canonical = info.name.lower()
    if canonical not in _ALLOWED_CODECS:
        raise SafeXMLError(f"unsupported XML encoding: {name}")
    return canonical


def _encoding_family(codec_name: str) -> str:
    if codec_name.startswith("utf-16"):
        return "utf-16"
    if codec_name.startswith("utf-32"):
        return "utf-32"
    if codec_name in {"utf-8", "utf-8-sig", "ascii"}:
        return "utf-8"
    return codec_name


def _detect_encoding(payload: bytes) -> str:
    """Detect an allowlisted XML encoding from BOM, NUL patterns, or declaration."""

    if payload.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if payload.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if payload.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if payload.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if payload.startswith(b"\xff\xfe"):
        return "utf-16-le"

    if len(payload) >= 4:
        if payload[:4] == b"\x00\x00\x00<":
            return "utf-32-be"
        if payload[:4] == b"<\x00\x00\x00":
            return "utf-32-le"
    if payload[:2] == b"\x00<":
        return "utf-16-be"
    if payload[:2] == b"<\x00":
        return "utf-16-le"

    match = _XML_ENCODING_RE.match(payload[:512])
    if match is not None:
        declared_raw = match.group(1).decode("ascii", errors="replace")
        declared = _canonical_codec(declared_raw)
        if _encoding_family(declared) != "utf-8":
            # ASCII-readable XML declaration bytes cannot be UTF-16/UTF-32.
            raise SafeXMLError(
                f"XML encoding declaration does not match byte encoding: {declared_raw}"
            )
        return declared
    return "utf-8"


def _check_declared_encoding(text: str, detected: str) -> None:
    match = _DECLARED_ENCODING_RE.match(text[:512])
    if match is None:
        return
    declared_raw = match.group(1)
    declared = _canonical_codec(declared_raw)
    if _encoding_family(declared) != _encoding_family(detected):
        raise SafeXMLError(f"XML encoding declaration does not match byte encoding: {declared_raw}")
    if detected in {"utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"}:
        if declared not in {_encoding_family(detected), detected}:
            raise SafeXMLError(
                f"XML encoding declaration does not match byte encoding: {declared_raw}"
            )


def _decode_xml(payload: bytes) -> str:
    detected = _detect_encoding(payload)
    try:
        text = payload.decode(detected)
    except (UnicodeDecodeError, LookupError) as exc:
        raise SafeXMLError(f"invalid XML encoding: {exc}") from exc
    if text.startswith("\ufeff"):
        text = text[1:]
    _check_declared_encoding(text, detected)
    return text


def _qualified_name(name: str) -> str:
    if "}" in name:
        namespace, local = name.rsplit("}", 1)
        return f"{{{namespace}}}{local}"
    return name


def _reject_declaration(kind: str) -> Any:
    def handler(*_args: Any, **_kwargs: Any) -> None:
        raise SafeXMLError(f"unsafe XML declaration rejected: {kind}")

    return handler


def _parse_expat(text: str, *, max_elements: int) -> ET.Element:
    """Build an ElementTree using expat handlers that forbid DTD/entities."""

    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _reject_declaration("DOCTYPE")
    parser.EntityDeclHandler = _reject_declaration("ENTITY")
    parser.UnparsedEntityDeclHandler = _reject_declaration("ENTITY")
    parser.ElementDeclHandler = _reject_declaration("ELEMENT")
    parser.AttlistDeclHandler = _reject_declaration("ATTLIST")
    parser.ExternalEntityRefHandler = _reject_declaration("ENTITY")
    parser.SkippedEntityHandler = _reject_declaration("ENTITY")

    root: ET.Element | None = None
    stack: list[ET.Element] = []
    elements = 0

    def start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal root, elements
        elements += 1
        if elements > max_elements:
            raise SafeXMLError(f"XML exceeds maximum element count of {max_elements}")
        element = ET.Element(
            _qualified_name(name),
            {_qualified_name(key): value for key, value in attrs.items()},
        )
        if stack:
            stack[-1].append(element)
        else:
            root = element
        stack.append(element)

    def end_element(_name: str) -> None:
        if stack:
            stack.pop()

    def character_data(data: str) -> None:
        if not stack:
            return
        current = stack[-1]
        if len(current):
            last = current[-1]
            last.tail = (last.tail or "") + data
        else:
            current.text = (current.text or "") + data

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = character_data
    try:
        parser.Parse(text, True)
    except SafeXMLError:
        raise
    except expat.ExpatError as exc:
        raise SafeXMLError(f"invalid XML: {exc}") from exc
    if root is None:
        raise SafeXMLError("invalid XML: no root element")
    return root


def parse_xml_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_elements: int = DEFAULT_MAX_XML_ELEMENTS,
) -> ET.Element:
    """Parse XML bytes with size, element, and declaration safeguards.

    Encoding is detected safely from BOM/NUL patterns/declaration and decoded
    before searching for DTD/entity declarations; expat also rejects DTD and
    entity declarations through parser handlers, so billion-laughs expansion
    and external-entity tricks never reach tree construction.
    """

    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if max_elements <= 0:
        raise ValueError("max_elements must be positive")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("XML input must be bytes")
    payload = bytes(data)
    if len(payload) > max_bytes:
        raise SafeXMLError(f"XML exceeds maximum size of {max_bytes} bytes")
    text = _decode_xml(payload)
    declaration = _DECLARATION_RE.search(text)
    if declaration is not None:
        raise SafeXMLError(f"unsafe XML declaration rejected: {declaration.group(1).upper()}")
    return _parse_expat(text, max_elements=max_elements)
