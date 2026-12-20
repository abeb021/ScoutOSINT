"""Bounded, entity-free XML parsing for untrusted public feeds."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

DEFAULT_MAX_XML_BYTES = 2_000_000
DEFAULT_MAX_XML_ELEMENTS = 10_000

_DECLARATION_RE = re.compile(
    rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b",
    re.IGNORECASE,
)


class SafeXMLError(ValueError):
    """Raised when XML input is too large, too complex, or unsafe to parse."""


def parse_xml_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_elements: int = DEFAULT_MAX_XML_ELEMENTS,
) -> ET.Element:
    """Parse XML bytes with size, element, and declaration safeguards.

    DTD and entity declarations are rejected before the parser sees them so
    billion-laughs expansion and external-entity tricks never reach expat.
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
    declaration = _DECLARATION_RE.search(payload)
    if declaration is not None:
        keyword = declaration.group(0).decode("ascii", errors="replace").strip("<! \t\r\n")
        raise SafeXMLError(f"unsafe XML declaration rejected: {keyword.upper()}")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise SafeXMLError(f"invalid XML: {exc}") from exc
    for index, _ in enumerate(root.iter(), start=1):
        if index > max_elements:
            raise SafeXMLError(f"XML exceeds maximum element count of {max_elements}")
    return root
