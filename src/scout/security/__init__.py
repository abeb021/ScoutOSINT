"""Security helpers for the Scout runtime."""

from .safe_xml import SafeXMLError, parse_xml_bytes
from .url_safety import (
    DANGEROUS_EXTENSIONS,
    DEFAULT_TRUSTED_DOMAINS,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    UrlAssessment,
    assess_tool_call_risk,
    assess_url,
    extract_urls_from_arguments,
    trusted_domains_from_env,
)

__all__ = [
    "DANGEROUS_EXTENSIONS",
    "DEFAULT_TRUSTED_DOMAINS",
    "SHORTENER_DOMAINS",
    "SUSPICIOUS_TLDS",
    "SafeXMLError",
    "UrlAssessment",
    "assess_tool_call_risk",
    "assess_url",
    "extract_urls_from_arguments",
    "parse_xml_bytes",
    "trusted_domains_from_env",
]
