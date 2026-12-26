"""Security helpers for the Scout runtime."""

from .safe_xml import SafeXMLError, parse_xml_bytes
from .url_safety import (
    DANGEROUS_EXTENSIONS,
    DEFAULT_ALLOWED_PORTS,
    DEFAULT_TRUSTED_DOMAINS,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    UrlAssessment,
    assess_tool_call_risk,
    assess_url,
    extract_urls_from_arguments,
    normalize_allowed_ports,
    provider_connection_validator,
    trusted_domains_from_env,
    validate_allowed_port,
    validate_provider_base_url,
    validate_url_port,
)

__all__ = [
    "DANGEROUS_EXTENSIONS",
    "DEFAULT_ALLOWED_PORTS",
    "DEFAULT_TRUSTED_DOMAINS",
    "SHORTENER_DOMAINS",
    "SUSPICIOUS_TLDS",
    "SafeXMLError",
    "UrlAssessment",
    "assess_tool_call_risk",
    "assess_url",
    "extract_urls_from_arguments",
    "normalize_allowed_ports",
    "parse_xml_bytes",
    "provider_connection_validator",
    "trusted_domains_from_env",
    "validate_allowed_port",
    "validate_provider_base_url",
    "validate_url_port",
]
