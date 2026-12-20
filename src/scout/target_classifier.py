"""Deterministic target classification for OSINT selectors.

Precedence is email -> E.164 phone -> EVM address -> ENS name -> URL/domain ->
username -> person/company/topic heuristics.  Ambiguous inputs include a
ranked list of candidates; an operator override always wins with confidence
1.0.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from pydantic import Field

from .domain.base import NonEmptyStr, ScoutModel
from .domain.research_map import safe_http_url
from .identity_signals import name_rarity, tokenize_name

_EMAIL_LOCAL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EVM_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_E164_RE = re.compile(r"^\+[1-9]\d{1,14}$")
_USERNAME_RE = re.compile(r"^@?[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")

_COMPANY_SUFFIX_TOKENS: frozenset[str] = frozenset(
    {
        "inc",
        "incorporated",
        "llc",
        "ltd",
        "limited",
        "corp",
        "corporation",
        "company",
        "co",
        "gmbh",
        "ag",
        "sa",
        "sarl",
        "plc",
        "holdings",
        "holding",
        "group",
        "partners",
        "bank",
        "ventures",
        "capital",
        "labs",
        "laboratories",
        "technologies",
        "technology",
        "solutions",
        "systems",
        "industries",
        "enterprises",
        "foundation",
        "association",
        "institute",
        "university",
        "trading",
        "services",
        "logistics",
        "consulting",
        "studios",
        "media",
        "motors",
        "airways",
        "pharma",
        "energy",
        "realty",
        "properties",
        "trust",
        "fund",
    }
)

_OVERRIDE_ALIASES: dict[str, str] = {
    "handle": "username",
    "organization": "company",
    "org": "company",
    "wallet": "evm_address",
    "ens_name": "ens",
    "evm": "evm_address",
}


class TargetCandidate(ScoutModel):
    type: NonEmptyStr
    confidence: float = Field(ge=0.0, le=1.0)
    subtype: NonEmptyStr | None = None
    normalized: NonEmptyStr | None = None
    explanation: str = ""


class TargetClassification(ScoutModel):
    value: NonEmptyStr
    type: NonEmptyStr
    confidence: float = Field(ge=0.0, le=1.0)
    subtype: NonEmptyStr | None = None
    normalized: NonEmptyStr | None = None
    candidates: list[TargetCandidate] = Field(default_factory=list)
    override: bool = False
    explanation: str = ""

    @property
    def ranked_candidates(self) -> list[TargetCandidate]:
        return self.candidates

    @property
    def input(self) -> str:
        return self.value


def normalize_domain(value: str) -> str | None:
    """Normalize/canonicalize a DNS domain (IDN converted to punycode)."""

    cleaned = value.strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253:
        return None
    if any(ch.isspace() for ch in cleaned):
        return None
    if any(ord(ch) > 127 for ch in cleaned):
        try:
            ascii_domain = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    else:
        ascii_domain = cleaned
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            return None
    tld = labels[-1]
    if len(tld) < 2 or not (tld.isalpha() or tld.startswith("xn--")):
        return None
    return ascii_domain


def _parse_email(value: str) -> tuple[str, str] | None:
    stripped = value.strip()
    if stripped.count("@") != 1 or any(ch.isspace() for ch in stripped):
        return None
    local, domain_part = stripped.split("@", 1)
    if not local or len(local) > 64:
        return None
    local_lower = local.lower()
    if (
        not _EMAIL_LOCAL_RE.fullmatch(local_lower)
        or local_lower.startswith(".")
        or local_lower.endswith(".")
        or ".." in local_lower
    ):
        return None
    domain = normalize_domain(domain_part)
    if domain is None:
        return None
    return f"{local_lower}@{domain}", domain


def _parse_phone(value: str) -> str | None:
    stripped = value.strip()
    if stripped.lower().startswith("tel:"):
        stripped = stripped[4:].strip()
    if not stripped.startswith("+"):
        return None
    compact = re.sub(r"[\s().\-]", "", stripped)
    if not _E164_RE.fullmatch(compact):
        return None
    return compact


def _parse_evm(value: str) -> str | None:
    stripped = value.strip()
    if not _EVM_RE.fullmatch(stripped):
        return None
    return stripped.lower()


def _parse_ens(value: str) -> str | None:
    stripped = value.strip().rstrip(".").lower()
    if not stripped.endswith(".eth"):
        return None
    labels = stripped.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            return None
    return stripped


def _parse_url(value: str) -> str | None:
    stripped = value.strip()
    if "://" not in stripped:
        return None
    try:
        cleaned = safe_http_url(stripped)
    except ValueError:
        return None
    if cleaned is None:
        return None
    parts = urlsplit(cleaned)
    host = parts.hostname or ""
    if normalize_domain(host) is None:
        return None
    return cleaned


def _username_match(value: str) -> str | None:
    stripped = value.strip()
    if not _USERNAME_RE.fullmatch(stripped):
        return None
    handle = stripped.lstrip("@").lower()
    if not handle or not any(ch.isalnum() for ch in handle):
        return None
    return handle


def _heuristic_candidates(value: str) -> tuple[str, float, list[TargetCandidate]]:
    tokens = tokenize_name(value)
    raw_tokens = [token for token in re.split(r"\s+", value.strip()) if token]
    alpha_tokens = [token for token in raw_tokens if token.isalpha()]
    limited = value.strip()[:80]
    if (
        2 <= len(raw_tokens) <= 4
        and len(alpha_tokens) == len(raw_tokens)
        and len(limited) <= 80
        and name_rarity(value) <= 0.12
    ):
        candidates = [
            TargetCandidate(
                type="person",
                confidence=0.70,
                normalized=" ".join(tokens),
                explanation="multi-word name composed of common person-name tokens",
            ),
            TargetCandidate(
                type="topic",
                confidence=0.22,
                normalized=" ".join(tokens),
                explanation="possible topic or alias",
            ),
            TargetCandidate(
                type="company",
                confidence=0.12,
                normalized=" ".join(tokens),
                explanation="possible organisation without marked suffix",
            ),
        ]
        return "person", 0.70, candidates
    lowered_tokens = [token.casefold() for token in tokens]
    if any(token in _COMPANY_SUFFIX_TOKENS for token in lowered_tokens):
        candidates = [
            TargetCandidate(
                type="company",
                confidence=0.85,
                normalized=" ".join(tokens),
                explanation="company/legal suffix token detected",
            ),
            TargetCandidate(
                type="topic",
                confidence=0.25,
                normalized=" ".join(tokens),
                explanation="possible topic using the same wording",
            ),
        ]
        return "company", 0.85, candidates
    if 2 <= len(tokens) <= 4 and len(limited) <= 80:
        candidates = [
            TargetCandidate(
                type="topic",
                confidence=0.45,
                normalized=" ".join(tokens),
                explanation="short multi-word selector; company/topic ambiguous",
            ),
            TargetCandidate(
                type="company",
                confidence=0.40,
                normalized=" ".join(tokens),
                explanation="possible organisation name",
            ),
        ]
        return "topic", 0.45, candidates
    normalized = " ".join(tokens) or value.strip().lower()
    candidates = [
        TargetCandidate(
            type="topic",
            confidence=0.35,
            normalized=normalized,
            explanation="free-form topic/other selector",
        ),
        TargetCandidate(
            type="other",
            confidence=0.20,
            normalized=normalized,
            explanation="unclassified selector",
        ),
    ]
    return "topic", 0.35, candidates


def _detect(value: str) -> TargetClassification:
    email = _parse_email(value)
    if email is not None:
        normalized, _ = email
        candidate = TargetCandidate(
            type="email",
            confidence=0.99,
            normalized=normalized,
            explanation="valid email address",
        )
        return TargetClassification(
            value=value,
            type="email",
            confidence=0.99,
            normalized=normalized,
            candidates=[candidate],
            explanation="valid email address",
        )
    phone = _parse_phone(value)
    if phone is not None:
        candidate = TargetCandidate(
            type="phone",
            confidence=0.98,
            subtype="e164",
            normalized=phone,
            explanation="E.164 phone number",
        )
        return TargetClassification(
            value=value,
            type="phone",
            confidence=0.98,
            subtype="e164",
            normalized=phone,
            candidates=[candidate],
            explanation="E.164 phone number",
        )
    evm = _parse_evm(value)
    if evm is not None:
        candidate = TargetCandidate(
            type="evm_address",
            confidence=0.99,
            subtype="evm_address",
            normalized=evm,
            explanation="40-hex-character EVM address",
        )
        return TargetClassification(
            value=value,
            type="evm_address",
            confidence=0.99,
            subtype="evm_address",
            normalized=evm,
            candidates=[candidate],
            explanation="40-hex-character EVM address",
        )
    ens = _parse_ens(value)
    if ens is not None:
        candidate = TargetCandidate(
            type="ens",
            confidence=0.98,
            subtype="ens",
            normalized=ens,
            explanation="ENS .eth name (subdomains supported)",
        )
        return TargetClassification(
            value=value,
            type="ens",
            confidence=0.98,
            subtype="ens",
            normalized=ens,
            candidates=[candidate],
            explanation="ENS .eth name (subdomains supported)",
        )
    url = _parse_url(value)
    if url is not None:
        host = normalize_domain(urlsplit(url).hostname or "") or url
        scheme = urlsplit(url).scheme.lower()
        candidates = [
            TargetCandidate(
                type="url",
                confidence=0.97,
                subtype=scheme,
                normalized=url,
                explanation="absolute http(s) URL",
            ),
            TargetCandidate(
                type="domain",
                confidence=0.90,
                normalized=host,
                explanation="host extracted from URL",
            ),
        ]
        return TargetClassification(
            value=value,
            type="url",
            confidence=0.97,
            subtype=scheme,
            normalized=url,
            candidates=candidates,
            explanation="absolute http(s) URL",
        )
    domain = normalize_domain(value)
    if domain is not None:
        raw = value.strip()
        subtype: str | None = None
        if any(ord(ch) > 127 for ch in raw):
            subtype = "idn"
        elif "xn--" in domain:
            subtype = "punycode"
        confidence = 0.94 if subtype is not None else 0.95
        candidate = TargetCandidate(
            type="domain",
            confidence=confidence,
            subtype=subtype,
            normalized=domain,
            explanation="domain name (IDN/punycode supported)",
        )
        return TargetClassification(
            value=value,
            type="domain",
            confidence=confidence,
            subtype=subtype,
            normalized=domain,
            candidates=[candidate],
            explanation="domain name (IDN/punycode supported)",
        )
    username = _username_match(value)
    if username is not None:
        is_explicit_handle = value.strip().startswith("@")
        confidence = 0.95 if is_explicit_handle else 0.65
        if is_explicit_handle:
            candidates = [
                TargetCandidate(
                    type="username",
                    confidence=confidence,
                    normalized=username,
                    explanation="explicit @handle",
                )
            ]
        else:
            candidates = [
                TargetCandidate(
                    type="username",
                    confidence=confidence,
                    normalized=username,
                    explanation="bare username/handle",
                ),
                TargetCandidate(
                    type="topic",
                    confidence=0.20,
                    normalized=username,
                    explanation="bare single token could also be a topic",
                ),
                TargetCandidate(
                    type="company",
                    confidence=0.12,
                    normalized=username,
                    explanation="bare single token could be an organisation",
                ),
            ]
        return TargetClassification(
            value=value,
            type="username",
            confidence=confidence,
            normalized=username,
            candidates=candidates,
            explanation=("explicit @handle" if is_explicit_handle else "bare username/handle"),
        )
    heuristic_type, heuristic_conf, candidates = _heuristic_candidates(value)
    heuristic_normalized: str | None = candidates[0].normalized if candidates else value.strip()
    return TargetClassification(
        value=value,
        type=heuristic_type,
        confidence=heuristic_conf,
        normalized=heuristic_normalized,
        candidates=candidates,
        explanation=candidates[0].explanation if candidates else "heuristic classification",
    )


def classify_target(value: str, override: str | None = None) -> TargetClassification:
    """Classify a target selector deterministically, with optional override."""

    if not isinstance(value, str):
        raise ValueError("target value must be a string")
    stripped = value.strip()
    if not stripped:
        raise ValueError("target value must not be empty")
    if len(stripped) > 512:
        raise ValueError("target value must be at most 512 characters")
    detected = _detect(stripped)
    if override is None:
        return detected
    if not isinstance(override, str):
        raise ValueError("override must be a string")
    override_text = override.strip().lower()
    if not override_text:
        return detected
    override_type = _OVERRIDE_ALIASES.get(override_text, override_text)
    override_candidate = TargetCandidate(
        type=override_type,
        confidence=1.0,
        subtype="operator_override",
        normalized=detected.normalized,
        explanation=f"operator override: {override_type}",
    )
    remaining = [candidate for candidate in detected.candidates if candidate.type != override_type]
    return TargetClassification(
        value=stripped,
        type=override_type,
        confidence=1.0,
        subtype="operator_override",
        normalized=detected.normalized,
        candidates=[override_candidate, *remaining],
        override=True,
        explanation=f"operator override: {override_type}",
    )
