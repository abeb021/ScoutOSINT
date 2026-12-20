# ruff: noqa: RUF001
"""Deterministic lexical claim-evidence verification for Scout findings.

The verifier catches fabricated identifiers, numbers/dates, and content terms
without calling an LLM or the network. It is intentionally conservative about
protected tokens (emails, URLs/domains, handles, identifiers with digits,
numbers, and dates): a claim is unsupported if any of those cannot be grounded
in the supplied evidence text.

Lexical grounding cannot reason about complex negation or entailment; it is a
fast structural guardrail, not a substitute for analyst review.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Annotated

from pydantic import Field, StringConstraints

from scout.domain.base import ScoutModel

DEFAULT_THRESHOLD = 0.55
METHOD_NAME = "lexical-grounding-v1"

NonEmptyText = Annotated[str, StringConstraints(min_length=1)]


class ClaimVerification(ScoutModel):
    """Structured result of lexical claim verification."""

    supported: bool
    score: float = Field(ge=0.0, le=1.0)
    threshold: float = Field(ge=0.0, le=1.0)
    missing_terms: list[NonEmptyText]
    missing_numbers: list[NonEmptyText]
    missing_identifiers: list[NonEmptyText]
    matched_terms: list[NonEmptyText]
    reason: NonEmptyText
    method: str = METHOD_NAME


_EN_STOPWORDS = frozenset(
    {
        "a",
        "about",
        "above",
        "after",
        "again",
        "against",
        "all",
        "an",
        "and",
        "any",
        "are",
        "aren",
        "as",
        "at",
        "be",
        "because",
        "been",
        "being",
        "below",
        "between",
        "both",
        "but",
        "by",
        "can",
        "could",
        "couldn",
        "did",
        "didn",
        "do",
        "does",
        "doesn",
        "doing",
        "don",
        "down",
        "during",
        "each",
        "few",
        "for",
        "from",
        "further",
        "had",
        "hadn",
        "has",
        "hasn",
        "have",
        "haven",
        "having",
        "he",
        "her",
        "here",
        "hers",
        "herself",
        "him",
        "himself",
        "his",
        "how",
        "if",
        "in",
        "into",
        "is",
        "isn",
        "it",
        "its",
        "itself",
        "just",
        "may",
        "might",
        "more",
        "most",
        "must",
        "mustn",
        "needn",
        "no",
        "nor",
        "not",
        "now",
        "of",
        "off",
        "on",
        "once",
        "only",
        "or",
        "other",
        "ought",
        "our",
        "ours",
        "ourselves",
        "out",
        "over",
        "own",
        "same",
        "shan",
        "she",
        "should",
        "shouldn",
        "so",
        "some",
        "such",
        "than",
        "that",
        "the",
        "their",
        "theirs",
        "them",
        "themselves",
        "then",
        "there",
        "these",
        "they",
        "this",
        "those",
        "through",
        "to",
        "too",
        "under",
        "until",
        "up",
        "very",
        "was",
        "wasn",
        "we",
        "were",
        "weren",
        "what",
        "when",
        "where",
        "which",
        "while",
        "who",
        "whom",
        "why",
        "will",
        "with",
        "won",
        "would",
        "wouldn",
        "you",
        "your",
        "yours",
        "yourself",
        "yourselves",
    }
)

_RU_STOPWORDS = frozenset(
    {
        "а",
        "без",
        "более",
        "больше",
        "будет",
        "будто",
        "бы",
        "был",
        "была",
        "были",
        "было",
        "быть",
        "в",
        "вам",
        "вас",
        "вдруг",
        "ведь",
        "весь",
        "вот",
        "впрочем",
        "все",
        "всегда",
        "всего",
        "всех",
        "всю",
        "вы",
        "где",
        "да",
        "даже",
        "два",
        "для",
        "до",
        "другой",
        "его",
        "ее",
        "ей",
        "ему",
        "если",
        "есть",
        "еще",
        "ж",
        "же",
        "за",
        "зачем",
        "здесь",
        "и",
        "из",
        "или",
        "им",
        "иногда",
        "их",
        "к",
        "как",
        "какая",
        "какой",
        "когда",
        "конечно",
        "кто",
        "куда",
        "ли",
        "лучше",
        "между",
        "меня",
        "мне",
        "много",
        "мой",
        "может",
        "можно",
        "моя",
        "мы",
        "на",
        "над",
        "надо",
        "наконец",
        "нас",
        "не",
        "него",
        "нее",
        "ней",
        "нельзя",
        "нет",
        "ни",
        "нибудь",
        "никогда",
        "ним",
        "них",
        "ничего",
        "но",
        "ну",
        "о",
        "об",
        "один",
        "он",
        "она",
        "они",
        "опять",
        "от",
        "перед",
        "по",
        "под",
        "потом",
        "потому",
        "почти",
        "при",
        "про",
        "раз",
        "разве",
        "с",
        "сам",
        "свою",
        "себе",
        "себя",
        "сейчас",
        "со",
        "совсем",
        "так",
        "такой",
        "там",
        "тебя",
        "тем",
        "теперь",
        "то",
        "тогда",
        "того",
        "тоже",
        "только",
        "том",
        "тот",
        "три",
        "тут",
        "ты",
        "у",
        "уж",
        "уже",
        "хорошо",
        "хоть",
        "чего",
        "чем",
        "через",
        "что",
        "чтоб",
        "чтобы",
        "чуть",
        "эти",
        "этого",
        "этой",
        "этом",
        "этот",
        "эту",
        "я",
    }
)

_STOPWORDS = _EN_STOPWORDS | _RU_STOPWORDS

_STEM_EXCEPTIONS = frozenset(
    {
        "alias",
        "analysis",
        "bias",
        "bus",
        "canvas",
        "gas",
        "news",
        "plus",
        "series",
        "species",
        "status",
    }
)

_DASH_TRANSLATION = str.maketrans(
    {
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2015": "-",
        "\u2212": "-",
    }
)

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)

_TLD_PATTERN = r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})"
_SCHEMELESS_URL_RE = re.compile(
    rf"(?<![\w@./-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{_TLD_PATTERN}/[^\s<>\"'`]+",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"(?<![\w.+-])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}(?![\w-])", re.IGNORECASE)
_URL_RE = re.compile(r"(?:https?://|ftp://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
_HANDLE_RE = re.compile(r"(?<![\w@])@\w(?:[\w-]*\w)?")
_TAG_RE = re.compile(r"(?<![\w#])#\w(?:[\w-]*\w)?")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_UUID_RE = re.compile(
    r"(?<![\w-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\w-])",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(
    r"(?<![\w+])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{2,4}[\s.-]\d{2,4}(?![\w-])"
)
_HYPHEN_ID_RE = re.compile(r"(?<![\w-])[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+(?![\w-])", re.IGNORECASE)
_HASH_ID_RE = re.compile(r"(?<![\w-])(?=[0-9a-f]*\d)[0-9a-f]{7,64}(?![\w-])", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    rf"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{_TLD_PATTERN}(?![\w-])",
    re.IGNORECASE,
)

_DOMAIN_SUFFIX_PATTERN = rf"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?)*\.{_TLD_PATTERN}"
_SHORTHAND_RANGE_RE = re.compile(
    rf"(?<![\w@.-])(?P<prefix>[A-Za-z][A-Za-z0-9._-]*?)"
    rf"(?P<start>\d{{1,3}})-(?P<end>\d{{1,3}})(?P<suffix>{_DOMAIN_SUFFIX_PATTERN})",
    re.IGNORECASE,
)
_SHORTHAND_LIST_RE = re.compile(
    rf"(?<![\w@.-])(?P<prefix>[A-Za-z][A-Za-z0-9._-]*?)"
    rf"(?P<items>\d{{1,3}}(?:\s*[,/]\s*(?:(?P=prefix))?\d{{1,3}})+)"
    rf"(?P<suffix>{_DOMAIN_SUFFIX_PATTERN})",
    re.IGNORECASE,
)
_MAX_SHORTHAND_EXPANSIONS = 10
_COUNTABLE_LIST_KEYS = frozenset(
    {
        "selectors_checked",
        "checked_selectors",
        "selectors",
        "results",
        "links",
        "items",
        "records",
        "entries",
        "ports",
        "hits",
        "matches",
        "queries",
        "providers",
        "errors",
        "urls",
        "nameservers",
        "mx_records",
        "spf_records",
        "keys",
        "mechanisms",
        "found_platforms",
        "not_found_platforms",
        "unknown_platforms",
        "accounts",
        "profiles",
        "mentions",
        "candidates",
        "sources",
        "evidence_ids",
        "identifiers",
    }
)
_TERM_SYNONYMS = {
    "registered": "register",
    "registering": "register",
    "registration": "register",
    "registrant": "register",
    "registrar": "register",
    "register": "register",
    "expired": "expire",
    "expiration": "expire",
    "expiring": "expire",
    "expiry": "expire",
    "expire": "expire",
    "redacted": "redact",
    "redaction": "redact",
    "redacting": "redact",
    "redact": "redact",
    "found": "find",
    "finding": "find",
    "find": "find",
}

_DATE_YMD_RE = re.compile(
    r"(?<![\w.])(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?=(?:T\d{2}:\d{2})|[^\w]|$)(?![./]\d)"
)
_DATE_DMY_RE = re.compile(
    r"(?<![\w.])(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})(?=(?:T\d{2}:\d{2})|[^\w]|$)(?![./]\d)"
)
_DATETIME_RE = re.compile(
    r"(?<![\w.])\d{4}[-/.]\d{1,2}[-/.]\d{1,2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(
    r"(?<![\w.,])"
    r"(?:[$€£¥]\s*)?"
    r"(?:(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?|\.\d+)"
    r"(?:\s*(?:%|percent))?"
    r"(?![\w]|[.,]\d)",
    re.IGNORECASE,
)

_TRAILING_PUNCTUATION = ".,;:!?)]}\"'`"


@dataclass(frozen=True)
class _Identifier:
    kind: str
    display: str
    key: str
    value: str


@dataclass(frozen=True)
class _NumberToken:
    display: str
    key: str


def _coerce_text(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if value is None:
        return ""
    return str(value)


def _expand_shorthands(text: str) -> str:
    """Expand bounded shorthand identifiers into concrete grounded tokens.

    Examples: ``route1-3.mx.example.net`` -> route1/route2/route3 variants, and
    ``route1/2/3.mx.example.net`` -> route1/route2/route3 variants. Invalid or
    oversized ranges are left untouched so they fail grounding conservatively.
    """

    expansions: list[tuple[int, int, list[str]]] = []
    for match in _SHORTHAND_RANGE_RE.finditer(text):
        prefix = match.group("prefix")
        start_text = match.group("start")
        end_text = match.group("end")
        suffix = match.group("suffix")
        start = int(start_text)
        end = int(end_text)
        if end < start:
            continue
        count = end - start + 1
        if count < 2 or count > _MAX_SHORTHAND_EXPANSIONS:
            continue
        width = len(start_text) if start_text.startswith("0") else 0
        expanded = [
            f"{prefix}{str(value).zfill(width) if width else value}{suffix}"
            for value in range(start, end + 1)
        ]
        expansions.append((match.start(), match.end(), expanded))
    for match in _SHORTHAND_LIST_RE.finditer(text):
        prefix = match.group("prefix")
        suffix = match.group("suffix")
        tokens = [
            token.strip()
            for token in re.split(r"\s*[,/]\s*", match.group("items"))
            if token.strip()
        ]
        numbers: list[str] = []
        valid = True
        for token in tokens:
            if token.lower().startswith(prefix.lower()):
                token = token[len(prefix) :]
            if not token.isdigit():
                valid = False
                break
            numbers.append(token)
        if not valid or len(numbers) < 2 or len(numbers) > _MAX_SHORTHAND_EXPANSIONS:
            continue
        expanded = [f"{prefix}{number}{suffix}" for number in numbers]
        expansions.append((match.start(), match.end(), expanded))
    if not expansions:
        return text
    expansions.sort(key=lambda item: item[0])
    selected: list[tuple[int, int, list[str]]] = []
    last_end = -1
    for start, end, expanded in expansions:
        if start < last_end:
            continue
        selected.append((start, end, expanded))
        last_end = end
    pieces: list[str] = []
    cursor = 0
    for start, end, expanded in selected:
        pieces.append(text[cursor:start])
        pieces.append(" ".join(expanded))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def _json_list_count_hints(text: str) -> list[str]:
    """Derive bounded list-length hints from JSON evidence for count claims."""

    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return []
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    hints: list[str] = []

    def visit(value: object, depth: int = 0) -> None:
        if depth > 8 or len(hints) >= 100:
            return
        if isinstance(value, dict):
            for raw_key, item in value.items():
                key = str(raw_key)
                if isinstance(item, list) and key.lower() in _COUNTABLE_LIST_KEYS:
                    length = len(item)
                    hints.append(f"{key} count {length} length {length}")
                visit(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                visit(item, depth + 1)

    visit(parsed)
    return hints


def _expand_json_evidence(text: str) -> str:
    """Decode JSON/escaped evidence into searchable text.

    Tool evidence is often stored as JSON with non-ASCII characters escaped as
    ``\\uXXXX`` (for example Cyrillic snippets from web search). Scanning the raw
    serialized form would mark those terms as absent, so flatten decoded JSON
    strings and scalar values instead.
    """

    stripped = text.strip()
    if not stripped or stripped[0] not in '{["':
        return text
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return text
    chunks: list[str] = []

    def visit(value: object) -> None:
        if isinstance(value, str):
            chunks.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                chunks.append(str(key))
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif value is not None:
            chunks.append(str(value))

    visit(parsed)
    return "\n".join(chunks) if chunks else text


def _normalize_surface(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    return normalized.translate(_DASH_TRANSLATION)


def _normalize_text(text: str) -> str:
    return _normalize_surface(text).lower()


def normalize_term(term: str) -> str:
    """Normalize a single lexical token with a lightweight English stemmer."""

    normalized = _normalize_text(term).strip()
    if not normalized:
        return ""
    if normalized in _STEM_EXCEPTIONS:
        return normalized
    if len(normalized) > 4 and normalized.endswith("ies"):
        stemmed = f"{normalized[:-3]}y"
    elif len(normalized) > 4 and normalized.endswith(("sses", "shes", "ches", "xes", "zes")):
        stemmed = normalized[:-2]
    elif (
        len(normalized) > 3
        and normalized.endswith("s")
        and not normalized.endswith(("ss", "us", "is"))
    ):
        stemmed = normalized[:-1]
    else:
        stemmed = normalized
    return _TERM_SYNONYMS.get(stemmed, stemmed)


def _validate_threshold(threshold: float) -> float:
    if not 0.0 <= threshold <= 1.0:
        msg = "threshold must be between 0.0 and 1.0"
        raise ValueError(msg)
    return threshold


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < other_end and end > other_start for other_start, other_end in occupied)


def _canonical_id(raw: str) -> str:
    return re.sub(r"[-_]+", "-", _normalize_text(raw).strip(_TRAILING_PUNCTUATION))


def _identifier_key(kind: str, raw: str) -> tuple[str, str]:
    cleaned = _normalize_text(raw).strip()
    if kind == "url":
        cleaned = cleaned.rstrip(_TRAILING_PUNCTUATION).rstrip("/")
        cleaned = re.sub(r"^[a-z][a-z0-9+.-]*://", "", cleaned)
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        return cleaned, f"url:{cleaned}"
    if kind == "domain":
        cleaned = cleaned.strip(_TRAILING_PUNCTUATION).rstrip(".")
        return cleaned, f"domain:{cleaned}"
    if kind == "handle":
        cleaned = cleaned.strip(_TRAILING_PUNCTUATION)
        return cleaned, f"handle:{cleaned}"
    if kind == "tag":
        cleaned = cleaned.strip(_TRAILING_PUNCTUATION)
        return cleaned, f"tag:{cleaned}"
    if kind == "email":
        cleaned = cleaned.strip(_TRAILING_PUNCTUATION)
        return cleaned, f"email:{cleaned}"
    if kind == "ip":
        cleaned = cleaned.strip(_TRAILING_PUNCTUATION)
        return cleaned, f"ip:{cleaned}"
    if kind == "phone":
        digits = re.sub(r"\D", "", cleaned)
        return cleaned, f"phone:{digits}"
    canonical = _canonical_id(cleaned)
    return cleaned, f"id:{canonical}"


def _identifier_display(kind: str, raw: str) -> str:
    text = _normalize_surface(raw).strip()
    if kind == "url":
        return text.rstrip(_TRAILING_PUNCTUATION).rstrip("/")
    if kind == "domain":
        return text.strip(_TRAILING_PUNCTUATION).rstrip(".")
    if kind == "phone":
        return text
    return text.strip(_TRAILING_PUNCTUATION)


def _valid_ipv4(raw: str) -> bool:
    return all(0 <= int(part) <= 255 for part in raw.split("."))


def _valid_phone(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if not 7 <= len(digits) <= 15:
        return False
    if "+" not in raw and "(" not in raw and len(re.findall(r"[-.]", raw)) < 2:
        return False
    return not (_DATE_YMD_RE.fullmatch(raw) or _DATE_DMY_RE.fullmatch(raw))


def _extract_identifiers(text: str) -> tuple[list[_Identifier], list[tuple[int, int]]]:
    """Extract protected identifiers from normalized text, avoiding overlaps."""

    items: list[_Identifier] = []
    occupied: list[tuple[int, int]] = []
    date_spans = [match.span() for match in _DATETIME_RE.finditer(text)]
    text = _mask_spans(text, date_spans)

    def add_match(kind: str, start: int, end: int, raw: str) -> None:
        if _overlaps((start, end), occupied):
            return
        display = _identifier_display(kind, raw)
        value, key = _identifier_key(kind, raw)
        if not value or not display:
            return
        items.append(_Identifier(kind=kind, display=display, key=key, value=value))
        occupied.append((start, end))

    for match in _EMAIL_RE.finditer(text):
        add_match("email", match.start(), match.end(), match.group(0))

    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        if raw:
            add_match("url", match.start(), match.start() + len(raw), raw)

    for match in _SCHEMELESS_URL_RE.finditer(text):
        raw = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        if raw:
            add_match("url", match.start(), match.start() + len(raw), raw)

    for match in _HANDLE_RE.finditer(text):
        add_match("handle", match.start(), match.end(), match.group(0))

    for match in _TAG_RE.finditer(text):
        add_match("tag", match.start(), match.end(), match.group(0))

    for match in _UUID_RE.finditer(text):
        add_match("id", match.start(), match.end(), match.group(0))

    for match in _IPV4_RE.finditer(text):
        raw = match.group(0)
        if _valid_ipv4(raw):
            add_match("ip", match.start(), match.end(), raw)

    for match in _PHONE_RE.finditer(text):
        raw = match.group(0)
        if _valid_phone(raw):
            add_match("phone", match.start(), match.end(), raw)

    for match in _HYPHEN_ID_RE.finditer(text):
        raw = match.group(0)
        if any(ch.isalpha() for ch in raw) and any(ch.isdigit() for ch in raw):
            add_match("id", match.start(), match.end(), raw)

    for match in _HASH_ID_RE.finditer(text):
        add_match("id", match.start(), match.end(), match.group(0))

    for match in _DOMAIN_RE.finditer(text):
        add_match("domain", match.start(), match.end(), match.group(0))

    for match in _WORD_RE.finditer(text):
        raw = match.group(0)
        if len(raw) < 3:
            continue
        if any(ch.isalpha() for ch in raw) and any(ch.isdigit() for ch in raw):
            add_match("id", match.start(), match.end(), raw)

    occupied.sort()
    return items, occupied


def _mask_spans(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    chars = list(text)
    for start, end in spans:
        for index in range(start, min(end, len(chars))):
            chars[index] = " "
    return "".join(chars)


def _canonical_number_value(raw: str) -> str:
    cleaned = _normalize_text(raw)
    cleaned = re.sub(r"[$€£¥]", "", cleaned)
    cleaned = re.sub(r"(?:%|percent)", "", cleaned)
    cleaned = re.sub(r"[,\s]", "", cleaned)
    try:
        value = Decimal(cleaned)
    except InvalidOperation:
        return f"raw:{cleaned}"
    if value == 0:
        value = Decimal(0)
    else:
        value = value.normalize()
    return format(value, "f")


def _extract_numbers_and_dates(text: str) -> list[_NumberToken]:
    tokens: list[_NumberToken] = []
    date_spans: list[tuple[int, int]] = []

    for match in _DATE_YMD_RE.finditer(text):
        if _overlaps((match.start(), match.end()), date_spans):
            continue
        year_s, month_s, day_s = match.group(1), match.group(2), match.group(3)
        year, month, day = int(year_s), int(month_s), int(day_s)
        if not (1 <= month <= 12 and 1 <= day <= 31):
            continue
        display = re.sub(r"\s+", " ", match.group(0).strip())
        key = f"date:{year:04d}-{month:02d}-{day:02d}"
        tokens.append(_NumberToken(display=display, key=key))
        date_spans.append((match.start(), match.end()))

    for match in _DATE_DMY_RE.finditer(text):
        if _overlaps((match.start(), match.end()), date_spans):
            continue
        first_s, second_s, year_s = match.group(1), match.group(2), match.group(3)
        first, second, year = int(first_s), int(second_s), int(year_s)
        if not (
            1 <= first <= 31
            and 1 <= second <= 31
            and (first <= 12 or second <= 12)
            and 1 <= year <= 9999
        ):
            continue
        # Normalize both day-first (31.05.2022) and month-first (05/31/2022)
        # forms to the same ISO date key used for YYYY-MM-DD evidence.
        if first > 12:
            day, month = first, second
        elif second > 12:
            month, day = first, second
        else:
            day, month = first, second
        if not (1 <= month <= 12 and 1 <= day <= 31):
            continue
        display = re.sub(r"\s+", " ", match.group(0).strip())
        key = f"date:{year:04d}-{month:02d}-{day:02d}"
        tokens.append(_NumberToken(display=display, key=key))
        date_spans.append((match.start(), match.end()))

    masked = _mask_spans(text, date_spans)
    for match in _NUMBER_RE.finditer(masked):
        raw = match.group(0)
        display = re.sub(r"\s+", " ", raw.strip())
        tokens.append(_NumberToken(display=display, key=f"num:{_canonical_number_value(raw)}"))
    return tokens


def _derived_domain_keys(identifiers: list[_Identifier]) -> set[str]:
    keys: set[str] = set()
    for identifier in identifiers:
        domain: str | None = None
        if identifier.kind == "url":
            match = _DOMAIN_RE.search(identifier.value)
            if match:
                domain = match.group(0)
        elif identifier.kind == "email" and "@" in identifier.value:
            candidate = identifier.value.rsplit("@", 1)[1]
            if _DOMAIN_RE.fullmatch(candidate):
                domain = candidate
        if domain:
            keys.add(f"domain:{domain}")
    return keys


def _extract_terms(normalized_text: str) -> dict[str, str]:
    """Map normalized claim terms to their first lowercase display form."""

    terms: dict[str, str] = {}
    for token in _WORD_RE.findall(normalized_text):
        if len(token) < 2 or token in _STOPWORDS:
            continue
        normalized = normalize_term(token)
        if not normalized:
            continue
        terms.setdefault(normalized, token)
    return terms


def _identifier_found(
    identifier: _Identifier,
    evidence_keys: set[str],
    evidence_text: str,
) -> bool:
    if identifier.key in evidence_keys:
        return True
    if identifier.kind == "domain":
        pattern = rf"(?<![\w.-]){re.escape(identifier.value)}(?![\w.-])"
        return re.search(pattern, evidence_text) is not None
    if identifier.kind == "handle":
        pattern = rf"(?<![\w@]){re.escape(identifier.value)}(?![\w.-])"
        if re.search(pattern, evidence_text) is not None:
            return True
        # Social/profile JSON often stores the bare username (e.g. "username": "demo")
        # while the claim refers to the same handle as @demo. Accept the bare token when
        # it is not glued to an email/URL punctuation boundary.
        bare = identifier.value.lstrip("@")
        if bare:
            bare_pattern = rf"(?<![\w@.-]){re.escape(bare)}(?![\w@.-])"
            return re.search(bare_pattern, evidence_text) is not None
        return False
    return False


_REASON_ITEM_LIMIT = 12
_REASON_ITEM_CHARS = 260
_REASON_MAX_CHARS = 480


def _summarize_items(items: list[str], limit: int = _REASON_ITEM_LIMIT) -> str:
    shown: list[str] = []
    used = 0
    for item in items[:limit]:
        extra = len(item) + (2 if shown else 0)
        if shown and used + extra > _REASON_ITEM_CHARS:
            break
        shown.append(item)
        used += extra
    omitted = len(items) - len(shown)
    suffix = f" (+{omitted} more)" if omitted > 0 else ""
    return f"{', '.join(shown)}{suffix}"


def _build_reason(
    *,
    has_terms: bool,
    score: float,
    threshold: float,
    missing_terms: list[str],
    missing_numbers: list[str],
    missing_identifiers: list[str],
    no_verifiable_content: bool,
) -> str:
    if no_verifiable_content:
        return "claim has no verifiable content"

    failures: list[str] = []
    if missing_numbers:
        failures.append(f"numbers not found in evidence: {_summarize_items(missing_numbers)}")
    if missing_identifiers:
        failures.append(
            f"identifiers not found in evidence: {_summarize_items(missing_identifiers)}"
        )
    if has_terms and score < threshold:
        missing_suffix = f"; missing: {_summarize_items(missing_terms)}" if missing_terms else ""
        failures.append(f"insufficient term overlap: {score:.2f} < {threshold:.2f}{missing_suffix}")
    if failures:
        summary = "; ".join(failures)
        if len(summary) > _REASON_MAX_CHARS:
            return summary[: _REASON_MAX_CHARS - 1].rstrip() + "…"
        return summary
    return f"claim grounded in evidence (score {score:.2f})"


class ClaimVerifier:
    """Reusable verifier holding a configured grounding threshold."""

    def __init__(self, threshold: float = DEFAULT_THRESHOLD) -> None:
        self.threshold = _validate_threshold(threshold)

    def verify(self, claim: str, evidence_texts: Sequence[str]) -> ClaimVerification:
        return verify_claim(claim, evidence_texts, threshold=self.threshold)


def verify_claim(
    claim: str,
    evidence_texts: Sequence[str],
    *,
    threshold: float = DEFAULT_THRESHOLD,
) -> ClaimVerification:
    """Verify that a claim is lexically grounded in evidence texts.

    Protected identifiers and numeric/date tokens in the claim must appear in the
    combined evidence. Remaining content terms are scored by unique-term overlap.
    """

    validated_threshold = _validate_threshold(threshold)
    claim_surface = _expand_shorthands(_normalize_surface(_coerce_text(claim)))
    normalized_claim = claim_surface.lower()

    claim_identifiers, claim_id_spans = _extract_identifiers(claim_surface)
    claim_masked_for_numbers = _mask_spans(claim_surface, claim_id_spans)
    claim_numbers = _extract_numbers_and_dates(claim_masked_for_numbers)
    claim_terms = _extract_terms(normalized_claim)

    evidence_identifier_keys: set[str] = set()
    evidence_number_keys: set[str] = set()
    evidence_normalized_parts: list[str] = []

    for raw_text in evidence_texts:
        raw_text_str = _coerce_text(raw_text)
        count_hints = _json_list_count_hints(raw_text_str)
        surface_evidence = _expand_shorthands(
            _normalize_surface(_expand_json_evidence(raw_text_str))
        )
        if count_hints:
            surface_evidence = surface_evidence + "\n" + "\n".join(count_hints)
        norm_evidence = surface_evidence.lower()
        evidence_normalized_parts.append(norm_evidence)

        identifiers, id_spans = _extract_identifiers(surface_evidence)
        evidence_identifier_keys.update(item.key for item in identifiers)
        evidence_identifier_keys.update(_derived_domain_keys(identifiers))

        masked_evidence = _mask_spans(surface_evidence, id_spans)
        evidence_number_keys.update(
            token.key for token in _extract_numbers_and_dates(masked_evidence)
        )

    evidence_text = "\n".join(evidence_normalized_parts)

    evidence_terms: set[str] = set()
    for token in _WORD_RE.findall(evidence_text):
        if token in _STOPWORDS:
            continue
        normalized = normalize_term(token)
        if normalized:
            evidence_terms.add(normalized)

    matched_terms: list[str] = []
    missing_terms: list[str] = []
    for normalized_key, display in claim_terms.items():
        if normalized_key in evidence_terms:
            matched_terms.append(display)
        else:
            missing_terms.append(display)
    matched_terms.sort()
    missing_terms.sort()

    missing_numbers: list[str] = []
    seen_missing_numbers: set[str] = set()
    for token in claim_numbers:
        if token.key not in evidence_number_keys and token.key not in seen_missing_numbers:
            missing_numbers.append(token.display)
            seen_missing_numbers.add(token.key)

    missing_identifiers: list[str] = []
    seen_missing_ids: set[str] = set()
    for identifier in claim_identifiers:
        if identifier.key in seen_missing_ids:
            continue
        if not _identifier_found(identifier, evidence_identifier_keys, evidence_text):
            missing_identifiers.append(identifier.display)
            seen_missing_ids.add(identifier.key)

    has_terms = bool(claim_terms)
    has_protected = bool(claim_numbers or claim_identifiers)
    no_verifiable_content = not has_terms and not has_protected

    if no_verifiable_content:
        score = 0.0
    elif not has_terms:
        score = 1.0 if not (missing_numbers or missing_identifiers) else 0.0
    else:
        score = len(matched_terms) / len(claim_terms)

    protected_ok = not missing_numbers and not missing_identifiers
    supported = (
        (not no_verifiable_content)
        and protected_ok
        and (not has_terms or score >= validated_threshold)
    )

    reason = _build_reason(
        has_terms=has_terms,
        score=score,
        threshold=validated_threshold,
        missing_terms=missing_terms,
        missing_numbers=missing_numbers,
        missing_identifiers=missing_identifiers,
        no_verifiable_content=no_verifiable_content,
    )

    return ClaimVerification(
        supported=supported,
        score=score,
        threshold=validated_threshold,
        missing_terms=missing_terms,
        missing_numbers=missing_numbers,
        missing_identifiers=missing_identifiers,
        matched_terms=matched_terms,
        reason=reason,
        method=METHOD_NAME,
    )
