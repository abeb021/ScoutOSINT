"""Evidence-weighted identity signal catalog and scoring primitives.

Positive signals combine with a noisy-OR (``1 - prod(1 - effective)``), while
negative signals subtract their effective penalty.  A signal's effective
weight is ``catalog_weight * strength`` where strength is a 0..1 confidence in
the individual observation.  The module also contains rarity estimators and
fuzzy name comparison helpers used by :mod:`scout.identity`.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .domain.base import NonEmptyStr, ScoutModel

SignalCategoryLiteral = Literal["strong", "medium", "weak", "negative"]


class SignalCategory(StrEnum):
    STRONG = "strong"
    MEDIUM = "medium"
    WEAK = "weak"
    NEGATIVE = "negative"


@dataclass(frozen=True)
class SignalDefinition:
    """Static metadata for one catalogued identity signal."""

    id: str
    category: SignalCategory
    weight: float
    description: str
    dormant: bool = False

    @property
    def negative(self) -> bool:
        return self.category is SignalCategory.NEGATIVE


def _signal(
    signal_id: str,
    category: SignalCategory,
    weight: float,
    description: str,
    *,
    dormant: bool = False,
) -> tuple[str, SignalDefinition]:
    return (
        signal_id,
        SignalDefinition(
            id=signal_id,
            category=category,
            weight=weight,
            description=description,
            dormant=dormant,
        ),
    )


SIGNAL_CATALOG: dict[str, SignalDefinition] = dict(
    [
        # Strong identifiers
        _signal(
            "exact_email",
            SignalCategory.STRONG,
            0.85,
            "Both entities expose the same normalized explicit email address.",
        ),
        _signal(
            "exact_phone",
            SignalCategory.STRONG,
            0.85,
            "Both entities expose the same canonical phone number.",
        ),
        _signal(
            "same_profile_url",
            SignalCategory.STRONG,
            0.80,
            "Both entities point at the same normalized profile URL.",
        ),
        _signal(
            "avatar_phash_match",
            SignalCategory.STRONG,
            0.80,
            "Stored avatar/photo perceptual dHash values are within Hamming distance.",
        ),
        # Medium identifiers
        _signal(
            "same_identifier",
            SignalCategory.MEDIUM,
            0.55,
            "A generic identifier value appears on both entities.",
        ),
        _signal(
            "same_username",
            SignalCategory.MEDIUM,
            0.50,
            "Both entities share the same normalized typed username handle.",
        ),
        _signal(
            "same_evm_address",
            SignalCategory.MEDIUM,
            0.60,
            "Both entities reference the same EVM wallet address (reserved collector).",
            dormant=True,
        ),
        _signal(
            "shared_wallet_cluster",
            SignalCategory.MEDIUM,
            0.55,
            "Entities belong to the same curated wallet cluster (future collector).",
            dormant=True,
        ),
        _signal(
            "shared_device_fingerprint",
            SignalCategory.STRONG,
            0.80,
            "Entities share a high-entropy device/browser fingerprint (future collector).",
            dormant=True,
        ),
        _signal(
            "face_embedding_match",
            SignalCategory.STRONG,
            0.90,
            "Face embeddings of profile photos match above threshold (future collector).",
            dormant=True,
        ),
        _signal(
            "leaked_credential_overlap",
            SignalCategory.STRONG,
            0.75,
            "An authorized breach corpus links the same credential tuple (future collector).",
            dormant=True,
        ),
        _signal(
            "writing_style_match",
            SignalCategory.MEDIUM,
            0.35,
            "Stylometry similarity exceeds the calibrated threshold (future collector).",
            dormant=True,
        ),
        # Weak corroborating signals
        _signal(
            "fuzzy_name",
            SignalCategory.WEAK,
            0.30,
            "Normalized names align after fuzzy matching, scaled by similarity and rarity.",
        ),
        _signal(
            "shared_attributes",
            SignalCategory.WEAK,
            0.15,
            "One or more explicit entity attributes have identical values.",
        ),
        _signal(
            "shared_platform",
            SignalCategory.WEAK,
            0.10,
            "Both entities list at least one common platform.",
        ),
        _signal(
            "same_entity_type",
            SignalCategory.WEAK,
            0.10,
            "Both entities have the same entity type.",
        ),
        _signal(
            "temporal_cooccurrence",
            SignalCategory.WEAK,
            0.15,
            "Activity timestamps repeatedly co-occur (future collector).",
            dormant=True,
        ),
        _signal(
            "mutual_social_graph",
            SignalCategory.WEAK,
            0.20,
            "Entities share mutual social-graph neighbors (future collector).",
            dormant=True,
        ),
        # Negative / conflicting signals
        _signal(
            "conflicting_email",
            SignalCategory.NEGATIVE,
            0.35,
            "Both entities expose explicit email addresses and none overlap.",
        ),
        _signal(
            "conflicting_phone",
            SignalCategory.NEGATIVE,
            0.35,
            "Both entities expose explicit phone numbers and none overlap.",
        ),
        _signal(
            "conflicting_profile_url",
            SignalCategory.NEGATIVE,
            0.35,
            "Both entities expose different explicit profile URLs.",
        ),
        _signal(
            "conflicting_secondary_field",
            SignalCategory.NEGATIVE,
            0.10,
            "A penalty-only secondary field (organization/location) disagrees.",
        ),
    ]
)


def get_signal_definition(signal_id: str) -> SignalDefinition:
    try:
        return SIGNAL_CATALOG[signal_id]
    except KeyError as exc:
        raise ValueError(f"unknown identity signal: {signal_id}") from exc


def list_signal_catalog(*, include_dormant: bool = True) -> list[SignalDefinition]:
    entries = list(SIGNAL_CATALOG.values())
    if not include_dormant:
        entries = [entry for entry in entries if not entry.dormant]
    return entries


class SignalRecord(ScoutModel):
    """A single scored signal observation included on an identity candidate."""

    id: NonEmptyStr
    category: SignalCategoryLiteral
    weight: float = Field(ge=0.0, le=1.0)
    strength: float = Field(ge=0.0, le=1.0)
    effective: float = Field(ge=0.0, le=1.0)
    negative: bool = False
    rarity: float | None = Field(default=None, ge=0.0, le=1.0)
    explanation: str = ""
    dormant: bool = False

    @property
    def signed_effective(self) -> float:
        return -self.effective if self.negative else self.effective


@dataclass(frozen=True)
class SignalHit:
    """Raw observation passed into the scoring engine."""

    signal_id: str
    strength: float = 1.0
    explanation: str = ""
    rarity: float | None = None


def build_signal_record(hit: SignalHit) -> SignalRecord:
    definition = get_signal_definition(hit.signal_id)
    strength = clamp01(hit.strength)
    effective = round(definition.weight * strength, 6)
    rarity = None if hit.rarity is None else clamp01(hit.rarity)
    return SignalRecord(
        id=definition.id,
        category=definition.category.value,
        weight=definition.weight,
        strength=strength,
        effective=effective,
        negative=definition.negative,
        rarity=rarity,
        explanation=hit.explanation,
        dormant=definition.dormant,
    )


def clamp01(value: float) -> float:
    if value < 0.0:
        return 0.0
    if value > 1.0:
        return 1.0
    return float(value)


def noisy_or(probabilities: Sequence[float]) -> float:
    """Combine independent positive probabilities with a noisy-OR."""

    remaining = 1.0
    for value in probabilities:
        remaining *= 1.0 - clamp01(value)
    return clamp01(1.0 - remaining)


def score_signal_hits(hits: Sequence[SignalHit]) -> tuple[float, list[SignalRecord]]:
    """Score raw hits, returning ``(score, records)``.

    Positive signal effective weights aggregate with noisy-OR.  Negative
    signals are summed and subtracted.  The final score is clamped to 0..1.
    """

    records = [build_signal_record(hit) for hit in hits]
    positives = [record.effective for record in records if not record.negative]
    penalty = sum(record.effective for record in records if record.negative)
    score = clamp01(noisy_or(positives) - penalty)
    return score, records


def decay_path(confidences: Sequence[float]) -> float:
    """Multiplicative confidence decay along a pivot path (empty product is 1)."""

    result = 1.0
    for value in confidences:
        result *= clamp01(value)
    return result


# --------------------------------------------------------------------- rarity


def shannon_entropy(text: str) -> float:
    """Shannon entropy (bits) of a string's character distribution."""

    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


# Normalized entropy scale: 3 bits of character entropy is considered maximally
# distinctive for handles/identifiers.
_HANDLE_ENTROPY_SCALE = 3.0


def handle_rarity(handle: str) -> float:
    """Estimate handle rarity in 0..1 from normalized Shannon entropy."""

    cleaned = "".join(
        ch
        for ch in unicodedata.normalize("NFKC", handle).strip().lstrip("@").casefold()
        if ch.isalnum()
    )
    if len(cleaned) < 2:
        return 0.0
    return round(clamp01(shannon_entropy(cleaned) / _HANDLE_ENTROPY_SCALE), 4)


# Small original common-token rarity table.  Values are *rarity* (0 = very
# common, 1 = distinctive/unknown).  Tokens not present are treated as rare
# (1.0) because an unseen name is more discriminative than a common one.
_COMMON_NAME_TOKEN_RARITY: dict[str, float] = {
    "jane": 0.05,
    "john": 0.05,
    "james": 0.06,
    "mary": 0.06,
    "michael": 0.07,
    "david": 0.07,
    "robert": 0.07,
    "jennifer": 0.07,
    "alice": 0.15,
    "alex": 0.20,
    "bob": 0.15,
    "carol": 0.15,
    "daniel": 0.15,
    "emily": 0.15,
    "frank": 0.15,
    "grace": 0.20,
    "henry": 0.15,
    "irene": 0.20,
    "jack": 0.15,
    "karen": 0.15,
    "liam": 0.15,
    "maria": 0.15,
    "nina": 0.20,
    "oscar": 0.20,
    "peter": 0.12,
    "sarah": 0.12,
    "tom": 0.10,
    "victor": 0.20,
    "wendy": 0.20,
    "smith": 0.08,
    "doe": 0.05,
    "johnson": 0.08,
    "williams": 0.08,
    "brown": 0.08,
    "jones": 0.08,
    "miller": 0.10,
    "davis": 0.10,
    "wilson": 0.10,
    "anderson": 0.10,
    "taylor": 0.10,
    "thomas": 0.10,
    "martin": 0.10,
    "lee": 0.08,
    "white": 0.08,
    "harris": 0.10,
    "clark": 0.10,
    "lewis": 0.10,
    "walker": 0.10,
    "young": 0.10,
    "king": 0.10,
    "wright": 0.10,
    "scott": 0.10,
    "green": 0.10,
    "adams": 0.10,
    "baker": 0.10,
    "nelson": 0.10,
    "hill": 0.10,
    "carter": 0.10,
    "mitchell": 0.10,
    "demos": 0.10,
    "demo": 0.05,
    "test": 0.02,
    "user": 0.02,
    "admin": 0.02,
    "support": 0.05,
    "info": 0.05,
    "official": 0.08,
    "team": 0.08,
    "news": 0.08,
    "acme": 0.20,
    "holdings": 0.15,
    "trading": 0.15,
    "group": 0.12,
    "company": 0.05,
    "corp": 0.05,
    "inc": 0.05,
    "llc": 0.05,
    "ltd": 0.05,
}

_NAME_TOKEN_SPLIT_RE = re.compile(r"[\W_]+", re.UNICODE)


def tokenize_name(name: str) -> list[str]:
    """Split a name into case-folded alphanumeric tokens."""

    return [token for token in _NAME_TOKEN_SPLIT_RE.split(name.casefold()) if token]


def name_rarity(name: str) -> float:
    """Estimate name rarity in 0..1 from a small common-token frequency table."""

    tokens = tokenize_name(name)
    if not tokens:
        return 0.0
    values = [_COMMON_NAME_TOKEN_RARITY.get(token, 1.0) for token in tokens]
    return round(clamp01(sum(values) / len(values)), 4)


# ------------------------------------------------------------ fuzzy matching


def ascii_fold(text: str) -> str:
    """Fold accents/NFKD forms to lowercase ASCII, dropping unmappable scripts."""

    decomposed = unicodedata.normalize("NFKD", text)
    without_marks = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return without_marks.encode("ascii", "ignore").decode("ascii").casefold()


def ascii_fold_survival(text: str) -> float:
    """Fraction of original alphanumeric characters preserved by ASCII folding."""

    original = [ch for ch in text if ch.isalnum()]
    if not original:
        return 0.0
    folded = [ch for ch in ascii_fold(text) if ch.isalnum()]
    return len(folded) / len(original)


def ascii_fold_survives(
    text: str,
    *,
    min_survival: float = 0.6,
    min_chars: int = 2,
) -> bool:
    """Guard against non-Latin scripts collapsing to a tiny Latin fragment."""

    folded = [ch for ch in ascii_fold(text) if ch.isalnum()]
    if len(folded) < min_chars:
        return False
    return ascii_fold_survival(text) >= min_survival


def jaro_winkler(left: str, right: str, *, prefix_scale: float = 0.1) -> float:
    """Standard Jaro-Winkler similarity with a 0.7 prefix boost threshold."""

    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    left_len = len(left)
    right_len = len(right)
    match_distance = max(left_len, right_len) // 2 - 1
    if match_distance < 0:
        match_distance = 0
    left_matches = [False] * left_len
    right_matches = [False] * right_len
    matches = 0
    for index, char in enumerate(left):
        start = max(0, index - match_distance)
        end = min(index + match_distance + 1, right_len)
        for other_index in range(start, end):
            if right_matches[other_index] or right[other_index] != char:
                continue
            left_matches[index] = True
            right_matches[other_index] = True
            matches += 1
            break
    if matches == 0:
        return 0.0
    mismatches = 0
    right_index = 0
    for index, char in enumerate(left):
        if not left_matches[index]:
            continue
        while not right_matches[right_index]:
            right_index += 1
        if char != right[right_index]:
            mismatches += 1
        right_index += 1
    transpositions = mismatches / 2.0
    jaro = (matches / left_len + matches / right_len + (matches - transpositions) / matches) / 3.0
    prefix = 0
    for left_char, right_char in zip(left, right, strict=False):
        if left_char != right_char or prefix >= 4:
            break
        prefix += 1
    if jaro > 0.7 and prefix:
        jaro = jaro + prefix * prefix_scale * (1.0 - jaro)
    return clamp01(jaro)


_SOUNDEX_CODES: dict[str, str] = {
    "B": "1",
    "F": "1",
    "P": "1",
    "V": "1",
    "C": "2",
    "G": "2",
    "J": "2",
    "K": "2",
    "Q": "2",
    "S": "2",
    "X": "2",
    "Z": "2",
    "D": "3",
    "T": "3",
    "L": "4",
    "M": "5",
    "N": "5",
    "R": "6",
}


def soundex(value: str) -> str:
    """Return a four-character Soundex code for ASCII-foldable letters."""

    letters = [ch.upper() for ch in ascii_fold(value) if ch.isalpha()]
    if not letters:
        return ""
    first = letters[0]
    digits: list[str] = []
    previous = _SOUNDEX_CODES.get(first, "")
    for letter in letters[1:]:
        code = _SOUNDEX_CODES.get(letter, "")
        if code:
            if code != previous:
                digits.append(code)
            previous = code
            if len(digits) == 3:
                break
        elif letter not in {"H", "W", "Y"}:
            previous = ""
    return first + "".join(digits).ljust(3, "0")


@dataclass(frozen=True)
class NameMatch:
    similarity: float
    rarity: float
    strength: float
    guarded: bool
    exact: bool = False


_TOKEN_MATCH_FLOOR = 0.80
_NAME_MATCH_THRESHOLD = 0.72


def _token_similarity(left: str, right: str) -> float:
    if left == right:
        return 1.0
    score = jaro_winkler(left, right)
    # Soundex may only corroborate strings that are already clearly similar.
    if score >= 0.85:
        left_code = soundex(left)
        if left_code and left_code == soundex(right):
            score = min(1.0, score + 0.05)
    return score


def _token_alignment_similarity(left_tokens: list[str], right_tokens: list[str]) -> float:
    if not left_tokens or not right_tokens:
        return 0.0
    left_best = [
        max(_token_similarity(token, other) for other in right_tokens) for token in left_tokens
    ]
    right_best = [
        max(_token_similarity(token, other) for other in left_tokens) for token in right_tokens
    ]
    matched_left = sum(1 for value in left_best if value >= _TOKEN_MATCH_FLOOR) / len(left_best)
    matched_right = sum(1 for value in right_best if value >= _TOKEN_MATCH_FLOOR) / len(right_best)
    coverage = min(matched_left, matched_right)
    if coverage <= 0.0:
        return 0.0
    average_best = ((sum(left_best) / len(left_best)) + (sum(right_best) / len(right_best))) / 2.0
    weakest = min(min(left_best), min(right_best))
    return clamp01(average_best * coverage * (0.6 + 0.4 * weakest))


def name_similarity(left: str, right: str) -> float:
    """Token-aligned fuzzy name similarity with ASCII-fold and rarity guards."""

    left_normalized = " ".join(tokenize_name(left))
    right_normalized = " ".join(tokenize_name(right))
    if not left_normalized or not right_normalized:
        return 0.0
    if left_normalized == right_normalized:
        return 1.0
    if not (ascii_fold_survives(left) and ascii_fold_survives(right)):
        return 0.0
    left_tokens = tokenize_name(ascii_fold(left))
    right_tokens = tokenize_name(ascii_fold(right))
    return _token_alignment_similarity(left_tokens, right_tokens)


def match_names(left: str, right: str) -> NameMatch:
    """Compare two names and derive the fuzzy-name signal strength."""

    left_normalized = " ".join(tokenize_name(left))
    right_normalized = " ".join(tokenize_name(right))
    if not left_normalized or not right_normalized:
        return NameMatch(similarity=0.0, rarity=0.0, strength=0.0, guarded=False)
    exact = left_normalized == right_normalized
    left_rarity = name_rarity(left)
    right_rarity = name_rarity(right)
    rarity = clamp01((left_rarity + right_rarity) / 2.0)
    if exact:
        similarity = 1.0
        guarded = True
    else:
        guarded = ascii_fold_survives(left) and ascii_fold_survives(right)
        similarity = name_similarity(left, right)
    if similarity < _NAME_MATCH_THRESHOLD:
        return NameMatch(
            similarity=round(similarity, 4),
            rarity=rarity,
            strength=0.0,
            guarded=guarded,
            exact=exact,
        )
    rarity_factor = 0.35 + 0.65 * rarity
    strength = clamp01(similarity * rarity_factor)
    return NameMatch(
        similarity=round(similarity, 4),
        rarity=rarity,
        strength=round(strength, 4),
        guarded=guarded,
        exact=exact,
    )
