"""Local OpenSanctions name screening (opt-in, no bundled or downloaded data).

The user downloads an OpenSanctions ``targets.simple.csv`` file separately and
points ``SCOUT_OPENSANCTIONS_CSV`` at it. This module streams a bounded number
of rows and returns name-similarity *leads* only. It never returns a boolean
sanctions verdict or label and never downloads or bundles the dataset.

Matching is implemented locally with legal-form suffix stripping, Soundex token
blocking, and Jaro-Winkler / weakest-token scoring. Bands: weak >= 50, strong
>= 70 (0-100 scale). OpenSanctions data is CC-BY-NC 4.0 (non-commercial;
attribution required).
"""

from __future__ import annotations

import csv
import os
import re
import unicodedata
from pathlib import Path
from typing import Any

from .errors import OsintToolError

OPENSANCTIONS_CSV_ENV = "SCOUT_OPENSANCTIONS_CSV"
MAX_SCAN_ROWS = 500_000
MAX_RESULTS_CAP = 50
DEFAULT_MAX_RESULTS = 10
WEAK_THRESHOLD = 50
STRONG_THRESHOLD = 70
DATASET_LICENSE = "CC-BY-NC 4.0 (non-commercial; attribution required)"
DATASET_NOTICE = (
    "OpenSanctions targets.simple.csv is CC-BY-NC 4.0 (non-commercial; attribution "
    "required). No data is bundled or auto-downloaded. Hits are name-similarity leads "
    "for analyst review only, not legal findings or a determination of any kind."
)
ALLOWED_SCHEMAS = frozenset({"organization", "company", "publicbody", "legalentity", "person"})

# Common legal-form tokens stripped from names wherever they occur.
_LEGAL_SUFFIX_TOKENS = frozenset(
    {
        "ab",
        "ag",
        "anonima",
        "anonimo",
        "aps",
        "as",
        "asa",
        "bhd",
        "bv",
        "co",
        "company",
        "corp",
        "corporation",
        "cv",
        "dd",
        "de",
        "doo",
        "eireli",
        "eurl",
        "gmbh",
        "inc",
        "incorporated",
        "kabushiki",
        "kft",
        "kg",
        "kgaa",
        "kk",
        "limitada",
        "limited",
        "llc",
        "llp",
        "lp",
        "ltd",
        "ltda",
        "nv",
        "nyrt",
        "oao",
        "ohg",
        "ooo",
        "oy",
        "oyj",
        "pao",
        "plc",
        "pte",
        "pty",
        "sa",
        "sac",
        "sae",
        "sarl",
        "sas",
        "sasu",
        "sc",
        "scp",
        "sdn",
        "sl",
        "sld",
        "srl",
        "sro",
        "tbk",
        "ug",
        "zao",
        "zrt",
    }
)
_DOTTED_LEGAL_RE = re.compile(
    r"(?i)\b(?:s\.?\s?a\.?\s?r\.?\s?l|s\.?\s?a\.?\s?s|s\.?\s?p\.?\s?a|"
    r"s\.?\s?r\.?\s?l|s\.?\s?a|s\.?\s?l|b\.?\s?v|n\.?\s?v|p\.?\s?l\.?\s?c|"
    r"l\.?\s?l\.?\s?c|l\.?\s?l\.?\s?p|p\.?\s?t\.?\s?y|p\.?\s?t\.?\s?e|"
    r"a\.?\s?g|k\.?\s?k)\.?(?=\W|$)"
)
_SOUNDEX_GROUPS: dict[str, str] = {}
for _letters, _digit in (
    ("BFPV", "1"),
    ("CGJKQSXZ", "2"),
    ("DT", "3"),
    ("L", "4"),
    ("MN", "5"),
    ("R", "6"),
):
    for _letter in _letters:
        _SOUNDEX_GROUPS[_letter] = _digit
_VOWELS = frozenset("AEIOUY")


def _ascii_fold(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def normalize_name(value: str) -> str:
    """Normalize a name and strip legal-form tokens wherever they occur."""

    text = _DOTTED_LEGAL_RE.sub(" ", _ascii_fold(value).lower())
    text = text.replace("&", " and ")
    text = re.sub(r"[^a-z0-9]+", " ", text)
    raw_tokens = [token for token in text.split() if token]
    stripped = [token for token in raw_tokens if token not in _LEGAL_SUFFIX_TOKENS]
    if stripped:
        return " ".join(stripped)
    return " ".join(raw_tokens)


def name_tokens(value: str) -> list[str]:
    """Return normalized name tokens after legal suffix stripping."""

    return normalize_name(value).split()


def soundex(token: str) -> str:
    """Return a 4-character Soundex code for an ASCII letter token."""

    letters = [ch for ch in _ascii_fold(token).upper() if ch.isalpha()]
    if not letters:
        return _ascii_fold(token).lower()
    first = letters[0]
    encoded = [first]
    previous = _SOUNDEX_GROUPS.get(first, "")
    for char in letters[1:]:
        if char in {"H", "W"}:
            continue
        if char in _VOWELS:
            previous = ""
            continue
        digit = _SOUNDEX_GROUPS.get(char, "")
        if digit and digit != previous:
            encoded.append(digit)
        previous = digit
    padded = "".join(encoded)[:4].ljust(4, "0")
    return padded


def jaro_winkler(left: str, right: str) -> float:
    """Compute Jaro-Winkler similarity in the 0.0-1.0 range."""

    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    len_left = len(left)
    len_right = len(right)
    match_distance = max(len_left, len_right) // 2 - 1
    if match_distance < 0:
        match_distance = 0
    left_matches = [False] * len_left
    right_matches = [False] * len_right
    matches = 0
    for i, ch_left in enumerate(left):
        start = max(i - match_distance, 0)
        end = min(i + match_distance + 1, len_right)
        for j in range(start, end):
            if right_matches[j] or right[j] != ch_left:
                continue
            left_matches[i] = True
            right_matches[j] = True
            matches += 1
            break
    if matches == 0:
        return 0.0
    transpositions = 0
    k = 0
    for i, matched in enumerate(left_matches):
        if not matched:
            continue
        while not right_matches[k]:
            k += 1
        if left[i] != right[k]:
            transpositions += 1
        k += 1
    transpositions //= 2
    jaro = (matches / len_left + matches / len_right + (matches - transpositions) / matches) / 3.0
    prefix = 0
    for ch_left, ch_right in zip(left, right, strict=False):
        if ch_left != ch_right or prefix >= 4:
            break
        prefix += 1
    return float(min(1.0, jaro + prefix * 0.1 * (1.0 - jaro)))


def _tokens_blockable(query_tokens: list[str], candidate_tokens: list[str]) -> bool:
    query_soundex = {soundex(token) for token in query_tokens}
    candidate_soundex = {soundex(token) for token in candidate_tokens}
    if query_soundex & candidate_soundex:
        return True
    query_set = set(query_tokens)
    return any(token in query_set for token in candidate_tokens)


def _csv_cell(row: list[str], columns: dict[str, int], name: str) -> str:
    index = columns.get(name)
    if index is None or index >= len(row):
        return ""
    return row[index]


def match_score(query_name: str, candidate_name: str) -> int:
    """Return a 0-100 name similarity score using JW + weakest-token matching."""

    query_tokens = name_tokens(query_name)
    candidate_tokens = name_tokens(candidate_name)
    if not query_tokens or not candidate_tokens:
        return 0
    if not _tokens_blockable(query_tokens, candidate_tokens):
        return 0
    ordered_full = (
        jaro_winkler(" ".join(sorted(query_tokens)), " ".join(sorted(candidate_tokens))) * 100.0
    )
    token_scores: list[float] = []
    for query_token in query_tokens:
        best = max(
            (jaro_winkler(query_token, candidate_token) for candidate_token in candidate_tokens),
            default=0.0,
        )
        token_scores.append(best * 100.0)
    weakest = min(token_scores)
    return round(min(ordered_full, weakest))


def _split_list(value: str | None) -> list[str]:
    if not value:
        return []
    items = [item.strip() for item in re.split(r"[;|]+", value) if item.strip()]
    return items


def _split_aliases(value: str | None) -> list[str]:
    if not value:
        return []
    aliases = [item.strip() for item in re.split(r"[;\n|]+", value) if item.strip()]
    return aliases


def _band(score: int) -> str:
    return "strong" if score >= STRONG_THRESHOLD else "weak"


def _csv_path_instruction() -> str:
    return (
        f"{OPENSANCTIONS_CSV_ENV} is not configured. Download the OpenSanctions "
        "targets.simple.csv dataset separately (for example from "
        "https://www.opensanctions.org/datasets/default/), save it locally, and set "
        f"{OPENSANCTIONS_CSV_ENV} to that file path. Scout never bundles or "
        "auto-downloads the dataset. Dataset license: "
        f"{DATASET_LICENSE}. Attribution is required and use is non-commercial."
    )


def _resolve_csv_path(csv_path: str | Path | None) -> Path:
    configured = csv_path if csv_path is not None else os.environ.get(OPENSANCTIONS_CSV_ENV, "")
    raw = str(configured).strip() if configured is not None else ""
    if not raw:
        raise OsintToolError(_csv_path_instruction())
    path = Path(raw).expanduser()
    if not path.exists() or not path.is_file():
        raise OsintToolError(
            f"OpenSanctions CSV file was not found at {path}. {_csv_path_instruction()}"
        )
    return path


def sanctions_screen(
    name: str,
    max_results: int = DEFAULT_MAX_RESULTS,
    *,
    csv_path: str | Path | None = None,
) -> dict[str, Any]:
    """Screen a name against a local OpenSanctions simple CSV dataset.

    Returns scored name-similarity leads only; never a boolean verdict.
    """

    query = name.strip() if isinstance(name, str) else ""
    if not query:
        raise OsintToolError("name must be a non-empty string")
    if len(query) > 500:
        raise OsintToolError("name exceeds 500 character limit")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise OsintToolError("max_results must be an integer")
    if max_results < 1:
        raise OsintToolError("max_results must be at least 1")
    limit = min(max_results, MAX_RESULTS_CAP)
    path = _resolve_csv_path(csv_path)

    hits: list[dict[str, Any]] = []
    rows_scanned = 0
    scan_truncated = False
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle, strict=True)
            try:
                header = next(reader)
            except StopIteration as exc:
                raise OsintToolError(
                    f"OpenSanctions CSV at {path} is empty or malformed (no header row)."
                ) from exc
            columns = {column.strip().lower(): index for index, column in enumerate(header)}
            if "name" not in columns:
                raise OsintToolError(
                    f"OpenSanctions CSV at {path} is malformed: missing required 'name' column."
                )
            for row in reader:
                if rows_scanned >= MAX_SCAN_ROWS:
                    scan_truncated = True
                    break
                rows_scanned += 1
                if not row:
                    continue
                schema_raw = _csv_cell(row, columns, "schema").strip()
                schema_key = re.sub(r"[^a-z]", "", schema_raw.lower())
                if schema_key not in ALLOWED_SCHEMAS:
                    continue
                candidate_name = _csv_cell(row, columns, "name").strip()
                if not candidate_name:
                    continue
                best_score = 0
                matched_name = candidate_name
                candidates = [candidate_name, *_split_aliases(_csv_cell(row, columns, "aliases"))]
                for candidate in candidates:
                    score = match_score(query, candidate)
                    if score > best_score:
                        best_score = score
                        matched_name = candidate
                if best_score < WEAK_THRESHOLD:
                    continue
                hit = {
                    "id": _csv_cell(row, columns, "id").strip(),
                    "name": candidate_name,
                    "matched_name": matched_name,
                    "schema": schema_raw,
                    "countries": _split_list(_csv_cell(row, columns, "countries")),
                    "programs": _split_list(_csv_cell(row, columns, "programs")),
                    "score": best_score,
                    "band": _band(best_score),
                    "source_url": _csv_cell(row, columns, "source_url").strip() or None,
                }
                hits.append(hit)
                if len(hits) > MAX_RESULTS_CAP * 4:
                    hits.sort(key=lambda item: (-int(item["score"]), str(item["name"]).lower()))
                    del hits[MAX_RESULTS_CAP:]
    except OsintToolError:
        raise
    except (OSError, UnicodeError, csv.Error) as exc:
        raise OsintToolError(
            f"OpenSanctions CSV at {path} is unreadable or malformed: {exc}. "
            f"Dataset license: {DATASET_LICENSE}."
        ) from exc

    hits.sort(key=lambda item: (-int(item["score"]), str(item["name"]).lower()))
    bounded_hits = hits[:limit]
    return {
        "query": query,
        "screened": True,
        "hit_count": len(bounded_hits),
        "hits": bounded_hits,
        "rows_scanned": rows_scanned,
        "scan_truncated": scan_truncated,
        "max_results": limit,
        "dataset_license": DATASET_LICENSE,
        "dataset_notice": DATASET_NOTICE,
        "source": "opensanctions_local_csv",
    }
