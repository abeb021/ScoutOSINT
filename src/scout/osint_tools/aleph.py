"""Passive search of OCCRP Aleph public collections.

Uses the Aleph v2 entities API with an ``ALEPH_API_KEY`` (sent as
``Authorization: ApiKey <key>``). Only public collections are returned: any
result whose collection is marked restricted is skipped. Results are normalized
hits with collection attribution, a Person-record disclaimer where relevant,
and a license/terms notice. API keys are redacted from errors and never echoed.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

import httpx

from .errors import OsintToolError
from .http_apis import DEFAULT_TIMEOUT, _api_key, _collapse, _number_or_none, _request_json

ALEPH_API_KEY_ENV = "ALEPH_API_KEY"
ALEPH_ENTITIES_URL = "https://aleph.occrp.org/api/2/entities"
ALEPH_ENTITY_BASE_URL = "https://aleph.occrp.org/entities"
ALEPH_SCHEMATA = ("Company", "Organization", "LegalEntity", "Person")
MAX_QUERY_CHARS = 300
MAX_RESULTS_CAP = 50
DEFAULT_MAX_RESULTS = 10
PERSON_DISCLAIMER = (
    "Person-schema records in Aleph may refer to individuals and can include "
    "unverified or false matches; treat them as leads requiring corroboration, "
    "not as evidence of wrongdoing."
)
TERMS_NOTICE = (
    "OCCRP Aleph aggregates third-party collections with differing licenses and "
    "terms; verify the source collection, attribution requirements, and usage "
    "terms before relying on or republishing any result."
)


def _entity_name(item: dict[str, Any]) -> str:
    raw_name = item.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        return _collapse(raw_name)
    properties = item.get("properties")
    if isinstance(properties, dict):
        prop_name = properties.get("name")
        if isinstance(prop_name, str) and prop_name.strip():
            return _collapse(prop_name)
        if isinstance(prop_name, list):
            for entry in prop_name:
                if isinstance(entry, str) and entry.strip():
                    return _collapse(entry)
    return "Unnamed"


def _entity_url(item: dict[str, Any], entity_id: str) -> str | None:
    links = item.get("links")
    if isinstance(links, dict):
        self_link = links.get("self")
        if isinstance(self_link, str) and self_link.strip().startswith(("http://", "https://")):
            return self_link.strip()
    if entity_id:
        return f"{ALEPH_ENTITY_BASE_URL}/{quote(entity_id, safe='')}"
    return None


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return False


def _collection_info(item: dict[str, Any]) -> tuple[str | None, str | None, bool]:
    collection = item.get("collection")
    if not isinstance(collection, dict):
        return None, None, False
    restricted = _truthy(collection.get("restricted"))
    label_raw = collection.get("label") or collection.get("name") or collection.get("id")
    label = _collapse(label_raw) if isinstance(label_raw, str) and label_raw.strip() else None
    id_raw = collection.get("id")
    collection_id = _collapse(id_raw) if isinstance(id_raw, str) and id_raw.strip() else None
    return label, collection_id, restricted


def aleph_search(
    query: str,
    max_results: int = DEFAULT_MAX_RESULTS,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Search OCCRP Aleph public collections and return normalized public hits."""

    cleaned_query = query.strip() if isinstance(query, str) else ""
    if not cleaned_query:
        raise OsintToolError("query must be a non-empty string")
    if len(cleaned_query) > MAX_QUERY_CHARS:
        raise OsintToolError(f"query exceeds {MAX_QUERY_CHARS} character limit")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise OsintToolError("max_results must be an integer")
    if max_results < 1:
        raise OsintToolError("max_results must be at least 1")
    limit = min(max_results, MAX_RESULTS_CAP)
    resolved_key = api_key if api_key is not None else os.environ.get(ALEPH_API_KEY_ENV, "")
    key = _api_key(resolved_key, ALEPH_API_KEY_ENV, "aleph_search")
    headers = {
        "Authorization": f"ApiKey {key}",
        "Accept": "application/json",
    }
    params = {
        "q": cleaned_query,
        "limit": str(limit),
        "filter:schemata": ",".join(ALEPH_SCHEMATA),
    }
    _, payload = _request_json(
        "OCCRP Aleph",
        ALEPH_ENTITIES_URL,
        headers=headers,
        params=params,
        client=client,
        timeout=timeout,
        secret=key,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("OCCRP Aleph returned an unexpected response shape")
    raw_results = payload.get("results")
    if raw_results is None:
        raw_results = payload.get("items")
    if not isinstance(raw_results, list):
        raise OsintToolError("OCCRP Aleph response did not include a results list")
    hits: list[dict[str, Any]] = []
    restricted_skipped = 0
    has_person = False
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        collection_label, collection_id, restricted = _collection_info(item)
        if restricted or _truthy(item.get("restricted")):
            restricted_skipped += 1
            continue
        entity_id_raw = item.get("id")
        entity_id = str(entity_id_raw).strip() if entity_id_raw is not None else ""
        schema_raw = item.get("schema")
        schema = str(schema_raw).strip() if schema_raw is not None else ""
        hit: dict[str, Any] = {
            "id": entity_id,
            "name": _entity_name(item),
            "schema": schema,
            "collection": collection_label,
            "collection_id": collection_id,
            "url": _entity_url(item, entity_id),
            "score": _number_or_none(
                item.get("score") if item.get("score") is not None else item.get("_score")
            ),
            "public_collection": True,
        }
        if schema.lower() == "person":
            has_person = True
            hit["disclaimer"] = PERSON_DISCLAIMER
        hits.append(hit)
        if len(hits) >= limit:
            break
    total_raw = payload.get("total")
    total = (
        int(total_raw) if isinstance(total_raw, int) and not isinstance(total_raw, bool) else None
    )
    notes = [
        "Only results from public (non-restricted) collections are returned.",
        TERMS_NOTICE,
    ]
    if has_person:
        notes.append(PERSON_DISCLAIMER)
    if restricted_skipped:
        notes.append(f"Skipped {restricted_skipped} restricted-collection result(s).")
    return {
        "query": cleaned_query,
        "source": "aleph",
        "public_only": True,
        "hit_count": len(hits),
        "hits": hits,
        "total": total,
        "restricted_skipped": restricted_skipped,
        "person_disclaimer": PERSON_DISCLAIMER if has_person else None,
        "license_notice": TERMS_NOTICE,
        "terms_notice": TERMS_NOTICE,
        "notes": notes,
    }
