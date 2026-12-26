"""Opt-in Ethereum/EVM on-chain lookup (read-only RPC + Etherscan v2).

This module is disabled/hidden in the passive-by-default MCP server unless
``SCOUT_OSINT_ALLOW_ONCHAIN=1`` or ``--allow-onchain`` is used. It performs
read-only RPC ``eth_call`` requests (ENS resolution and an optional Chainalysis
sanctions-oracle check), Etherscan v2 account activity/balance lookups, local
OpenSanctions CryptoWallet CSV membership checks, optional local label lookup,
and bounded one-hop counterparty exposure checks.

Results are membership facts and leads, never taint/clustering/attribution
verdicts. Network requests use bounded timeouts (10s max) and response sizes
(~2 MB). Secrets (API keys and RPC URLs) are redacted from error text.
"""

from __future__ import annotations

import csv
import json
import os
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from .errors import OsintToolError
from .http_apis import (
    DEFAULT_TIMEOUT,
    MAX_RESPONSE_BYTES,
    _collapse,
    _redact,
    _request_json,
    _short,
)

ALLOW_ONCHAIN_ENV = "SCOUT_OSINT_ALLOW_ONCHAIN"
ETH_RPC_URL_ENV = "ETH_RPC_URL"
ETHERSCAN_API_KEY_ENV = "ETHERSCAN_API_KEY"
OPENSANCTIONS_CSV_ENV = "SCOUT_OPENSANCTIONS_CSV"
ONCHAIN_LABELS_ENV = "SCOUT_ONCHAIN_LABELS_FILE"

ENS_REGISTRY_ADDRESS = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e"
ENS_RESOLVER_SELECTOR = "0178b8bf"
ENS_ADDR_SELECTOR = "3b3b57de"
CHAINALYSIS_ORACLE_ADDRESS = "0x40c57923924b5c5c5455c48d93317139addac8fb"
ETHERSCAN_V2_URL = "https://api.etherscan.io/v2/api"
ETHERSCAN_EXPLORER_URL = "https://etherscan.io/address"

MAX_TIMEOUT = 10.0
MAX_TX = 10
MAX_ACTIVITY_COUNTERPARTIES = 10
MAX_EXPOSURE_COUNTERPARTIES = 5
MAX_ORACLE_COUNTERPARTIES = 3
MAX_SCAN_ROWS = 500_000
MAX_SANCTIONS_HITS = 25
DATA_LICENSE = "CC-BY-NC 4.0 (non-commercial; attribution required)"

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ENS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MASK64 = (1 << 64) - 1

_ROUND_CONSTANTS = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_ROTATION_OFFSETS = (
    0,
    1,
    62,
    28,
    27,
    36,
    44,
    6,
    55,
    20,
    3,
    10,
    43,
    25,
    39,
    41,
    45,
    15,
    21,
    8,
    18,
    2,
    61,
    56,
    14,
)


def _rotate_left(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for round_index in range(24):
        column_parity = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        theta = [
            column_parity[(x - 1) % 5] ^ _rotate_left(column_parity[(x + 1) % 5], 1)
            for x in range(5)
        ]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= theta[x]
        lanes = [0] * 25
        for x in range(5):
            for y in range(5):
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate_left(
                    state[x + 5 * y], _ROTATION_OFFSETS[x + 5 * y]
                )
        for x in range(5):
            for y in range(5):
                index = x + 5 * y
                state[index] = (
                    lanes[index]
                    ^ ((~lanes[((x + 1) % 5) + 5 * y] & _MASK64) & lanes[((x + 2) % 5) + 5 * y])
                ) & _MASK64
        state[0] ^= _ROUND_CONSTANTS[round_index]


def keccak256(data: bytes | str) -> bytes:
    """Pure-Python Ethereum Keccak-256 (original Keccak padding 0x01)."""

    raw = data.encode("utf-8") if isinstance(data, str) else data
    rate = 136
    padded = bytearray(raw)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane_index in range(rate // 8):
            start = lane_index * 8
            state[lane_index] ^= int.from_bytes(block[start : start + 8], "little")
        _keccak_f1600(state)
    output = b"".join(state[i].to_bytes(8, "little") for i in range(4))
    return output


def namehash(name: str) -> str:
    """Return the EIP-137 namehash of an ENS name as a 0x-prefixed hex string."""

    normalized = name.strip().lower().rstrip(".")
    node = b"\x00" * 32
    if normalized:
        for label in reversed(normalized.split(".")):
            node = keccak256(node + keccak256(label.encode("utf-8")))
    return "0x" + node.hex()


IS_SANCTIONED_SELECTOR = keccak256(b"isSanctioned(address)")[:4].hex()


def _normalize_target(target: str) -> tuple[str, str]:
    raw = target.strip() if isinstance(target, str) else ""
    if not raw:
        raise OsintToolError("target must be a 0x-prefixed 40-hex EVM address or ENS name")
    if _ADDRESS_RE.fullmatch(raw):
        return "address", raw.lower()
    candidate = raw.lower().rstrip(".")
    if "." in candidate and len(candidate) <= 253:
        labels = candidate.split(".")
        if all(_ENS_LABEL_RE.fullmatch(label) for label in labels):
            return "ens", candidate
    raise OsintToolError(
        f"invalid target {target!r}: expected a 0x-prefixed 40-hex EVM address or an "
        "ENS name such as vitalik.eth"
    )


def _rpc_url_from_env(rpc_url: str | None) -> str:
    """Return a validated operator-configured JSON-RPC URL.

    ``ETH_RPC_URL`` (or an explicit ``rpc_url``) is trusted local operator
    configuration, not attacker-controlled tool input, so loopback/private
    RPC endpoints are intentionally allowed for local nodes. Only http(s) URLs
    with a hostname and no embedded credentials are accepted; the full URL is
    still treated as a secret for redaction because providers often embed API
    keys in the path/query. Operators are responsible for pointing this at a
    trusted endpoint (SSRF implications are equivalent to configuring any
    outbound client URL).
    """

    value = rpc_url if rpc_url is not None else os.environ.get(ETH_RPC_URL_ENV, "")
    cleaned = value.strip() if isinstance(value, str) else ""
    if not cleaned:
        return ""
    if len(cleaned) > 2048:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL exceeds maximum length of 2048 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise OsintToolError(
            f"{ETH_RPC_URL_ENV} URL must not contain whitespace or control characters"
        )
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL is invalid: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL must use http or https")
    if not parsed.hostname:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL is missing a hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL must not include embedded credentials")
    if port == 0:
        raise OsintToolError(f"{ETH_RPC_URL_ENV} URL port must be between 1 and 65535")
    return cleaned


def _rpc_call(
    client: httpx.Client | None,
    rpc_url: str,
    method: str,
    params: list[Any],
    *,
    timeout: float,
) -> Any:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    _, payload = _request_json(
        "EVM RPC",
        rpc_url,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        params=None,
        client=client,
        timeout=timeout,
        secret=rpc_url,
        method="POST",
        json_body=body,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("EVM RPC returned an unexpected response shape")
    if payload.get("error") is not None:
        detail = _short(_redact(str(payload["error"]), rpc_url), 240)
        raise OsintToolError(f"EVM RPC returned an error: {detail}")
    return payload.get("result")


def _eth_call(
    client: httpx.Client | None,
    rpc_url: str,
    to_address: str,
    data_hex: str,
    *,
    timeout: float,
) -> str:
    result = _rpc_call(
        client,
        rpc_url,
        "eth_call",
        [{"to": to_address, "data": f"0x{data_hex}"}, "latest"],
        timeout=timeout,
    )
    if not isinstance(result, str) or not result.startswith("0x"):
        raise OsintToolError("EVM RPC eth_call returned no hex result")
    return result


def _decode_address_result(result: str) -> str | None:
    raw = result[2:] if result.startswith("0x") else result
    if len(raw) < 40:
        return None
    address_hex = raw[-40:]
    try:
        value = int(address_hex, 16)
    except ValueError:
        return None
    if value == 0:
        return None
    return "0x" + address_hex.lower()


def resolve_ens(
    name: str,
    *,
    client: httpx.Client | None = None,
    rpc_url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> str | None:
    """Resolve an ENS name via registry ``resolver(bytes32)`` + resolver ``addr(bytes32)``."""

    _, normalized_name = _normalize_target(name)
    url = _rpc_url_from_env(rpc_url)
    if not url:
        raise OsintToolError(
            f"{ETH_RPC_URL_ENV} is not set; set {ETH_RPC_URL_ENV} to an Ethereum JSON-RPC "
            "endpoint URL to resolve ENS names"
        )
    node = namehash(normalized_name)
    node_hex = node[2:]
    resolver_result = _eth_call(
        client,
        url,
        ENS_REGISTRY_ADDRESS,
        ENS_RESOLVER_SELECTOR + node_hex,
        timeout=timeout,
    )
    resolver_address = _decode_address_result(resolver_result)
    if resolver_address is None:
        return None
    address_result = _eth_call(
        client,
        url,
        resolver_address,
        ENS_ADDR_SELECTOR + node_hex,
        timeout=timeout,
    )
    return _decode_address_result(address_result)


def _query_sanctions_oracle(
    address: str,
    *,
    client: httpx.Client | None,
    rpc_url: str,
    timeout: float,
) -> bool:
    data = IS_SANCTIONED_SELECTOR + "0" * 24 + address[2:].lower()
    result = _eth_call(client, rpc_url, CHAINALYSIS_ORACLE_ADDRESS, data, timeout=timeout)
    raw = result[2:] if result.startswith("0x") else result
    if not raw:
        raise OsintToolError("sanctions oracle returned an empty result")
    try:
        value = int(raw[:64], 16) if len(raw) >= 64 else int(raw, 16)
    except ValueError as exc:
        raise OsintToolError("sanctions oracle returned malformed bool data") from exc
    return value != 0


def _etherscan_call(
    action: str,
    address: str,
    api_key: str,
    *,
    client: httpx.Client | None,
    timeout: float,
) -> Any:
    params: dict[str, str] = {
        "chainid": "1",
        "module": "account",
        "action": action,
        "address": address,
        "apikey": api_key,
    }
    if action == "txlist":
        params.update({"page": "1", "offset": str(MAX_TX), "sort": "desc"})
    elif action == "balance":
        params["tag"] = "latest"
    _, payload = _request_json(
        "Etherscan v2",
        ETHERSCAN_V2_URL,
        headers={"Accept": "application/json"},
        params=params,
        client=client,
        timeout=timeout,
        secret=api_key,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("Etherscan v2 returned an unexpected response shape")
    status = str(payload.get("status", ""))
    result = payload.get("result")
    if status == "0":
        if action == "txlist" and isinstance(result, list):
            return result
        if action == "txlist" and isinstance(result, str) and "no transactions" in result.lower():
            return []
        message = payload.get("message")
        detail = message if message else result
        raise OsintToolError(
            f"Etherscan v2 {action} error: {_short(_redact(str(detail), api_key), 240)}"
        )
    return result


def _wei_to_eth(value: str) -> str | None:
    try:
        amount = Decimal(value) / Decimal(10**18)
    except (InvalidOperation, ValueError):
        return None
    text = format(amount, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError:
            return None
    return None


def _normalize_transaction(raw: Any, address: str) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    tx_hash = str(raw.get("hash") or "").strip()
    from_address = str(raw.get("from") or "").strip().lower()
    to_address = str(raw.get("to") or "").strip().lower()
    if not (tx_hash or from_address or to_address):
        return None
    value_raw = raw.get("value")
    value_wei = str(value_raw).strip() if value_raw is not None else "0"
    if not value_wei:
        value_wei = "0"
    return {
        "hash": tx_hash,
        "from": from_address,
        "to": to_address,
        "value_wei": value_wei,
        "value_eth": _wei_to_eth(value_wei),
        "block_number": _int_or_none(raw.get("blockNumber")),
        "timestamp": _int_or_none(raw.get("timeStamp")),
        "is_error": _int_or_none(raw.get("isError")) == 1
        if raw.get("isError") is not None
        else None,
        "direction": "in" if to_address == address else "out",
    }


def _collect_counterparties(
    transactions: list[dict[str, Any]], address: str, *, maximum: int
) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for tx in transactions:
        for field in ("from", "to"):
            candidate = str(tx.get(field) or "").lower()
            if candidate == address or not _ADDRESS_RE.fullmatch(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            result.append(candidate)
            if len(result) >= maximum:
                return result
    return result


def _activity_unavailable(address: str, message: str) -> dict[str, Any]:
    return {
        "available": False,
        "error": message,
        "transactions": [],
        "transaction_count": 0,
        "counterparties": [],
        "balance_wei": None,
        "balance_eth": None,
        "balance": None,
        "explorer_url": f"{ETHERSCAN_EXPLORER_URL}/{address}",
    }


def _fetch_activity(
    address: str,
    *,
    api_key: str,
    client: httpx.Client | None,
    timeout: float,
    notes: list[str],
) -> dict[str, Any]:
    if not api_key:
        message = (
            f"{ETHERSCAN_API_KEY_ENV} is not set; set {ETHERSCAN_API_KEY_ENV} in the "
            "environment to fetch account activity and balance via Etherscan v2"
        )
        notes.append(message)
        return _activity_unavailable(address, message)
    try:
        raw_txs = _etherscan_call("txlist", address, api_key, client=client, timeout=timeout)
    except OsintToolError as exc:
        message = _redact(str(exc), api_key)
        notes.append(f"Etherscan txlist unavailable: {message}")
        raw_txs = None
    transactions: list[dict[str, Any]] = []
    if isinstance(raw_txs, list):
        for entry in raw_txs:
            normalized = _normalize_transaction(entry, address)
            if normalized is None:
                continue
            transactions.append(normalized)
            if len(transactions) >= MAX_TX:
                break
    if raw_txs is not None and not isinstance(raw_txs, list):
        notes.append("Etherscan txlist returned an unexpected result shape.")

    balance_wei: str | None = None
    try:
        raw_balance = _etherscan_call("balance", address, api_key, client=client, timeout=timeout)
        if isinstance(raw_balance, str) and raw_balance.strip():
            balance_wei = raw_balance.strip()
        elif isinstance(raw_balance, int) and not isinstance(raw_balance, bool):
            balance_wei = str(raw_balance)
    except OsintToolError as exc:
        notes.append(f"Etherscan balance unavailable: {_redact(str(exc), api_key)}")

    balance_eth = _wei_to_eth(balance_wei) if balance_wei is not None else None
    return {
        "available": raw_txs is not None or balance_wei is not None,
        "error": None if raw_txs is not None or balance_wei is not None else notes[-1],
        "transactions": transactions,
        "transaction_count": len(transactions),
        "counterparties": _collect_counterparties(
            transactions, address, maximum=MAX_ACTIVITY_COUNTERPARTIES
        ),
        "balance_wei": balance_wei,
        "balance_eth": balance_eth,
        "balance": balance_eth,
        "explorer_url": f"{ETHERSCAN_EXPLORER_URL}/{address}",
    }


def _split_csv_list(value: str) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in re.split(r"[;|]+", value) if item.strip()]


def _csv_cell(row: list[str], columns: dict[str, int], name: str) -> str:
    index = columns.get(name)
    if index is None or index >= len(row):
        return ""
    return row[index]


def _wallet_csv_path(csv_path: str | Path | None) -> tuple[Path | None, str | None]:
    configured = csv_path if csv_path is not None else os.environ.get(OPENSANCTIONS_CSV_ENV, "")
    raw = str(configured).strip() if configured is not None else ""
    if not raw:
        return None, (
            f"{OPENSANCTIONS_CSV_ENV} is not set; local OpenSanctions CryptoWallet "
            f"screening skipped. Dataset license: {DATA_LICENSE}."
        )
    path = Path(raw).expanduser()
    if not path.exists() or not path.is_file():
        return None, (
            f"OpenSanctions CSV file not found at {path}; local CryptoWallet screening "
            f"skipped. Dataset license: {DATA_LICENSE}."
        )
    return path, None


def _scan_crypto_wallet_csv(
    path: Path,
    addresses: set[str],
) -> tuple[bool, dict[str, list[dict[str, Any]]], str | None]:
    matches: dict[str, list[dict[str, Any]]] = {address: [] for address in addresses}
    if not addresses:
        return True, matches, None
    rows_scanned = 0
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle, strict=True)
            try:
                header = next(reader)
            except StopIteration:
                return False, matches, "OpenSanctions CSV is empty or malformed (no header)."
            columns = {column.strip().lower(): index for index, column in enumerate(header)}
            if "name" not in columns and "id" not in columns:
                return False, matches, "OpenSanctions CSV is malformed (missing name/id columns)."
            for row in reader:
                if rows_scanned >= MAX_SCAN_ROWS:
                    break
                rows_scanned += 1
                if not row:
                    continue
                schema_raw = _csv_cell(row, columns, "schema").strip()
                schema_key = re.sub(r"[^a-z]", "", schema_raw.lower())
                if schema_key != "cryptowallet":
                    continue
                candidate_name = _csv_cell(row, columns, "name").strip()
                fields = {
                    "name": candidate_name,
                    "aliases": _csv_cell(row, columns, "aliases").strip(),
                    "identifiers": _csv_cell(row, columns, "identifiers").strip(),
                }
                lowered = {key: value.lower() for key, value in fields.items() if value}
                if not lowered:
                    continue
                for address in addresses:
                    if len(matches[address]) >= MAX_SANCTIONS_HITS:
                        continue
                    for field_name, field_value in lowered.items():
                        if address not in field_value:
                            continue
                        matches[address].append(
                            {
                                "id": _csv_cell(row, columns, "id").strip(),
                                "name": candidate_name,
                                "matched_field": field_name,
                                "matched_value": _short(fields[field_name], 160),
                                "schema": schema_raw,
                                "countries": _split_csv_list(_csv_cell(row, columns, "countries")),
                                "programs": _split_csv_list(_csv_cell(row, columns, "programs")),
                                "source_url": _csv_cell(row, columns, "source_url").strip() or None,
                            }
                        )
                        break
    except (OSError, UnicodeError, csv.Error) as exc:
        return False, matches, f"OpenSanctions CSV is unreadable or malformed: {exc}"
    return True, matches, None


def _load_labels(labels_path: str | Path | None) -> tuple[dict[str, dict[str, Any]], str | None]:
    configured = labels_path if labels_path is not None else os.environ.get(ONCHAIN_LABELS_ENV, "")
    raw = str(configured).strip() if configured is not None else ""
    if not raw:
        return {}, None
    path = Path(raw).expanduser()
    if not path.exists() or not path.is_file():
        return {}, f"on-chain labels file not found at {path}; labels unavailable."
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {}, f"on-chain labels file is unreadable or invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return {}, "on-chain labels file must contain a JSON object keyed by address."
    entries: dict[str, dict[str, Any]] = {}
    for key, value in payload.items():
        if not isinstance(key, str) or not key.strip():
            continue
        address = key.strip().lower()
        if isinstance(value, dict):
            label_raw = value.get("label") or value.get("name") or ""
            label = _collapse(str(label_raw)) if label_raw is not None else ""
            category_raw = value.get("category")
            source_raw = value.get("source")
            category = str(category_raw).strip() if category_raw is not None else None
            source = str(source_raw).strip() if source_raw is not None else None
        elif isinstance(value, str):
            label = _collapse(value)
            category = None
            source = None
        else:
            continue
        if not label:
            continue
        entries[address] = {"label": label, "category": category, "source": source}
    return entries, None


def _entry_for_address(address: str, labels: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    entry = labels.get(address.lower())
    if entry is None:
        return []
    return [
        {
            "address": address.lower(),
            "label": entry["label"],
            "category": entry["category"],
            "source": entry["source"],
        }
    ]


def onchain_lookup(
    target: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    rpc_url: str | None = None,
    etherscan_api_key: str | None = None,
    csv_path: str | Path | None = None,
    labels_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run bounded read-only Ethereum mainnet lookups for an address or ENS name."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    bounded_timeout = min(float(timeout), MAX_TIMEOUT)
    target_type, normalized_target = _normalize_target(target)
    notes: list[str] = [
        "Read-only Ethereum mainnet lookups; results are leads and membership facts, "
        "not taint, clustering, attribution, or legal verdicts.",
        f"Response size is bounded (~{MAX_RESPONSE_BYTES // 1_000_000} MB) and timeouts "
        f"are capped at {MAX_TIMEOUT:g}s.",
    ]
    resolved_rpc_url = _rpc_url_from_env(rpc_url)
    ens_name: str | None = None
    if target_type == "ens":
        ens_name = normalized_target
        if not resolved_rpc_url:
            raise OsintToolError(
                f"{ETH_RPC_URL_ENV} is not set; ENS resolution for {normalized_target!r} "
                f"needs an Ethereum JSON-RPC endpoint. Set {ETH_RPC_URL_ENV} and retry."
            )
        try:
            resolved_address = resolve_ens(
                normalized_target,
                client=client,
                rpc_url=resolved_rpc_url,
                timeout=bounded_timeout,
            )
        except OsintToolError as exc:
            raise OsintToolError(
                f"ENS resolution failed for {normalized_target!r}: "
                f"{_redact(str(exc), resolved_rpc_url)}"
            ) from exc
        if resolved_address is None:
            raise OsintToolError(
                f"ENS name {normalized_target!r} did not resolve to an EVM address"
            )
        address = resolved_address
        notes.append(f"Resolved ENS name {normalized_target} to {address} via eth_call.")
    else:
        address = normalized_target

    # Etherscan v2 activity/balance (degrade gracefully with notes on error).
    key_env = (
        etherscan_api_key
        if etherscan_api_key is not None
        else os.environ.get(ETHERSCAN_API_KEY_ENV, "")
    )
    api_key = (
        key_env.strip()
        if isinstance(key_env, str) and not any(char.isspace() for char in key_env.strip())
        else ""
    )
    if (
        isinstance(key_env, str)
        and key_env.strip()
        and any(char.isspace() for char in key_env.strip())
    ):
        notes.append(f"{ETHERSCAN_API_KEY_ENV} contains invalid whitespace; skipped.")
    activity = _fetch_activity(
        address, api_key=api_key, client=client, timeout=bounded_timeout, notes=notes
    )

    counterparties_all = _collect_counterparties(
        activity["transactions"], address, maximum=MAX_ACTIVITY_COUNTERPARTIES
    )
    exposure_counterparties = counterparties_all[:MAX_EXPOSURE_COUNTERPARTIES]

    # Local OpenSanctions CryptoWallet CSV screening for target + counterparties.
    addresses_to_screen = {address, *exposure_counterparties}
    csv_file, csv_reason = _wallet_csv_path(csv_path)
    sanctions_map: dict[str, list[dict[str, Any]]] = {addr: [] for addr in addresses_to_screen}
    if csv_file is None:
        sanctions_screened = False
        sanctions_reason: str | None = csv_reason
    else:
        sanctions_screened, sanctions_map, scan_error = _scan_crypto_wallet_csv(
            csv_file, addresses_to_screen
        )
        sanctions_reason = scan_error
        if not sanctions_screened and scan_error is not None:
            notes.append(scan_error)
        elif sanctions_screened:
            notes.append(
                "Local OpenSanctions CryptoWallet membership screening ran against "
                f"{csv_file.name} ({DATA_LICENSE}); hits are membership facts, not verdicts."
            )
    sanctions_hits = sanctions_map.get(address, [])

    # Optional local labels for target + counterparties.
    labels, labels_reason = _load_labels(labels_path)
    if labels_reason:
        notes.append(labels_reason)
    target_labels = _entry_for_address(address, labels)
    mixer_hits = [
        entry
        for entry in target_labels
        if isinstance(entry.get("category"), str) and entry["category"].lower() == "mixer"
    ]

    # Optional Chainalysis sanctions oracle cross-check (target + max 3 counterparties).
    oracle_sanctioned: bool | None = None
    oracle_note: str
    oracle_checked: list[str] = []
    oracle_hits: list[dict[str, Any]] = []
    if not resolved_rpc_url:
        oracle_note = f"{ETH_RPC_URL_ENV} is not set; on-chain sanctions oracle not queried."
        notes.append(oracle_note)
    else:
        try:
            oracle_sanctioned = _query_sanctions_oracle(
                address,
                client=client,
                rpc_url=resolved_rpc_url,
                timeout=bounded_timeout,
            )
            oracle_checked.append(address)
            oracle_note = (
                "Chainalysis sanctions oracle eth_call returned a boolean; this is a "
                "point-in-time on-chain oracle fact, not a legal determination."
            )
        except OsintToolError as exc:
            oracle_sanctioned = None
            oracle_note = (
                "Sanctions oracle eth_call failed: "
                f"{_short(_redact(str(exc), resolved_rpc_url), 240)}"
            )
            notes.append(oracle_note)
        if oracle_sanctioned is not None or oracle_checked:
            for counterparty in exposure_counterparties[:MAX_ORACLE_COUNTERPARTIES]:
                try:
                    result_bool = _query_sanctions_oracle(
                        counterparty,
                        client=client,
                        rpc_url=resolved_rpc_url,
                        timeout=bounded_timeout,
                    )
                except OsintToolError as exc:
                    notes.append(
                        f"Sanctions oracle check failed for counterparty {counterparty}: "
                        f"{_short(_redact(str(exc), resolved_rpc_url), 180)}"
                    )
                    continue
                oracle_checked.append(counterparty)
                if result_bool:
                    oracle_hits.append(
                        {
                            "address": counterparty,
                            "oracle_sanctioned": True,
                            "note": "On-chain oracle boolean; membership fact only.",
                        }
                    )

    # Bounded one-hop exposure summary for counterparties.
    exposure_sanctions_hits: list[dict[str, Any]] = []
    exposure_label_hits: list[dict[str, Any]] = []
    exposure_mixer_hits: list[dict[str, Any]] = []
    for counterparty in exposure_counterparties:
        for hit in sanctions_map.get(counterparty, []):
            exposure_sanctions_hits.append({"address": counterparty, "counterparty": True, **hit})
        for label_entry in _entry_for_address(counterparty, labels):
            exposure_label_hits.append(label_entry)
            category = label_entry.get("category")
            if isinstance(category, str) and category.lower() == "mixer":
                exposure_mixer_hits.append(label_entry)
    exposure = {
        "counterparties": exposure_counterparties,
        "counterparties_checked": exposure_counterparties,
        "counterparties_total": len(counterparties_all),
        "counterparties_skipped": max(len(counterparties_all) - len(exposure_counterparties), 0),
        "sanctions_hits": exposure_sanctions_hits,
        "label_hits": exposure_label_hits,
        "mixer_hits": exposure_mixer_hits,
        "oracle_checked": oracle_checked[1:]
        if oracle_checked and oracle_checked[0] == address
        else oracle_checked,
        "oracle_hits": oracle_hits,
        "summary": {
            "checked": len(exposure_counterparties),
            "sanctions_hits": len(exposure_sanctions_hits),
            "label_hits": len(exposure_label_hits),
            "mixer_hits": len(exposure_mixer_hits),
            "oracle_hits": len(oracle_hits),
        },
        "note": (
            "Bounded one-hop exposure over fetched recent counterparties only; flags local "
            "OpenSanctions/label membership facts and optional oracle results. This is not "
            "a taint, clustering, attribution, or criminal-activity verdict."
        ),
    }

    provenance = {
        "sources": [
            "ethereum_mainnet_rpc_eth_call",
            "etherscan_v2_account",
            "chainalysis_sanctions_oracle_eth_call",
            "opensanctions_local_csv_cryptowallet",
            "local_labels_json",
        ],
        "chain": "ethereum-mainnet",
        "chain_id": 1,
        "rpc_configured": bool(resolved_rpc_url),
        "etherscan_configured": bool(api_key),
        "opensanctions_csv_configured": csv_file is not None,
        "labels_file_configured": bool(labels),
        "queried_at": datetime.now(UTC).isoformat(),
    }
    return {
        "source": "onchain_lookup",
        "target": target.strip(),
        "address": address,
        "ens_name": ens_name,
        "explorer_url": f"{ETHERSCAN_EXPLORER_URL}/{address}",
        "activity": activity,
        "labels": target_labels,
        "mixer_hits": mixer_hits,
        "sanctions_hits": sanctions_hits,
        "sanctions_screened": sanctions_screened,
        "sanctions_reason": sanctions_reason,
        "oracle_sanctioned": oracle_sanctioned,
        "oracle_note": oracle_note,
        "exposure": exposure,
        "notes": notes,
        "provenance": provenance,
    }
