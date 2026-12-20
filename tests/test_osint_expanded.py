from __future__ import annotations

import csv
import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from scout.domain.tools import NoiseLevel, ToolClass
from scout.mcp_config import mcp_templates, validate_config_for_api
from scout.osint_mcp import server as osint_server
from scout.osint_tools import (
    OsintToolError,
    aleph_search,
    onchain_lookup,
    phone_intel_offline,
    rss_feed,
    sanctions_screen,
    security_posture,
    website_profile,
)
from scout.osint_tools.onchain import IS_SANCTIONED_SELECTOR, keccak256, namehash
from scout.osint_tools.phone_offline import load_calling_codes
from scout.osint_tools.sanctions import normalize_name, soundex

PUBLIC_IP = "93.184.216.34"
TARGET_ADDRESS = "0x" + "ab" * 20
RESOLVED_ADDRESS = "0x" + "cd" * 20
RESOLVER_ADDRESS = "0x" + "11" * 20
ORACLE_ADDRESS = "0x40c57923924b5c5c5455c48d93317139addac8fb"
CP1 = "0x" + "a1" * 20
CP2 = "0x" + "a2" * 20
CP3 = "0x" + "a3" * 20
CP4 = "0x" + "a4" * 20
CP5 = "0x" + "a5" * 20
CP6 = "0x" + "a6" * 20


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _public_resolver(hostname: str) -> list[str]:
    assert hostname
    return [PUBLIC_IP]


def _call_mcp_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    response = osint_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert response is not None
    payload: dict[str, Any] = response["result"]
    text = payload["content"][0]["text"]
    return payload, json.loads(text)


def _write_sanctions_csv(path: Path, rows: list[list[str]]) -> Path:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "schema", "name", "aliases", "countries", "programs", "source_url"])
        writer.writerows(rows)
    return path


# --------------------------------------------------------------------- sanctions


def test_sanctions_legal_suffix_stripping_and_soundex() -> None:
    assert normalize_name("Acme Widgets, L.L.C.") == "acme widgets"
    assert normalize_name("Acme Inc Holdings Ltd") == "acme holdings"
    assert normalize_name("Société Générale S.A.") == "societe generale"
    assert soundex("Smith") == soundex("Smyth") == "S530"
    assert soundex("Robert") == "R163"


def test_sanctions_screen_hits_aliases_bands_schema_filter_and_bounds(tmp_path: Path) -> None:
    csv_path = _write_sanctions_csv(
        tmp_path / "targets.simple.csv",
        [
            [
                "Q1",
                "Person",
                "Vladimir Putin",
                "Putin Vladimir;V. Putin",
                "ru",
                "EU",
                "https://example.test/q1",
            ],
            [
                "Q2",
                "Company",
                "Acme Widgets, Inc.",
                "Acme Widgets LLC;Acme Widgets",
                "us",
                "US-SDN",
                "https://example.test/q2",
            ],
            [
                "Q3",
                "PublicBody",
                "Alice Smith",
                "",
                "gb",
                "",
                "https://example.test/q3",
            ],
            [
                "Q4",
                "CryptoWallet",
                "Zelda Restricted Wallet",
                "",
                "",
                "",
                "https://example.test/q4",
            ],
            [
                "Q5",
                "Address",
                "Zelda Restricted Address",
                "",
                "",
                "",
                "https://example.test/q5",
            ],
            [
                "Q6",
                "Person",
                "Acme Holdings",
                "",
                "us",
                "",
                "https://example.test/q6",
            ],
        ],
    )
    result = sanctions_screen("Putin Vladimir", csv_path=csv_path)
    assert result["screened"] is True
    assert result["hit_count"] == 1
    assert result["hits"][0]["id"] == "Q1"
    assert result["hits"][0]["schema"] == "Person"
    assert result["hits"][0]["band"] == "strong"
    assert result["dataset_license"] == "CC-BY-NC 4.0 (non-commercial; attribution required)"
    assert "non-commercial" in result["dataset_notice"]

    alias_result = sanctions_screen("V. Putin", csv_path=csv_path)
    assert alias_result["hits"][0]["matched_name"] == "V. Putin"
    assert alias_result["hits"][0]["band"] == "strong"

    company_result = sanctions_screen("Acme Widgets LLC", csv_path=csv_path)
    assert company_result["hits"][0]["id"] == "Q2"
    assert company_result["hits"][0]["matched_name"] in {"Acme Widgets, Inc.", "Acme Widgets LLC"}
    assert company_result["hits"][0]["score"] == 100
    assert company_result["hits"][0]["countries"] == ["us"]
    assert company_result["hits"][0]["programs"] == ["US-SDN"]

    restricted_result = sanctions_screen("Zelda Restricted Wallet", csv_path=csv_path)
    assert restricted_result["screened"] is True
    assert restricted_result["hit_count"] == 0
    assert restricted_result["hits"] == []

    weak_result = sanctions_screen("Acme Holdings", csv_path=csv_path)
    weak_hits = [hit for hit in weak_result["hits"] if hit["name"] == "Acme Widgets, Inc."]
    assert weak_hits and weak_hits[0]["band"] == "weak"
    assert 50 <= weak_hits[0]["score"] < 70
    strong_result = sanctions_screen("Alison Smythe", csv_path=csv_path)
    strong_hits = [hit for hit in strong_result["hits"] if hit["name"] == "Alice Smith"]
    assert strong_hits and strong_hits[0]["band"] == "strong"

    def collect_keys(value: Any) -> set[str]:
        if isinstance(value, dict):
            keys = {str(key).lower() for key in value}
            for item in value.values():
                keys |= collect_keys(item)
            return keys
        if isinstance(value, list):
            keys = set()
            for item in value:
                keys |= collect_keys(item)
            return keys
        return set()

    assert not any("sanctioned" in key for key in collect_keys(company_result))


def test_sanctions_screen_env_missing_malformed_and_max_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_OPENSANCTIONS_CSV", raising=False)
    with pytest.raises(OsintToolError, match="SCOUT_OPENSANCTIONS_CSV") as missing:
        sanctions_screen("Acme")
    assert "CC-BY-NC" in str(missing.value)
    with pytest.raises(OsintToolError, match="not found"):
        sanctions_screen("Acme", csv_path=tmp_path / "missing.csv")

    malformed = tmp_path / "malformed.csv"
    malformed.write_text('id,name\n1,"unterminated\n', encoding="utf-8")
    with pytest.raises(OsintToolError, match=r"malformed|unreadable"):
        sanctions_screen("Acme", csv_path=malformed)

    missing_header = tmp_path / "no_name.csv"
    missing_header.write_text("id,schema\n1,Person\n", encoding="utf-8")
    with pytest.raises(OsintToolError, match="missing required 'name' column"):
        sanctions_screen("Acme", csv_path=missing_header)

    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(OsintToolError, match="empty or malformed"):
        sanctions_screen("Acme", csv_path=empty)

    rows = [
        [f"R{index}", "Company", f"Acme Widgets {index}", "", "us", "", ""] for index in range(60)
    ]
    many = _write_sanctions_csv(tmp_path / "many.csv", rows)
    capped = sanctions_screen("Acme Widgets", max_results=100, csv_path=many)
    assert capped["max_results"] == 50
    assert capped["hit_count"] == 50
    assert len(capped["hits"]) == 50
    limited = sanctions_screen("Acme Widgets", max_results=3, csv_path=many)
    assert limited["hit_count"] == 3

    monkeypatch.setenv("SCOUT_OPENSANCTIONS_CSV", str(many))
    from_env = sanctions_screen("Acme Widgets", max_results=1)
    assert from_env["screened"] is True
    assert from_env["hit_count"] == 1

    negative = sanctions_screen("Acme", csv_path=many, max_results=1)
    assert negative["screened"] is True


# ------------------------------------------------------------------------- aleph


def test_aleph_search_public_hits_person_disclaimer_and_restricted_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ALEPH_API_KEY", "test-key")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "total": 3,
                "results": [
                    {
                        "id": "ent-1",
                        "name": "Acme Widgets",
                        "schema": "Company",
                        "collection": {"id": "c1", "label": "Public Registry", "restricted": False},
                        "score": 1.5,
                        "links": {"self": "https://aleph.occrp.org/api/2/entities/ent-1"},
                    },
                    {
                        "id": "ent-2",
                        "name": "Restricted Person",
                        "schema": "Person",
                        "collection": {"id": "c2", "label": "Private", "restricted": True},
                    },
                    {
                        "id": "ent-3",
                        "name": "Ivan Petrov",
                        "schema": "Person",
                        "collection": {"id": "c3", "label": "Leaks", "restricted": False},
                    },
                ],
            },
        )

    client = _client(handler)
    result = aleph_search("Acme", max_results=5, client=client)
    client.close()
    assert len(seen) == 1
    request = seen[0]
    assert request.url.path == "/api/2/entities"
    assert request.headers["authorization"] == "ApiKey test-key"
    assert request.url.params["q"] == "Acme"
    assert request.url.params["limit"] == "5"
    schemata = request.url.params["filter:schemata"]
    assert "Company" in schemata and "Organization" in schemata
    assert "LegalEntity" in schemata and "Person" in schemata
    assert result["public_only"] is True
    assert result["hit_count"] == 2
    assert result["restricted_skipped"] == 1
    assert [hit["id"] for hit in result["hits"]] == ["ent-1", "ent-3"]
    assert result["hits"][0]["collection"] == "Public Registry"
    assert result["hits"][0]["url"] == "https://aleph.occrp.org/api/2/entities/ent-1"
    assert result["hits"][0]["score"] == 1.5
    assert "disclaimer" in result["hits"][1]
    assert result["person_disclaimer"]
    assert "terms" in result["license_notice"].lower()
    assert result["notes"]


def test_aleph_search_missing_key_redaction_query_and_result_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ALEPH_API_KEY", raising=False)
    with pytest.raises(OsintToolError, match="ALEPH_API_KEY"):
        aleph_search("Acme", client=_client(lambda request: httpx.Response(200, json={})))
    with pytest.raises(OsintToolError, match="exceeds 300"):
        aleph_search("x" * 301, api_key="key")

    monkeypatch.setenv("ALEPH_API_KEY", "supersecret123")

    def failing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid key supersecret123"})

    with pytest.raises(OsintToolError) as excinfo:
        aleph_search("Acme", client=_client(failing))
    assert "supersecret123" not in str(excinfo.value)
    assert "***" in str(excinfo.value)

    seen_limits: list[str] = []

    def many(request: httpx.Request) -> httpx.Response:
        seen_limits.append(request.url.params["limit"])
        payload = {
            "total": 60,
            "results": [
                {
                    "id": f"e-{index}",
                    "name": f"Entity {index}",
                    "schema": "Company",
                    "collection": {"id": "c", "label": "Public", "restricted": False},
                }
                for index in range(60)
            ],
        }
        return httpx.Response(200, json=payload)

    bounded = aleph_search("entity", max_results=100, client=_client(many))
    assert seen_limits == ["50"]
    assert bounded["hit_count"] == 50


# ----------------------------------------------------------------------- onchain


def test_keccak_and_namehash_vectors() -> None:
    assert (
        keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    assert namehash("") == "0x" + "00" * 32
    assert namehash("eth") == ("0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae")
    assert namehash("vitalik.eth") == (
        "0xee6c4522aab0003e8d14cd40a6af439055fd2577951148c14b6cea9a53475835"
    )
    assert namehash("Vitalik.ETH") == namehash("vitalik.eth")
    assert IS_SANCTIONED_SELECTOR == "df592f7d"


def _padded_address(address: str) -> str:
    return "0x" + "0" * 24 + address[2:].lower()


def _onchain_handler(
    seen_rpc: list[dict[str, Any]], seen_etherscan: list[dict[str, str]]
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rpc.example":
            body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
            seen_rpc.append(body)
            assert body["method"] == "eth_call"
            call = body["params"][0]
            to_address = str(call["to"]).lower()
            data = str(call["data"]).lower()
            if to_address == "0x00000000000c2e074ec69a0dfb2997ba6c7d2e1e":
                assert data.startswith("0x0178b8bf")
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": 1, "result": _padded_address(RESOLVER_ADDRESS)},
                )
            if to_address == RESOLVER_ADDRESS.lower():
                assert data.startswith("0x3b3b57de")
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": 1, "result": _padded_address(RESOLVED_ADDRESS)},
                )
            if to_address == ORACLE_ADDRESS.lower():
                assert data.startswith("0x" + IS_SANCTIONED_SELECTOR)
                queried = "0x" + data[-40:]
                flagged = queried == CP1
                result = "0x" + "0" * 63 + ("1" if flagged else "0")
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})
            return httpx.Response(500, text="unexpected contract call")
        if request.url.host == "api.etherscan.io":
            params = dict(request.url.params)
            seen_etherscan.append(params)
            assert params["chainid"] == "1"
            assert params["module"] == "account"
            if params["action"] == "txlist":
                assert params["page"] == "1"
                assert params["offset"] == "10"
                assert params["sort"] == "desc"
                counterparties = [CP1, CP2, CP3, CP4, CP5, CP6]
                txs = []
                for index in range(8):
                    counterparty = counterparties[index % len(counterparties)]
                    txs.append(
                        {
                            "hash": f"0x{index:064x}",
                            "from": TARGET_ADDRESS if index % 2 == 0 else counterparty,
                            "to": counterparty if index % 2 == 0 else TARGET_ADDRESS,
                            "value": "1000000000000000000",
                            "blockNumber": str(1000 + index),
                            "timeStamp": str(1700000000 + index),
                            "isError": "0",
                        }
                    )
                return httpx.Response(200, json={"status": "1", "message": "OK", "result": txs})
            if params["action"] == "balance":
                return httpx.Response(
                    200, json={"status": "1", "message": "OK", "result": "2500000000000000000"}
                )
        return httpx.Response(404)

    return handler


def test_onchain_lookup_normalizes_activity_labels_sanctions_oracle_and_exposure(
    tmp_path: Path,
) -> None:
    csv_path = tmp_path / "targets.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "id",
                "schema",
                "name",
                "aliases",
                "countries",
                "programs",
                "source_url",
                "identifiers",
            ]
        )
        writer.writerow(
            [
                "CW1",
                "CryptoWallet",
                "Tornado Target",
                "",
                "us",
                "US-SDN",
                "https://example.test/cw1",
                TARGET_ADDRESS,
            ]
        )
        writer.writerow(
            [
                "CW2",
                "CryptoWallet",
                "Mixer Counterparty",
                "",
                "us",
                "",
                "https://example.test/cw2",
                CP1,
            ]
        )

    labels_path = tmp_path / "labels.json"
    labels_path.write_text(
        json.dumps(
            {
                TARGET_ADDRESS: {
                    "label": "Known mixer target",
                    "category": "mixer",
                    "source": "local-test",
                },
                CP1: {"label": "Mixer counterparty", "category": "mixer"},
                CP2: {"label": "Exchange wallet", "category": "exchange", "source": "local-test"},
            }
        ),
        encoding="utf-8",
    )
    seen_rpc: list[dict[str, Any]] = []
    seen_etherscan: list[dict[str, str]] = []
    client = _client(_onchain_handler(seen_rpc, seen_etherscan))
    result = onchain_lookup(
        TARGET_ADDRESS,
        client=client,
        rpc_url="https://rpc.example",
        etherscan_api_key="ether-secret",
        csv_path=csv_path,
        labels_path=labels_path,
    )
    client.close()
    assert result["address"] == TARGET_ADDRESS
    assert result["ens_name"] is None
    assert result["activity"]["available"] is True
    assert result["activity"]["transaction_count"] == 8
    assert result["activity"]["balance_wei"] == "2500000000000000000"
    assert result["activity"]["balance_eth"] == "2.5"
    assert result["activity"]["explorer_url"].endswith(TARGET_ADDRESS)
    assert len(result["activity"]["transactions"]) == 8
    assert result["activity"]["transactions"][0]["hash"].startswith("0x")
    assert result["activity"]["transactions"][0]["value_eth"] == "1"
    assert len(result["activity"]["counterparties"]) == 6
    assert result["labels"][0]["label"] == "Known mixer target"
    assert len(result["mixer_hits"]) == 1
    assert result["sanctions_screened"] is True
    assert result["sanctions_reason"] is None
    assert result["sanctions_hits"]
    assert result["sanctions_hits"][0]["matched_field"] == "identifiers"
    assert result["oracle_sanctioned"] is False
    assert "oracle" in result["oracle_note"].lower()
    exposure = result["exposure"]
    assert exposure["counterparties_checked"] == [CP1, CP2, CP3, CP4, CP5]
    assert exposure["counterparties_skipped"] == 1
    assert exposure["summary"]["checked"] == 5
    assert exposure["summary"]["sanctions_hits"] == 1
    assert exposure["summary"]["mixer_hits"] == 1
    assert exposure["summary"]["label_hits"] == 2
    assert exposure["summary"]["oracle_hits"] == 1
    assert exposure["oracle_hits"][0]["address"] == CP1
    assert len(exposure["oracle_checked"]) == 3
    assert exposure["sanctions_hits"][0]["address"] == CP1
    assert "not a taint" in exposure["note"].lower()
    assert result["provenance"]["chain_id"] == 1
    assert result["provenance"]["rpc_configured"] is True
    assert result["notes"]
    assert len(seen_etherscan) == 2
    assert len(seen_rpc) >= 2
    serialized = json.dumps(result)
    assert "ether-secret" not in serialized


def test_onchain_ens_resolution_and_missing_rpc_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_rpc: list[dict[str, Any]] = []
    seen_etherscan: list[dict[str, str]] = []
    client = _client(_onchain_handler(seen_rpc, seen_etherscan))
    result = onchain_lookup(
        "vitalik.eth",
        client=client,
        rpc_url="https://rpc.example",
        etherscan_api_key="key",
        csv_path=tmp_path / "missing.csv",
    )
    client.close()
    assert result["ens_name"] == "vitalik.eth"
    assert result["address"] == RESOLVED_ADDRESS
    assert result["sanctions_screened"] is False
    assert "not found" in str(result["sanctions_reason"]).lower()
    assert any("ENS name" in note for note in result["notes"])

    monkeypatch.delenv("ETH_RPC_URL", raising=False)
    with pytest.raises(OsintToolError, match="ETH_RPC_URL"):
        onchain_lookup("vitalik.eth")


def test_onchain_graceful_missing_optional_sources_and_secret_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in (
        "ETH_RPC_URL",
        "ETHERSCAN_API_KEY",
        "SCOUT_OPENSANCTIONS_CSV",
        "SCOUT_ONCHAIN_LABELS_FILE",
    ):
        monkeypatch.delenv(key, raising=False)

    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected network request: {request.url}")

    result = onchain_lookup(TARGET_ADDRESS, client=_client(no_network))
    assert result["address"] == TARGET_ADDRESS
    assert result["oracle_sanctioned"] is None
    assert "ETH_RPC_URL" in result["oracle_note"]
    assert result["activity"]["available"] is False
    assert "ETHERSCAN_API_KEY" in result["activity"]["error"]
    assert result["sanctions_screened"] is False
    assert "SCOUT_OPENSANCTIONS_CSV" in result["sanctions_reason"]
    assert "CC-BY-NC" in result["sanctions_reason"]
    assert result["labels"] == []
    assert result["exposure"]["summary"]["checked"] == 0
    assert any("ETH_RPC_URL" in note for note in result["notes"])

    monkeypatch.setenv("ETHERSCAN_API_KEY", "super-secret-key")

    def failing(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.etherscan.io"
        return httpx.Response(500, text="failure for super-secret-key")

    result2 = onchain_lookup(TARGET_ADDRESS, client=_client(failing))
    serialized = json.dumps(result2)
    assert "super-secret-key" not in serialized
    assert "***" in serialized
    assert result2["activity"]["available"] is False

    with pytest.raises(OsintToolError, match="invalid target"):
        onchain_lookup("not-an-address")


# --------------------------------------------------------------- website_profile


def test_website_profile_extracts_page_details_and_social_links() -> None:
    html = """<!doctype html>
<html><head><title>  Acme   Corp </title>
<meta name="description" content="Acme company profile"></head>
<body>
  <p>Contact hello@acme.example or sales@acme.example for details.</p>
  <img src="/logo@2x.png">
  <a href="/about">About</a>
  <a href="https://twitter.com/acme">Twitter</a>
  <a href="https://github.com/acme">GitHub</a>
  <a href="https://other.example/x">Other</a>
  <a href="mailto:ignored@acme.example">Mail</a>
</body></html>"""
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(
            200,
            text=html,
            headers={"Content-Type": "text/html; charset=utf-8"},
        )

    client = _client(handler)
    result = website_profile("example.com", client=client, resolver=_public_resolver)
    client.close()
    assert requested == ["https://example.com"]
    assert result["url"] == "https://example.com"
    assert result["final_url"] == "https://example.com"
    assert result["status_code"] == 200
    assert result["title"] == "Acme Corp"
    assert result["description"] == "Acme company profile"
    assert result["content_type"].startswith("text/html")
    social_by_network = {entry["network"]: entry["url"] for entry in result["social_links"]}
    assert social_by_network["twitter"] == "https://twitter.com/acme"
    assert social_by_network["github"] == "https://github.com/acme"
    assert result["social_link_count"] == 2
    assert result["contact_emails"] == ["hello@acme.example", "sales@acme.example"]
    assert result["internal_link_count"] == 1
    assert result["external_link_count"] == 3
    assert result["scripts_executed"] is False
    assert result["script_hints"] == []
    assert result["notes"]


def test_website_profile_rejects_private_urls_and_propagates_fetch_errors() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, text="<html><body>secret</body></html>")

    with pytest.raises(OsintToolError):
        website_profile("http://127.0.0.1/", client=_client(handler), resolver=_public_resolver)
    assert called is False

    with pytest.raises(OsintToolError, match="HTTP error 500"):
        website_profile(
            "https://example.com",
            client=_client(lambda request: httpx.Response(500, text="busy")),
            resolver=_public_resolver,
        )


# --------------------------------------------------------------- security_posture


def test_security_posture_headers_tls_security_txt_and_server_redaction() -> None:
    probe_calls: list[tuple[str, str | None, float]] = []
    headers = {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "cross-origin-opener-policy": "same-origin",
        "server": "nginx/1.0 token=supersecret " + "x" * 200,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/security.txt":
            body = (
                "# comment\n"
                "Contact: mailto:security@example.com\n"
                "Contact: https://example.com/security\n"
                "Expires: 2030-01-01T00:00:00Z\n"
                "Policy: https://example.com/policy\n"
            )
            return httpx.Response(200, text=body)
        return httpx.Response(200, text="<html><body>ok</body></html>", headers=headers)

    def fake_probe(host: str, ip: str | None, timeout: float) -> dict[str, Any]:
        probe_calls.append((host, ip, timeout))
        return {
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "not_after": "Jan  1 00:00:00 2030 GMT",
            "subject": {"commonName": "example.com"},
            "issuer": "Test CA",
        }

    client = _client(handler)
    result = security_posture(
        "example.com",
        client=client,
        resolver=_public_resolver,
        tls_probe=fake_probe,
    )
    client.close()
    assert probe_calls == [("example.com", PUBLIC_IP, 5.0)]
    assert result["domain"] == "example.com"
    assert result["final_url"] == "https://example.com/"
    assert result["status_code"] == 200
    assert result["passive_only"] is True
    assert result["headers"]["strict-transport-security"]["present"] is True
    assert result["headers"]["strict-transport-security"]["value"] == "max-age=31536000"
    assert result["headers"]["x-frame-options"]["present"] is False
    assert result["headers"]["x-frame-options"]["value"] is None
    assert result["header_presence"] == {
        "hsts": True,
        "csp": True,
        "x_content_type_options": True,
        "x_frame_options": False,
        "referrer_policy": True,
        "permissions_policy": True,
        "coop": True,
    }
    assert result["server"] is not None
    assert "supersecret" not in result["server"]
    assert "token=***" in result["server"]
    assert len(result["server"]) <= 165
    assert result["tls"]["available"] is True
    assert result["tls"]["protocol"] == "TLSv1.3"
    assert result["tls"]["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert result["tls"]["issuer"] == "Test CA"
    security_txt = result["security_txt"]
    assert security_txt["present"] is True
    assert security_txt["status_code"] == 200
    assert security_txt["contact"] == [
        "mailto:security@example.com",
        "https://example.com/security",
    ]
    assert security_txt["expires"] == "2030-01-01T00:00:00Z"
    assert security_txt["policy"] == "https://example.com/policy"
    assert any("Passive checks only" in note for note in result["notes"])


def test_security_posture_redirects_security_txt_404_and_tls_error_notes() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(404)
        if request.url.host == "example.com":
            return httpx.Response(302, headers={"Location": "https://www.example.com/"})
        return httpx.Response(
            200,
            text="<html><body>ok</body></html>",
            headers={"Content-Type": "text/html"},
        )

    def failing_probe(host: str, ip: str | None, timeout: float) -> dict[str, Any]:
        raise RuntimeError(f"tls failed for {host} {ip} {timeout}")

    client = _client(handler)
    result = security_posture(
        "https://example.com/path",
        client=client,
        resolver=_public_resolver,
        tls_probe=failing_probe,
    )
    client.close()
    assert result["domain"] == "example.com"
    assert result["final_url"] == "https://www.example.com/"
    assert result["redirect_chain"] == [
        {
            "url": "https://example.com/",
            "status_code": 302,
            "location": "https://www.example.com/",
        }
    ]
    assert result["redirected_to_https"] is True
    assert result["header_presence"]["hsts"] is False
    assert result["server"] is None
    assert result["tls"]["available"] is False
    assert "tls failed" in result["tls"]["error"]
    assert any("TLS probe failed" in note for note in result["notes"])
    assert result["security_txt"]["present"] is False
    assert result["security_txt"]["status_code"] == 404
    assert any("security.txt" in note for note in result["notes"])

    skipped = security_posture(
        "example.com",
        client=_client(handler),
        resolver=_public_resolver,
    )
    assert skipped["tls"] is None
    assert any("TLS probe skipped" in note for note in skipped["notes"])


@pytest.mark.parametrize(
    "domain",
    ["", "not a domain", "localhost", "127.0.0.1", "-bad.example", "example", "http://10.0.0.1/"],
)
def test_security_posture_rejects_invalid_domains(domain: str) -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, text="<html></html>")

    with pytest.raises(OsintToolError, match=r"invalid domain|non-public|must be a hostname"):
        security_posture(domain, client=_client(handler), resolver=_public_resolver)
    assert called is False


# ------------------------------------------------------------ phone_intel_offline


def test_phone_intel_offline_countries_validity_and_offline_metadata() -> None:
    assert len(load_calling_codes()) >= 100
    us = phone_intel_offline("+1 (415) 555-2671")
    assert us["input"] == "+1 (415) 555-2671"
    assert us["e164"] == "+14155552671"
    assert us["valid_format"] is True
    assert us["calling_code"] == "+1"
    assert us["country_name"] == "United States"
    assert us["country_iso2"] == "US"
    assert us["national_number"] == "4155552671"
    assert us["offline_only"] is True
    assert us["line_type"] == "unknown"
    assert us["carrier"] is None
    assert "offline" in us["note"].lower()

    uk = phone_intel_offline("+44 20 7946 0958")
    assert uk["calling_code"] == "+44"
    assert uk["country_iso2"] == "GB"
    assert uk["country_name"] == "United Kingdom"
    assert uk["national_number"] == "2079460958"
    assert uk["valid_format"] is True

    ru = phone_intel_offline("+7 495 123-45-67")
    assert ru["calling_code"] == "+7"
    assert ru["country_iso2"] == "RU"
    assert ru["country_name"] == "Russia"
    assert ru["national_number"] == "4951234567"
    assert {entry["country_iso2"] for entry in ru["possible_countries"]} >= {"RU", "KZ"}

    short = phone_intel_offline("+1415")
    assert short["valid_format"] is False
    assert short["e164"] == "+1415"
    assert short["national_number"] == "415"

    long_number = phone_intel_offline("+12345678901234567")
    assert len(long_number["e164"]) == 18
    assert long_number["valid_format"] is False


@pytest.mark.parametrize(
    "phone",
    ["", "not-a-phone", "+", "abc123", "+1+234567", "+9991234567890", "12" + "3" * 45],
)
def test_phone_intel_offline_rejects_invalid_or_unparseable(phone: str) -> None:
    with pytest.raises(OsintToolError):
        phone_intel_offline(phone)


# ---------------------------------------------------------------------- rss_feed


def test_rss_feed_parses_rss_filters_links_and_bounds_limit() -> None:
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>Acme News</title>
  <link>https://feeds.example/</link>
  <item>
    <title> First &amp; Best </title>
    <link>https://feeds.example/1</link>
    <description>&lt;p&gt;Hello &amp;amp; welcome&lt;/p&gt;</description>
    <pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate>
    <guid>guid-1</guid>
  </item>
  <item>
    <title>Bad Link</title>
    <link>javascript:alert(1)</link>
    <description>ignored</description>
  </item>
  <item>
    <title>Relative Link</title>
    <link>/2</link>
    <description>Second item</description>
  </item>
</channel></rss>"""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            200,
            text=rss_xml,
            headers={"Content-Type": "application/rss+xml"},
        )

    client = _client(handler)
    result = rss_feed("https://feeds.example/rss.xml", client=client, resolver=_public_resolver)
    assert seen == ["https://feeds.example/rss.xml"]
    assert result["feed_type"] == "rss"
    assert result["title"] == "Acme News"
    assert result["item_count"] == 2
    assert result["truncated"] is False
    assert result["items"][0] == {
        "title": "First & Best",
        "link": "https://feeds.example/1",
        "description": "Hello & welcome",
        "pub_date": "Mon, 01 Jan 2024 00:00:00 GMT",
        "guid": "guid-1",
    }
    assert result["items"][1]["link"] == "https://feeds.example/2"
    assert all(item["link"].startswith(("http://", "https://")) for item in result["items"])

    limited = rss_feed(
        "https://feeds.example/rss.xml", limit=1, client=client, resolver=_public_resolver
    )
    client.close()
    assert limited["item_count"] == 1
    assert limited["truncated"] is True
    assert limited["items"][0]["link"] == "https://feeds.example/1"


def test_rss_feed_parses_atom_and_rejects_dtd_malformed_and_oversize() -> None:
    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title> Atom Feed </title>
  <entry>
    <title>Entry One</title>
    <link rel="self" href="https://atom.example/self"/>
    <link rel="alternate" href="https://atom.example/1"/>
    <published>2024-01-01T00:00:00Z</published>
    <updated>2024-01-02T00:00:00Z</updated>
    <summary>Summary one</summary>
    <id>tag:atom.example,2024:1</id>
  </entry>
  <entry>
    <title>Entry Two</title>
    <link href="https://atom.example/2"/>
    <summary>Summary two</summary>
  </entry>
</feed>"""

    def atom_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=atom_xml, headers={"Content-Type": "application/atom+xml"})

    client = _client(atom_handler)
    atom = rss_feed(
        "https://atom.example/feed.xml", limit=10, client=client, resolver=_public_resolver
    )
    client.close()
    assert atom["feed_type"] == "atom"
    assert atom["title"] == "Atom Feed"
    assert atom["item_count"] == 2
    assert atom["items"][0] == {
        "title": "Entry One",
        "link": "https://atom.example/1",
        "summary": "Summary one",
        "published": "2024-01-01T00:00:00Z",
        "updated": "2024-01-02T00:00:00Z",
        "id": "tag:atom.example,2024:1",
    }
    assert atom["items"][1]["link"] == "https://atom.example/2"

    def response_for(text: str, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
        return lambda request: httpx.Response(status, text=text)

    with pytest.raises(OsintToolError, match="failed to parse"):
        rss_feed(
            "https://feeds.example/bad.xml",
            client=_client(response_for("<rss><channel><item>")),
            resolver=_public_resolver,
        )
    for marker in (
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        "<!doctype rss>",
        '<!ENTITY x "y">',
        "<!ELEMENT x ANY>",
        "<!ATTLIST x y CDATA #IMPLIED>",
    ):
        payload = f"<?xml version='1.0'?>{marker}<rss><channel></channel></rss>"
        with pytest.raises(OsintToolError, match="rejected"):
            rss_feed(
                "https://feeds.example/dtd.xml",
                client=_client(response_for(payload)),
                resolver=_public_resolver,
            )
    oversize = "<rss><channel><title>" + ("x" * 500) + "</title></channel></rss>"
    with pytest.raises(OsintToolError, match="exceeded 100 byte limit"):
        rss_feed(
            "https://feeds.example/big.xml",
            max_bytes=100,
            client=_client(response_for(oversize)),
            resolver=_public_resolver,
        )

    called = False

    def should_not_be_called(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, text=atom_xml)

    for bad_limit in (0, 21, True):
        with pytest.raises(OsintToolError, match="limit must be an integer between 1 and 20"):
            rss_feed(
                "https://atom.example/feed.xml",
                limit=bad_limit,
                client=_client(should_not_be_called),
                resolver=_public_resolver,
            )
    assert called is False

    with pytest.raises(OsintToolError, match=r"non-public|blocked"):
        rss_feed(
            "http://127.0.0.1/feed.xml",
            client=_client(should_not_be_called),
            resolver=_public_resolver,
        )
    assert called is False


# ---------------------------------------------------- MCP server + template wiring


def test_osint_mcp_expanded_tool_gating_and_onchain_cli_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(osint_server.ALLOW_ACTIVE_ENV, raising=False)
    monkeypatch.delenv(osint_server.ALLOW_ONCHAIN_ENV, raising=False)
    called = False

    def fake_onchain(target: str) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"target": target, "source": "fake-onchain"}

    monkeypatch.setattr(osint_server, "onchain_lookup", fake_onchain)
    assert len(osint_server.TOOLS) == 27
    listed = osint_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed is not None
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert len(names) == 22
    assert "onchain_lookup" not in names
    for expected in (
        "sanctions_screen",
        "aleph_search",
        "website_profile",
        "security_posture",
        "phone_intel_offline",
        "rss_feed",
    ):
        assert expected in names

    payload, parsed = _call_mcp_tool("onchain_lookup", {"target": TARGET_ADDRESS})
    assert payload["isError"] is True
    assert parsed["status"] == "disabled_in_passive_mode"
    assert parsed["tool"] == "onchain_lookup"
    assert "--allow-onchain" in parsed["how_to_enable"]
    assert osint_server.ALLOW_ONCHAIN_ENV in parsed["how_to_enable"]
    assert called is False

    monkeypatch.setenv(osint_server.ALLOW_ACTIVE_ENV, "1")
    active_listed = osint_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert active_listed is not None
    active_names = {tool["name"] for tool in active_listed["result"]["tools"]}
    assert len(active_names) == 26
    assert "onchain_lookup" not in active_names
    monkeypatch.delenv(osint_server.ALLOW_ACTIVE_ENV, raising=False)

    monkeypatch.setenv(osint_server.ALLOW_ONCHAIN_ENV, "1")
    onchain_listed = osint_server.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
    )
    assert onchain_listed is not None
    onchain_tools = onchain_listed["result"]["tools"]
    onchain_tool = next(tool for tool in onchain_tools if tool["name"] == "onchain_lookup")
    assert "--allow-onchain" in onchain_tool["description"]
    assert onchain_tool["annotations"]["readOnlyHint"] is True
    assert onchain_tool["annotations"]["openWorldHint"] is True
    payload, parsed = _call_mcp_tool("onchain_lookup", {"target": TARGET_ADDRESS})
    assert payload["isError"] is False
    assert parsed == {"target": TARGET_ADDRESS, "source": "fake-onchain"}
    assert called is True

    old_env = os.environ.pop(osint_server.ALLOW_ONCHAIN_ENV, None)
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    try:
        osint_server.main(["--allow-onchain"])
    finally:
        if old_env is None:
            os.environ.pop(osint_server.ALLOW_ONCHAIN_ENV, None)
        else:
            os.environ[osint_server.ALLOW_ONCHAIN_ENV] = old_env
    response = json.loads(stdout.getvalue().strip())
    cli_names = {tool["name"] for tool in response["result"]["tools"]}
    assert len(cli_names) == 23
    assert "onchain_lookup" in cli_names


def test_osint_template_expanded_env_and_overrides() -> None:
    template = next(item for item in mcp_templates() if item.id == "osint-tools")
    config = template.config
    validate_config_for_api(config)
    new_names = {
        "sanctions_screen",
        "aleph_search",
        "onchain_lookup",
        "website_profile",
        "security_posture",
        "phone_intel_offline",
        "rss_feed",
    }
    assert new_names <= set(config.tool_overrides)
    assert len(config.tool_overrides) == 27
    for name in new_names:
        override = config.tool_overrides[name]
        assert override.tool_class is ToolClass.PASSIVE
        assert override.rate_limit is not None
        assert override.noise_level in {NoiseLevel.NONE, NoiseLevel.LOW}
    assert config.tool_overrides["sanctions_screen"].noise_level is NoiseLevel.NONE
    assert config.tool_overrides["phone_intel_offline"].noise_level is NoiseLevel.NONE
    for name in ("aleph_search", "website_profile", "security_posture", "rss_feed"):
        assert config.tool_overrides[name].noise_level is NoiseLevel.LOW
    assert config.tool_overrides["aleph_search"].auth_requirements == ["ALEPH_API_KEY"]
    onchain_auth = set(config.tool_overrides["onchain_lookup"].auth_requirements)
    assert {"ETHERSCAN_API_KEY", "ETH_RPC_URL"} <= onchain_auth
    for key in (
        "ALEPH_API_KEY",
        "ETHERSCAN_API_KEY",
        "ETH_RPC_URL",
        "SCOUT_OPENSANCTIONS_CSV",
        "SCOUT_ONCHAIN_LABELS_FILE",
        "SCOUT_OSINT_ALLOW_ONCHAIN",
    ):
        assert config.env[key] == f"${{{key}:-}}"
    assert {"ALEPH_API_KEY", "ETHERSCAN_API_KEY", "ETH_RPC_URL"} <= set(template.requires_env)
