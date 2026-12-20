"""Passive mail-provider and BIMI DNS profile for a domain."""

from __future__ import annotations

from typing import Any

import httpx

from ..dns_tools import dns_dmarc, dns_mx, dns_spf, dns_txt
from .errors import IntelToolError
from .validation import DEFAULT_TIMEOUT, bounded_text, collapse, normalize_domain_name

MAX_MX_HOSTS = 20
MAX_BIMI_RECORD_CHARS = 500
MAX_SPF_RECORD_CHARS = 500
MAX_DMARC_RECORD_CHARS = 500

_PROVIDER_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Google Workspace", ("google.com", "googlemail.com")),
    ("Microsoft 365 / Outlook", ("protection.outlook.com", "outlook.com", "microsoft.com")),
    ("Proton", ("protonmail.ch", "proton.me", "protonmail.com")),
    ("Zoho", ("zoho.com", "zoho.eu", "zohomail.com")),
    ("Yahoo", ("yahoodns.net", "yahoo.com")),
    ("Fastmail", ("messagingengine.com", "fastmail.com")),
    ("Cloudflare Email Routing", ("mx.cloudflare.net", "cloudflare.net")),
    ("Apple iCloud", ("icloud.com", "me.com")),
    ("Yandex", ("yandex.net", "yandex.ru")),
    ("Amazon WorkMail / SES", ("awsapps.com", "amazonses.com")),
    ("Mailgun", ("mailgun.org", "mailgun.net")),
    ("SendGrid", ("sendgrid.net",)),
    ("Postmark", ("postmarkapp.com",)),
)


def _parse_bimi_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        normalized = key.strip().lower()
        if normalized:
            tags[normalized] = value.strip()
    return tags


def _valid_url(value: str | None) -> str | None:
    if not value:
        return None
    from .validation import validate_public_url

    try:
        validated, _ = validate_public_url(value, field="BIMI URL")
    except IntelToolError:
        return None
    return validated


def _classify_provider(mx_records: list[dict[str, Any]]) -> dict[str, Any]:
    hosts = [
        collapse(str(record.get("exchange") or "")).lower()
        for record in mx_records
        if record.get("exchange")
    ]
    if not hosts:
        return {
            "provider_guess": "unknown",
            "provider_confidence": 0.0,
            "evidence": ["No MX records were returned, so no mail provider could be inferred."],
        }
    matches: dict[str, list[str]] = {}
    unmatched: list[str] = []
    for host in hosts:
        matched = False
        for label, needles in _PROVIDER_PATTERNS:
            if any(host == needle or host.endswith("." + needle) for needle in needles):
                matches.setdefault(label, [])
                if host not in matches[label]:
                    matches[label].append(host)
                matched = True
        if not matched:
            unmatched.append(host)
    if len(matches) == 1:
        label, evidence_hosts = next(iter(matches.items()))
        covered = len(evidence_hosts)
        confidence = 0.9 if covered >= len(hosts) else 0.65
        return {
            "provider_guess": label,
            "provider_confidence": confidence,
            "evidence": [
                f"MX host {host} matches {label} infrastructure" for host in evidence_hosts
            ],
        }
    if len(matches) > 1:
        ordered = sorted(matches.items(), key=lambda item: (-len(item[1]), item[0]))
        evidence = [
            f"MX host {host} matches {label} infrastructure"
            for label, matched in ordered
            for host in matched
        ]
        return {
            "provider_guess": "Mixed providers",
            "provider_confidence": 0.45,
            "evidence": evidence,
        }
    return {
        "provider_guess": "Other / self-hosted or unknown",
        "provider_confidence": 0.25,
        "evidence": [
            f"MX host {host} did not match a known provider pattern" for host in unmatched
        ],
    }


def email_provider_profile(
    domain: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Infer mail provider and BIMI/SPF/DMARC presence from passive DNS records."""

    normalized = normalize_domain_name(domain, field="domain")
    notes: list[str] = [
        "Heuristic provider classification is based only on public MX/SPF/DMARC/BIMI DNS "
        "records; it is not proof of mail routing, ownership, or security posture."
    ]

    mx = dns_mx(normalized, client=client, timeout=timeout)
    raw_mx = mx.get("records")
    mx_records = [
        {
            "priority": record["priority"],
            "exchange": record["exchange"],
        }
        for record in (raw_mx if isinstance(raw_mx, list) else [])[:MAX_MX_HOSTS]
        if isinstance(record, dict)
    ]
    mx_hosts = [record["exchange"] for record in mx_records]
    if mx.get("error"):
        notes.append(f"MX query error: {bounded_text(mx.get('error'), 200)}")

    bimi_record_name = f"default._bimi.{normalized}"
    bimi_txt = dns_txt(bimi_record_name, client=client, timeout=timeout)
    bimi_values_raw = bimi_txt.get("records")
    bimi_values = (
        [str(item) for item in bimi_values_raw if isinstance(item, str)]
        if isinstance(bimi_values_raw, list)
        else []
    )
    bimi_record = next(
        (item.strip() for item in bimi_values if item.strip().lower().startswith("v=bimi1")),
        None,
    )
    bimi_tags = _parse_bimi_tags(bimi_record) if bimi_record else {}
    bimi_logo = _valid_url(bimi_tags.get("l"))
    bimi_authority = _valid_url(bimi_tags.get("a"))
    if bimi_record and bimi_tags.get("l") and bimi_logo is None:
        notes.append("BIMI l= value was not a valid public http(s) URL.")
    if bimi_record and bimi_tags.get("a") and bimi_authority is None:
        notes.append("BIMI a= value was not a valid public http(s) URL.")
    if bimi_txt.get("error"):
        notes.append(f"BIMI TXT query error: {bounded_text(bimi_txt.get('error'), 200)}")
    bimi = {
        "present": bimi_record is not None,
        "selector": "default",
        "record_name": bimi_record_name,
        "record": bounded_text(bimi_record, MAX_BIMI_RECORD_CHARS) if bimi_record else None,
        "logo_url": bimi_logo,
        "authority_url": bimi_authority,
        "tags": bimi_tags,
    }

    spf = dns_spf(normalized, client=client, timeout=timeout)
    spf_present = bool(spf.get("found"))
    spf_records_raw = spf.get("spf_records")
    spf_first = (
        next((str(item) for item in spf_records_raw if isinstance(item, str)), None)
        if isinstance(spf_records_raw, list)
        else None
    )
    if spf.get("error"):
        notes.append(f"SPF TXT query error: {bounded_text(spf.get('error'), 200)}")

    dmarc = dns_dmarc(normalized, client=client, timeout=timeout)
    dmarc_present = bool(dmarc.get("found"))
    dmarc_records_raw = dmarc.get("records")
    dmarc_first = (
        next((str(item) for item in dmarc_records_raw if isinstance(item, str)), None)
        if isinstance(dmarc_records_raw, list)
        else None
    )
    if dmarc.get("error"):
        notes.append(f"DMARC TXT query error: {bounded_text(dmarc.get('error'), 200)}")

    classification = _classify_provider(mx_records)
    return {
        "source": "email_provider_profile",
        "domain": normalized,
        "mx_hosts": mx_hosts,
        "mx_records": mx_records,
        "provider_guess": classification["provider_guess"],
        "provider_confidence": classification["provider_confidence"],
        "provider_evidence": classification["evidence"],
        "bimi": bimi,
        "spf_present": spf_present,
        "spf_record": bounded_text(spf_first, MAX_SPF_RECORD_CHARS) if spf_first else None,
        "dmarc_present": dmarc_present,
        "dmarc_record": (
            bounded_text(dmarc_first, MAX_DMARC_RECORD_CHARS) if dmarc_first else None
        ),
        "dmarc_policy": bounded_text(dmarc.get("policy"), 40),
        "notes": notes,
        "error": None,
    }


__all__ = ["email_provider_profile"]
