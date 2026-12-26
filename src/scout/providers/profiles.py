"""Named LLM provider profiles selectable per run and via local config."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import Field, field_validator

from ..domain.base import NonEmptyStr, ScoutModel
from ..security.files import secure_write_text
from ..security.http_bounds import bounded_client_scope
from .anthropic import AnthropicProvider
from .base import SCOUT_PROVIDER_USER_AGENT, LLMProvider, ProviderError
from .command import OpenCodeProvider
from .demo import DemoProvider
from .factory import provider_from_env
from .openai_compatible import OpenAICompatibleProvider

_BUILTIN_PROFILE_IDS = frozenset({"default"})
_SMOKE_PROMPT = 'Return exactly the JSON object {"action":"finish","summary":"ok"}.'
_PROVIDER_MODELS_MAX_BYTES = 2_000_000
_LOOPBACK_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_BLOCKED_PROVIDER_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".home",
    ".lan",
    ".localdomain",
)
_DECIMAL_LABEL_RE = re.compile(r"^[0-9]+$")
_HEX_LABEL_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")


def _parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse inet_aton-style decimal/hex/octal IPv4 literals if present."""

    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if not part:
            return None
        if _HEX_LABEL_RE.fullmatch(part):
            values.append(int(part, 16))
        elif len(part) > 1 and part.startswith("0"):
            if not all(ch in "01234567" for ch in part):
                return None
            values.append(int(part, 8))
        elif _DECIMAL_LABEL_RE.fullmatch(part):
            values.append(int(part, 10))
        else:
            return None
    if len(values) == 1:
        number = values[0]
    elif len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            return None
        number = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            return None
        number = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            return None
        number = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    if number > 0xFFFFFFFF:
        return None
    return ipaddress.IPv4Address(number)


def validate_provider_base_url(value: str) -> str:
    """Validate an operator-configured provider base URL.

    Only http(s) URLs without embedded credentials are accepted. Loopback
    hosts (localhost / 127.0.0.0/8 / ::1 / IPv4-mapped loopback) are allowed
    so local Ollama/vLLM endpoints keep working; private, link-local, reserved,
    internal-suffix, and non-canonical numeric IP targets are rejected.
    """

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("base_url must be an absolute http or https URL")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("base_url must not contain whitespace or control characters")
    try:
        parsed = urlparse(cleaned)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"base_url is invalid: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("base_url must be an absolute http or https URL")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("base_url must not contain embedded credentials")

    host = parsed.hostname.strip().rstrip(".").lower()
    if not host:
        raise ValueError("base_url is missing a hostname")
    if "%" in host:
        raise ValueError("base_url must not contain a percent-encoded hostname")
    if any(ord(ch) > 127 for ch in host):
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError("base_url has an invalid internationalized hostname") from exc

    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        legacy = _parse_legacy_ipv4(host)
        if legacy is not None:
            raise ValueError("base_url must not use non-canonical numeric IP literals") from None
        literal = None
    if literal is not None:
        candidate: ipaddress.IPv4Address | ipaddress.IPv6Address = literal
        if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
            candidate = candidate.ipv4_mapped
        if not candidate.is_loopback:
            raise ValueError(
                "base_url must not target a private, local, or non-public IP address; "
                "use localhost/loopback for local servers"
            )
        return cleaned

    if host in _LOOPBACK_HOSTNAMES or host.endswith(".localhost"):
        return cleaned
    if host.endswith(_BLOCKED_PROVIDER_HOST_SUFFIXES):
        raise ValueError("base_url must not target a local or internal hostname")
    if "." not in host:
        raise ValueError("base_url host must be a fully qualified domain name or localhost")
    return cleaned


class ProviderProfile(ScoutModel):
    id: NonEmptyStr
    label: NonEmptyStr
    kind: Literal["env", "openai", "anthropic", "opencode"]
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    command: str | None = None
    timeout: float | None = Field(default=None, gt=0)
    json_mode: bool = True
    input_cost_per_million: float = Field(default=0.0, ge=0.0)
    output_cost_per_million: float = Field(default=0.0, ge=0.0)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return cleaned
        return validate_provider_base_url(cleaned)


def _default_profiles() -> list[ProviderProfile]:
    return [
        ProviderProfile(
            id="default",
            label="Default configured provider (environment)",
            kind="env",
        ),
    ]


def _read_provider_file(path: Path) -> tuple[list[ProviderProfile], str]:
    if not path.exists():
        return [], "default"
    raw = json.loads(path.read_text(encoding="utf-8"))
    default_profile = "default"
    if isinstance(raw, dict):
        items = raw.get("profiles", [])
        raw_default = raw.get("default_profile")
        if isinstance(raw_default, str) and raw_default.strip():
            default_profile = raw_default.strip()
    else:
        items = raw
    if not isinstance(items, list):
        raise ValueError("providers.json must contain a list or a 'profiles' list")
    profiles: list[ProviderProfile] = []
    for item in items:
        # Legacy providers.json files may contain a previously selectable demo
        # profile; ignore it instead of exposing or failing on it.
        if isinstance(item, dict) and str(item.get("kind", "")).strip().lower() == "demo":
            continue
        profiles.append(ProviderProfile.model_validate(item))
    custom = [profile for profile in profiles if profile.id not in _BUILTIN_PROFILE_IDS]
    return custom, default_profile


def load_provider_profiles(data_dir: Path | None = None) -> list[ProviderProfile]:
    profiles = _default_profiles()
    if data_dir is None:
        return profiles
    path = Path(data_dir).expanduser() / "providers.json"
    custom, _ = _read_provider_file(path)
    merged: dict[str, ProviderProfile] = {profile.id: profile for profile in profiles}
    for profile in custom:
        if profile.id not in _BUILTIN_PROFILE_IDS:
            merged[profile.id] = profile
    return list(merged.values())


def _env_api_key(api_key_env: str | None) -> str:
    if api_key_env:
        return os.environ.get(api_key_env, "").strip()
    return (
        os.environ.get("SCOUT_LLM_API_KEY", "").strip()
        or os.environ.get("DEEPSEEK_API_KEY", "").strip()
        or os.environ.get("OPENAI_API_KEY", "").strip()
        or os.environ.get("ANTHROPIC_API_KEY", "").strip()
    )


_HOST_PROVIDER_LABELS: tuple[tuple[str, str], ...] = (
    ("opencode.ai/inference/go", "OpenCode Go"),
    ("opencode.ai", "OpenCode"),
    ("api.deepseek.com", "DeepSeek"),
    ("deepseek.com", "DeepSeek"),
    ("api.openai.com", "OpenAI"),
    ("openrouter.ai", "OpenRouter"),
    ("api.anthropic.com", "Anthropic"),
    ("anthropic.com", "Anthropic"),
    ("generativelanguage.googleapis.com", "Google"),
    ("api.groq.com", "Groq"),
    ("mistral.ai", "Mistral"),
)


def provider_label_from_base_url(base_url: str | None) -> str:
    """Friendly provider name derived from an endpoint URL."""

    raw = (base_url or "").strip()
    if not raw:
        return ""
    lowered = raw.lower()
    for needle, label in _HOST_PROVIDER_LABELS:
        if needle in lowered:
            return label
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    if "11434" in lowered:
        return "Ollama"
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or host.endswith(".local"):
        return "Local server"
    return host.removeprefix("api.")


def provider_label_from_provider(provider: LLMProvider) -> str:
    """Human-friendly label describing which LLM backend actually answers."""

    name = str(getattr(provider, "name", "") or "").strip().lower()
    if name in {"web-local", "scripted", "demo", "base"}:
        return "Local planner"
    if name == "openai-compatible":
        return (
            provider_label_from_base_url(str(getattr(provider, "base_url", "") or ""))
            or "OpenAI-compatible"
        )
    if name == "anthropic":
        return "Anthropic"
    if name == "opencode":
        return "OpenCode"
    if name == "command":
        return "Command"
    return name.replace("_", " ").replace("-", " ").title() if name else "LLM"


def provider_label_for_profile(
    profile: ProviderProfile,
    *,
    default_provider: LLMProvider | None = None,
) -> str:
    if profile.kind == "env":
        return (
            provider_label_from_provider(default_provider)
            if default_provider is not None
            else "Environment"
        )
    if profile.kind == "anthropic":
        return "Anthropic"
    if profile.kind == "opencode":
        return "OpenCode"
    host_label = provider_label_from_base_url(profile.base_url)
    if host_label:
        return host_label
    label = (profile.label or "").strip()
    if " · " in label:
        prefix = label.split(" · ", 1)[0].strip()
        if prefix:
            return prefix
    return "OpenAI-compatible"


def _models_endpoint(kind: str, base_url: str) -> str:
    base = base_url.strip().rstrip("/")
    lowered = base.lower()
    if "opencode.ai/inference/go" in lowered:
        return "https://opencode.ai/inference/go/v1/models"
    if "opencode.ai/inference" in lowered:
        return "https://opencode.ai/inference/v1/models"
    if kind == "anthropic":
        if base.endswith("/v1"):
            return f"{base}/models"
        return f"{base}/v1/models"
    if base.endswith("/models"):
        return base
    return f"{base}/models"


def _extract_model_entries(payload: Any) -> list[dict[str, str]]:
    raw_items: Any = payload
    if isinstance(payload, dict):
        for key in ("data", "models"):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                raw_items = candidate
                break
        else:
            raw_items = []
    if not isinstance(raw_items, list):
        return []
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_items:
        model_id = ""
        model_name = ""
        if isinstance(item, str):
            model_id = item.strip()
            model_name = model_id
        elif isinstance(item, dict):
            model_id = str(item.get("id") or item.get("model") or item.get("slug") or "").strip()
            model_name = str(
                item.get("name") or item.get("display_name") or item.get("title") or model_id
            ).strip()
        if not model_id or model_id in seen:
            continue
        seen.add(model_id)
        entries.append({"id": model_id, "name": model_name or model_id})
    return entries


def fetch_provider_models(
    *,
    profile_id: str,
    provider_label: str,
    kind: str,
    base_url: str | None,
    api_key: str | None,
    timeout: float = 10.0,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Fetch model ids dynamically from a provider's models endpoint."""

    result: dict[str, Any] = {
        "profile_id": profile_id,
        "provider_label": provider_label,
        "models": [],
        "source": "remote",
        "error": None,
    }
    if kind == "opencode":
        return result
    raw_base = (base_url or "").strip()
    if not raw_base:
        return result
    if not raw_base.lower().startswith(("http://", "https://")):
        raw_base = f"https://{raw_base}"
    try:
        raw_base = validate_provider_base_url(raw_base)
        url = validate_provider_base_url(_models_endpoint(kind, raw_base))
    except ValueError as exc:
        result["error"] = f"invalid provider base_url: {exc}"
        return result
    key = (api_key or "").strip()
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": SCOUT_PROVIDER_USER_AGENT,
    }
    if kind == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
        if key:
            headers["x-api-key"] = key
    elif key:
        headers["Authorization"] = f"Bearer {key}"

    try:
        with bounded_client_scope(
            client,
            timeout=timeout,
            follow_redirects=False,
            max_bytes=_PROVIDER_MODELS_MAX_BYTES,
            error_factory=ValueError,
        ) as http_client:
            response = http_client.get(url, headers=headers, timeout=timeout)
    except (httpx.HTTPError, ValueError) as exc:
        detail = str(exc)
        if key:
            detail = detail.replace(key, "[redacted]")
        result["error"] = f"provider models request failed: {detail[:200]}"
        return result
    if 300 <= response.status_code < 400:
        result["error"] = (
            f"provider models endpoint returned unexpected redirect "
            f"(HTTP {response.status_code}); redirects are not followed"
        )
        return result
    if response.status_code >= 400:
        snippet = response.text[:200]
        if key:
            snippet = snippet.replace(key, "[redacted]")
        result["error"] = (
            f"provider models endpoint returned HTTP {response.status_code}: {snippet}"
        )
        return result
    try:
        payload = response.json()
    except ValueError:
        result["error"] = "provider models endpoint returned non-JSON response"
        return result
    entries = _extract_model_entries(payload)
    if not entries:
        result["error"] = "provider models endpoint returned no models"
        return result
    result["models"] = entries
    return result


def list_opencode_cli_models(
    command: str | None = None,
    *,
    timeout: float = 8.0,
) -> list[dict[str, str]]:
    """Discover models available to the local OpenCode CLI (``opencode models``)."""

    executable = "opencode"
    if command:
        try:
            parts = shlex.split(command)
        except ValueError:
            parts = []
        if parts and Path(parts[0]).name == "opencode":
            executable = parts[0]
    try:
        completed = subprocess.run(
            [executable, "models"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if completed.returncode != 0:
        return []
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw_line in completed.stdout.splitlines():
        model_id = raw_line.strip()
        if (
            not model_id
            or len(model_id) > 200
            or any(ch.isspace() for ch in model_id)
            or model_id in seen
        ):
            continue
        seen.add(model_id)
        entries.append({"id": model_id, "name": model_id})
        if len(entries) >= 500:
            break
    return entries


def build_provider_for_profile(
    profile: ProviderProfile,
    *,
    default_provider: LLMProvider | None = None,
    api_key_override: str | None = None,
    model_override: str | None = None,
) -> LLMProvider:
    override = (api_key_override or "").strip()
    selected_model = (model_override or profile.model or "").strip()
    if profile.kind == "env":
        return default_provider if default_provider is not None else provider_from_env()
    if profile.kind == "openai":
        if not profile.base_url or not selected_model:
            raise ValueError(f"provider profile '{profile.id}' requires base_url and model")
        return OpenAICompatibleProvider(
            base_url=profile.base_url,
            model=selected_model,
            api_key=override or _env_api_key(profile.api_key_env),
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            input_cost_per_million=profile.input_cost_per_million,
            output_cost_per_million=profile.output_cost_per_million,
            json_mode=profile.json_mode,
        )
    if profile.kind == "anthropic":
        if not selected_model:
            raise ValueError(f"provider profile '{profile.id}' requires model")
        return AnthropicProvider(
            model=selected_model,
            api_key=override or _env_api_key(profile.api_key_env),
            base_url=profile.base_url or "https://api.anthropic.com",
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            input_cost_per_million=profile.input_cost_per_million,
            output_cost_per_million=profile.output_cost_per_million,
        )
    if profile.kind == "opencode":
        command = profile.command or os.environ.get(
            "SCOUT_OPENCODE_COMMAND",
            "opencode run --model {model} --format json {prompt}",
        )
        if command.strip() == "opencode run {prompt}":
            command = "opencode run --model {model} --format json {prompt}"
        return OpenCodeProvider(
            command=command,
            model=selected_model or "opencode/deepseek-v4.1-flash-free",
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "120")),
        )
    raise ValueError(f"unsupported provider profile kind: {profile.kind}")


class ProviderConfigStore:
    """Persist provider profiles and their local API keys under a data directory.

    Profiles are stored in ``providers.json`` (never raw secrets) and optional raw
    API keys are stored in ``provider_secrets.json`` with mode 0600, keyed by
    profile id. The built-in profile ``default`` is always present and cannot be
    edited or deleted.
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser()
        self.profiles_path = self.data_dir / "providers.json"
        self.secrets_path = self.data_dir / "provider_secrets.json"
        self._lock = threading.RLock()

    def _read_custom_locked(self) -> tuple[list[ProviderProfile], str]:
        if not self.profiles_path.exists():
            return [], "default"
        return _read_provider_file(self.profiles_path)

    def _write_profiles_locked(self, custom: list[ProviderProfile], default_profile: str) -> None:
        payload = {
            "default_profile": default_profile,
            "profiles": [profile.model_dump(mode="json") for profile in custom],
        }
        secure_write_text(
            self.profiles_path,
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def _read_secrets_locked(self) -> dict[str, str]:
        if not self.secrets_path.exists():
            return {}
        try:
            self.secrets_path.chmod(0o600)
        except OSError:
            pass
        try:
            raw = json.loads(self.secrets_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        return {
            str(key): value
            for key, value in raw.items()
            if isinstance(value, str) and value.strip()
        }

    def _write_secrets_locked(self, secrets: dict[str, str]) -> None:
        secure_write_text(
            self.secrets_path,
            json.dumps(secrets, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def _all_profiles_locked(self, custom: list[ProviderProfile]) -> list[ProviderProfile]:
        merged: dict[str, ProviderProfile] = {
            profile.id: profile for profile in _default_profiles()
        }
        for profile in custom:
            if profile.id not in _BUILTIN_PROFILE_IDS:
                merged[profile.id] = profile
        return list(merged.values())

    def profiles(self) -> list[ProviderProfile]:
        with self._lock:
            custom, _ = self._read_custom_locked()
        return self._all_profiles_locked(custom)

    def get_profile(self, profile_id: str) -> ProviderProfile:
        for profile in self.profiles():
            if profile.id == profile_id:
                return profile
        raise KeyError(f"unknown provider profile: {profile_id}")

    def default_profile_id(self) -> str:
        with self._lock:
            custom, default_profile = self._read_custom_locked()
        known = _BUILTIN_PROFILE_IDS | {profile.id for profile in custom}
        return default_profile if default_profile in known else "default"

    @staticmethod
    def _api_key_set(profile: ProviderProfile, secrets: dict[str, str]) -> bool:
        if secrets.get(profile.id, "").strip():
            return True
        if profile.api_key_env:
            return bool(os.environ.get(profile.api_key_env, "").strip())
        return False

    @staticmethod
    def _key_available(profile: ProviderProfile, secrets: dict[str, str]) -> bool:
        if secrets.get(profile.id, "").strip():
            return True
        return bool(_env_api_key(profile.api_key_env))

    def _available(self, profile: ProviderProfile, secrets: dict[str, str]) -> bool:
        if profile.kind == "env":
            return True
        if profile.kind == "openai":
            return bool(
                profile.base_url and profile.model and self._key_available(profile, secrets)
            )
        if profile.kind == "anthropic":
            return bool(profile.model and self._key_available(profile, secrets))
        if profile.kind == "opencode":
            return True
        return False

    def public_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            custom, _ = self._read_custom_locked()
            secrets = self._read_secrets_locked()
        result: list[dict[str, Any]] = []
        for profile in self._all_profiles_locked(custom):
            data = profile.model_dump(mode="json")
            data["api_key_set"] = self._api_key_set(profile, secrets)
            data["available"] = self._available(profile, secrets)
            data["provider_label"] = provider_label_for_profile(profile)
            result.append(data)
        return result

    def upsert_profile(
        self,
        profile: ProviderProfile,
        *,
        api_key: str | None = None,
        set_default: bool = False,
    ) -> ProviderProfile:
        if profile.id in _BUILTIN_PROFILE_IDS:
            raise ValueError(f"built-in provider profile cannot be modified: {profile.id}")
        with self._lock:
            custom, current_default = self._read_custom_locked()
            updated: list[ProviderProfile] = []
            found = False
            for item in custom:
                if item.id == profile.id:
                    updated.append(profile)
                    found = True
                else:
                    updated.append(item)
            if not found:
                updated.append(profile)
            known = _BUILTIN_PROFILE_IDS | {item.id for item in updated}
            new_default = profile.id if set_default else current_default
            if new_default not in known:
                new_default = "default"
            self._write_profiles_locked(updated, new_default)
            secret_value = (api_key or "").strip()
            if secret_value:
                secrets = self._read_secrets_locked()
                secrets[profile.id] = secret_value
                self._write_secrets_locked(secrets)
        return profile

    def delete_profile(self, profile_id: str) -> str:
        if profile_id in _BUILTIN_PROFILE_IDS:
            raise ValueError(f"built-in provider profile cannot be deleted: {profile_id}")
        with self._lock:
            custom, current_default = self._read_custom_locked()
            remaining = [profile for profile in custom if profile.id != profile_id]
            if len(remaining) == len(custom):
                raise KeyError(f"unknown provider profile: {profile_id}")
            known = _BUILTIN_PROFILE_IDS | {profile.id for profile in remaining}
            new_default = "default" if current_default == profile_id else current_default
            if new_default not in known:
                new_default = "default"
            self._write_profiles_locked(remaining, new_default)
            secrets = self._read_secrets_locked()
            if profile_id in secrets:
                secrets.pop(profile_id)
                self._write_secrets_locked(secrets)
        return profile_id

    def set_default_profile(self, profile_id: str) -> str:
        with self._lock:
            custom, _ = self._read_custom_locked()
            known = _BUILTIN_PROFILE_IDS | {profile.id for profile in custom}
            if profile_id not in known:
                raise KeyError(f"unknown provider profile: {profile_id}")
            self._write_profiles_locked(custom, profile_id)
        return profile_id

    def get_secret(self, profile_id: str) -> str | None:
        with self._lock:
            value = self._read_secrets_locked().get(profile_id, "").strip()
        return value or None

    def clear_secret(self, profile_id: str) -> None:
        with self._lock:
            secrets = self._read_secrets_locked()
            if profile_id in secrets:
                secrets.pop(profile_id, None)
                self._write_secrets_locked(secrets)

    def build_provider(
        self,
        profile_id: str,
        default_provider: LLMProvider | None = None,
        *,
        model: str | None = None,
    ) -> LLMProvider:
        profile = self.get_profile(profile_id)
        secret = self.get_secret(profile_id)
        return build_provider_for_profile(
            profile,
            default_provider=default_provider,
            api_key_override=secret,
            model_override=model,
        )

    def list_profile_models(
        self,
        profile_id: str,
        *,
        default_provider: LLMProvider | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        profile = self.get_profile(profile_id)
        label = provider_label_for_profile(profile, default_provider=default_provider)
        if profile.kind == "opencode":
            models = list_opencode_cli_models(profile.command)
            source = "opencode-cli" if models else "profile"
            if not models:
                model = (profile.model or "opencode/deepseek-v4.1-flash-free").strip()
                models = [{"id": model, "name": model}]
            return {
                "profile_id": profile.id,
                "provider_label": label,
                "models": models,
                "source": source,
                "error": None,
            }
        if profile.kind == "env":
            target = default_provider
            if target is None:
                return {
                    "profile_id": profile.id,
                    "provider_label": label,
                    "models": [],
                    "source": "profile",
                    "error": None,
                }
            base_url = str(getattr(target, "base_url", "") or "")
            api_key = str(getattr(target, "api_key", "") or "")
            kind = "anthropic" if str(getattr(target, "name", "")) == "anthropic" else "openai"
            if not base_url:
                return {
                    "profile_id": profile.id,
                    "provider_label": label,
                    "models": [],
                    "source": "profile",
                    "error": None,
                }
            return fetch_provider_models(
                profile_id=profile.id,
                provider_label=label,
                kind=kind,
                base_url=base_url,
                api_key=api_key,
                timeout=timeout,
            )
        api_key = self.get_secret(profile.id) or _env_api_key(profile.api_key_env) or ""
        effective_timeout = min(timeout, profile.timeout) if profile.timeout else timeout
        return fetch_provider_models(
            profile_id=profile.id,
            provider_label=label,
            kind="anthropic" if profile.kind == "anthropic" else "openai",
            base_url=profile.base_url,
            api_key=api_key,
            timeout=effective_timeout,
        )

    def test_profile(
        self,
        profile_id: str | None = None,
        profile: ProviderProfile | None = None,
        api_key: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        with self._lock:
            secrets = self._read_secrets_locked()
        override = (api_key or "").strip()
        if profile is not None:
            target = profile
            stored_secret = secrets.get(target.id, "").strip()
        elif profile_id is not None:
            target = self.get_profile(profile_id)
            stored_secret = secrets.get(profile_id, "").strip()
        else:
            target = self.get_profile(self.default_profile_id())
            stored_secret = secrets.get(target.id, "").strip()
        effective_key = override or stored_secret
        started = time.monotonic()
        provider_name: str = target.kind
        model_name: str = target.model or "unknown"
        capabilities: dict[str, Any] = {}
        error: str | None = None
        preview = ""
        ok = False
        try:
            provider = build_provider_for_profile(
                target,
                api_key_override=effective_key or None,
            )
            if target.timeout is None and timeout > 0 and hasattr(provider, "timeout"):
                setattr(provider, "timeout", timeout)  # noqa: B010
            provider_name = provider.name
            model_name = provider.model
            capabilities = provider.capabilities.model_dump(mode="json")
            smoke_messages = [{"role": "user", "content": _SMOKE_PROMPT}]
            try:
                response = provider.complete(
                    smoke_messages,
                    metadata={"smoke": True, "opencode_session": "ses_scout_provider_test"},
                )
            except ProviderError:
                # DemoProvider speaks the internal JSON planner-state protocol rather
                # than plain natural-language prompts; give it a minimal finish state.
                if not isinstance(provider, DemoProvider):
                    raise
                fallback_state = json.dumps(
                    {
                        "case": {"selector": "@smoke"},
                        "playbook": {"name": "person_username"},
                        "tools": [],
                        "observations": [],
                        "map": {"nodes": [{"id": "smoke", "kind": "finding"}]},
                    }
                )
                response = provider.complete(
                    [{"role": "user", "content": fallback_state}],
                    metadata={"smoke": True, "opencode_session": "ses_scout_provider_test"},
                )
            preview = response.content[:200]
            if effective_key:
                preview = preview.replace(effective_key, "[redacted]")
            ok = True
        except Exception as exc:
            error = str(exc) or exc.__class__.__name__
            if effective_key:
                error = error.replace(effective_key, "[redacted]")
        latency_ms = round((time.monotonic() - started) * 1000.0, 2)
        return {
            "ok": ok,
            "profile_id": target.id,
            "provider": provider_name,
            "model": model_name,
            "latency_ms": latency_ms,
            "error": error,
            "capabilities": capabilities,
            "response_preview": preview,
        }
