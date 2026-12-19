"""Generic external-command provider bridge (e.g. OpenCode CLI) with no shell injection."""

from __future__ import annotations

import os
import shlex
import subprocess
import time
from typing import Any

from .base import (
    LLMProvider,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
    ProviderUsage,
)


class CommandProvider(LLMProvider):
    name = "command"

    def __init__(
        self,
        *,
        command: list[str] | str,
        model: str = "command",
        timeout: float = 120.0,
        placeholder: str = "{prompt}",
    ) -> None:
        parsed = shlex.split(command) if isinstance(command, str) else list(command)
        if not parsed:
            raise ValueError("command provider requires a non-empty command")
        self.command = parsed
        self.model = model
        self.timeout = timeout
        self.placeholder = placeholder
        self.capabilities = ProviderCapabilities(
            tool_calling=False,
            json_schema=False,
            streaming=False,
            usage_reporting=False,
            context_limit=None,
        )

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        prompt = self._format_prompt(messages)
        args = [part.replace(self.placeholder, prompt) for part in self.command]
        pass_stdin = not any(self.placeholder in part for part in self.command)
        started = time.monotonic()
        try:
            completed = subprocess.run(
                args,
                input=prompt if pass_stdin else None,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                env=os.environ.copy(),
            )
        except FileNotFoundError as exc:
            raise ProviderError(f"provider command not found: {self.command[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise ProviderError(f"provider command timed out after {self.timeout}s") from exc
        except OSError as exc:
            raise ProviderError(f"provider command failed to start: {exc}") from exc
        latency = (time.monotonic() - started) * 1000.0
        if completed.returncode != 0:
            message = (completed.stderr or completed.stdout or "").strip()[:500]
            raise ProviderError(
                f"provider command exited with code {completed.returncode}: {message}"
            )
        content = completed.stdout.strip()
        if not content:
            raise ProviderError("provider command returned empty output")
        approximate_tokens = max(1, len(content) // 4)
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content=content,
            usage=ProviderUsage(
                input_tokens=max(1, len(prompt) // 4),
                output_tokens=approximate_tokens,
                cost_usd=0.0,
            ),
            latency_ms=latency,
            raw_redacted={"mode": "command", "executable": os.path.basename(args[0])},
        )

    @staticmethod
    def _format_prompt(messages: list[dict[str, str]]) -> str:
        parts: list[str] = []
        for message in messages:
            role = str(message.get("role", "user")).upper()
            content = str(message.get("content", ""))
            parts.append(f"{role}:\n{content}")
        return "\n\n".join(parts)


class OpenCodeProvider(CommandProvider):
    """Bridge to an OpenCode CLI invocation (configurable command/args)."""

    name = "opencode"

    @classmethod
    def from_env(cls) -> OpenCodeProvider | None:
        explicit = os.environ.get("SCOUT_OPENCODE_COMMAND", "").strip()
        provider_kind = os.environ.get("SCOUT_LLM_PROVIDER", "").strip().lower()
        if not explicit and provider_kind != "opencode":
            return None
        command = explicit or "opencode run {prompt}"
        return cls(
            command=command,
            model=os.environ.get("SCOUT_LLM_MODEL", "opencode"),
            timeout=float(os.environ.get("SCOUT_LLM_TIMEOUT", "120")),
        )
