"""Bounded HTTP response helpers for built-in external API lookups."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, cast

import httpx

DEFAULT_MAX_EXTERNAL_RESPONSE_BYTES = 2_000_000
ErrorFactory = Callable[[str], Exception]


def _read_bounded_bytes(
    response: httpx.Response,
    max_bytes: int,
    error_factory: ErrorFactory,
) -> bytes:
    declared = response.headers.get("content-length")
    if declared is not None and declared.strip().isdigit():
        if int(declared) > max_bytes:
            raise error_factory(f"HTTP response exceeds {max_bytes} byte limit")
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise error_factory(f"HTTP response exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


class BoundedResponseClient:
    """Proxy an httpx.Client with a per-response byte cap for get/post/request."""

    def __init__(
        self,
        client: httpx.Client,
        *,
        max_bytes: int = DEFAULT_MAX_EXTERNAL_RESPONSE_BYTES,
        error_factory: ErrorFactory = ValueError,
        follow_redirects: bool = False,
    ) -> None:
        self._client = client
        self._max_bytes = max(1, int(max_bytes))
        self._error_factory = error_factory
        self._follow_redirects = follow_redirects

    def _bounded_request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if "follow_redirects" not in kwargs:
            kwargs["follow_redirects"] = self._follow_redirects
        with self._client.stream(method, url, **kwargs) as response:
            content = _read_bounded_bytes(response, self._max_bytes, self._error_factory)
            filtered_headers = [
                (name, value)
                for name, value in response.headers.multi_items()
                if name.lower() not in {"content-encoding", "content-length"}
            ]
            return httpx.Response(
                status_code=response.status_code,
                headers=filtered_headers,
                content=content,
                request=response.request,
            )

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._bounded_request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._bounded_request("POST", url, **kwargs)

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        return self._bounded_request(method, url, **kwargs)

    def stream(self, method: str, url: str, **kwargs: Any) -> Any:
        return self._client.stream(method, url, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


@contextmanager
def bounded_client_scope(
    client: httpx.Client | None,
    *,
    timeout: float | None = None,
    follow_redirects: bool = True,
    max_bytes: int = DEFAULT_MAX_EXTERNAL_RESPONSE_BYTES,
    error_factory: ErrorFactory = ValueError,
    transport: httpx.BaseTransport | None = None,
) -> Iterator[httpx.Client]:
    """Yield a bounded-response client, owning a temporary client when needed."""

    if client is not None:
        if isinstance(client, BoundedResponseClient):
            yield cast(httpx.Client, client)
        else:
            yield cast(
                httpx.Client,
                BoundedResponseClient(
                    client,
                    max_bytes=max_bytes,
                    error_factory=error_factory,
                    follow_redirects=follow_redirects,
                ),
            )
        return
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": follow_redirects,
        "trust_env": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    owned = httpx.Client(**client_kwargs)
    try:
        bounded = BoundedResponseClient(
            owned,
            max_bytes=max_bytes,
            error_factory=error_factory,
            follow_redirects=follow_redirects,
        )
        yield cast(httpx.Client, bounded)
    finally:
        owned.close()


__all__ = [
    "DEFAULT_MAX_EXTERNAL_RESPONSE_BYTES",
    "BoundedResponseClient",
    "bounded_client_scope",
]
